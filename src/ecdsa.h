/* ========================================================================== */
/**
 * @file    ecdsa.h
 * @brief   ECDSA signature class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_ECDSA_H_)
#define _ECDSA_H_

#include "ecbase.h"
#include "hmac.h"
#include "sha256.h"
#include "sha384.h"
#include "sha512.h"

/* ========================================================================== */
/**
 * helper data
 */
/* ========================================================================== */

template<EcCurve C>
struct EcdsaTraits;

// ---- P256 ----
template<>
struct EcdsaTraits<EcCurve::P256> {
    using CHmacHash = CHmac<CSha256>;
    static constexpr SIZE_T HASH_SIZE = 32;
    static constexpr SIZE_T QLEN = 256;
};

// ---- P384 ----
template<>
struct EcdsaTraits<EcCurve::P384> {
    using CHmacHash = CHmac<CSha384>;
    static constexpr SIZE_T HASH_SIZE = 48;
    static constexpr SIZE_T QLEN = 384;
};

// ---- P521 ----
template<>
struct EcdsaTraits<EcCurve::P521> {
    using CHmacHash = CHmac<CSha512>;
    static constexpr SIZE_T HASH_SIZE = 64;
    static constexpr SIZE_T QLEN = 521;
};

// ---- SECP256K1 ----
template<>
struct EcdsaTraits<EcCurve::SECP256K1> {
    using CHmacHash = CHmac<CSha256>;
    static constexpr SIZE_T HASH_SIZE = 32;
    static constexpr SIZE_T QLEN = 256;
};

/* ========================================================================== */
/**
 * ECDSA signature class
 */
/* ========================================================================== */

template<EcCurve C>
class CEcdsa : public CEcBase<C>
{
public:
    static constexpr SIZE_T SCALAR_SIZE = CEcBase<C>::SCALAR_SIZE;
    using CField = typename CEcBase<C>::CField;
    using CScalar = typename CEcBase<C>::CScalar;
    using CPrivateKey = typename CEcBase<C>::CPrivateKey;
    using CPublicKey = typename CEcBase<C>::CPublicKey;
    using CHmacHash = typename EcdsaTraits<C>::CHmacHash;

    static constexpr SIZE_T HASH_SIZE = EcdsaTraits<C>::HASH_SIZE;
    static constexpr SIZE_T QLEN = EcdsaTraits<C>::QLEN;
    static constexpr SIZE_T SHIFT = SCALAR_SIZE * 8 - QLEN;

    typedef UINT8 Signature[SCALAR_SIZE * 2];
    typedef UINT8 Digest[HASH_SIZE];

    // key generation
    static BOOL GenerateKeyPair(CPrivateKey & priv, CPublicKey & pub, const UINT8 * seed)
    {
        // 1. generate random
        priv.d.fromBytesBE(seed);

        // 2. limit within mod n
        priv.d.ReduceModN();

        // 3. zero check
        if ( priv.d.IsZero() )
        {
            return FALSE;
        }

        // 4. Q = d * G
        CEcPoint<C> G;
        G.SetGenerator();

        CEcPoint<C> Q;
        CEcPoint<C>::ScalarMul(Q, G, priv.d);

        // 5. convert to affine
        Q.ToAffine(pub.x, pub.y);

        return TRUE;
    }

    // sign
    static BOOL SignDigest(const CPrivateKey & priv, const Digest digest, Signature sig, const UINT8 * kb = NULL)
    {
        CScalar k;
        if ( kb != NULL )
        {
            k.fromBytesBE(kb, SCALAR_SIZE);
        }
        else if ( !GenerateNonceRFC6979(priv, digest, k) )
        {
            return FALSE;
        }

        CScalar e;
        e.fromBytesBE(digest, HASH_SIZE);  // read first 32 bytes

        CEcPoint<C> G, R;
        G.SetGenerator();
        CEcPoint<C>::ScalarMul(R, G, k);

        CField x, y;
        R.ToAffine(x, y);

        CScalar r(x);
        r.ReduceModN();

        if ( r.IsZero() )
        {
            return FALSE;
        }

        CScalar rd, sum, kinv, s;

        CScalar::Mul(rd, r, priv.d);
        CScalar::Add(sum, e, rd);
        CScalar::Inv(kinv, k);
        CScalar::Mul(s, sum, kinv); // s = inv(k) * (e + r * d)

        if ( s.IsZero() )
        {
            return FALSE;
        }

        s.Normalize();

        r.toBytesBE(sig);
        s.toBytesBE(sig + SCALAR_SIZE);

        return TRUE;
    }

    // verify
    static BOOL VerifyDigest(const CPublicKey & pub, const Digest digest, const Signature sig)
    {
        CScalar r, s;
        r.fromBytesBE(sig);
        s.fromBytesBE(sig + SCALAR_SIZE);

        // check range
        if ( r.IsZero() || s.IsZero() )
        {
            return FALSE;
        }

        if ( r >= CScalar::N || s >= CScalar::N )
        {
            return FALSE;
        }

        if ( !CEcPoint<C>::IsOnCurve(pub.x, pub.y) )
        {
            return FALSE;
        }

        // e
        CScalar e;
        e.fromBytesBE(digest, HASH_SIZE);  // read first 32 bytes

        // w = s^-1
        CScalar w;
        CScalar::Inv(w, s);

        // u1, u2
        CScalar u1, u2;
        CScalar::Mul(u1, e, w);

        CScalar::Mul(u2, r, w);

        // calculate point
        CEcPoint<C> G, Q;
        G.SetGenerator();
        Q.FromAffine(pub.x, pub.y);

        CEcPoint<C> P1, P2, X;
        CEcPoint<C>::ScalarMul(P1, G, u1);
        CEcPoint<C>::ScalarMul(P2, Q, u2);
        CEcPoint<C>::Add(X, P1, P2);

        if ( X.IsInfinity() )
        {
            return FALSE;
        }

        // make it affine
        CField x, y;
        X.ToAffine(x, y);

        // v = x mod N
        CScalar v(x);
        v.ReduceModN();

        return (v == r);
    }

private:
    static BOOL GenerateNonceRFC6979(const CPrivateKey & priv, const Digest digest, CScalar & k)
    {
        CHmacHash hmac;

        UINT8 K[HASH_SIZE] = {0};
        UINT8 V[HASH_SIZE];
        memset(V, 0x01, sizeof(V));

        UINT8 seed[SCALAR_SIZE * 2];

        CScalar e;
        e.fromBytesBE(digest, HASH_SIZE);  // read first 32 bytes

        if ( e >= CScalar::N )
        {
            CScalar::Sub(e, e, CScalar::N);
        }

        priv.d.toBytesBE(seed);
        e.toBytesBE(seed + SCALAR_SIZE);

        // K = HMAC(K, V || 0x00 || seed)
        hmac.Initialize(K, sizeof(K));
        hmac.Update(V, sizeof(V));
        UINT8 zero = 0x00;
        hmac.Update(&zero, 1);
        hmac.Update(seed, sizeof(seed));
        hmac.Finish(K);

        // V = HMAC(K, V)
        hmac.Initialize(K, sizeof(K));
        hmac.Update(V, sizeof(V));
        hmac.Finish(V);

        // K = HMAC(K, V || 0x01 || seed)
        hmac.Initialize(K, sizeof(K));
        hmac.Update(V, sizeof(V));
        UINT8 one = 0x01;
        hmac.Update(&one, 1);
        hmac.Update(seed, sizeof(seed));
        hmac.Finish(K);

        // V = HMAC(K, V)
        hmac.Initialize(K, sizeof(K));
        hmac.Update(V, sizeof(V));
        hmac.Finish(V);

        BOOL ok = FALSE;
        UINT8 T[SCALAR_SIZE];

        for ( ; ; )
        {
            SIZE_T offset = 0;

            while ( offset < SCALAR_SIZE )
            {
                hmac.Initialize(K, sizeof(K));
                hmac.Update(V, sizeof(V));
                hmac.Finish(V);

                SIZE_T len = SCALAR_SIZE - offset;
                if ( len > HASH_SIZE )
                {
                    len = HASH_SIZE;
                }

                memcpy(T + offset, V, len);
                offset += len;
            }

            k.fromBytesBE(T, SCALAR_SIZE);
            k.ShiftRight(SCALAR_SIZE * 8 - QLEN);

            // 1 <= k < N
            if ( !k.IsZero() && k < CScalar::N )
            {
                ok = TRUE;
                break;
            }

            // retry
            hmac.Initialize(K, sizeof(K));
            hmac.Update(V, sizeof(V));
            hmac.Update(&zero, 1);
            hmac.Finish(K);

            hmac.Initialize(K, sizeof(K));
            hmac.Update(V, sizeof(V));
            hmac.Finish(V);
        }

        secure_zero(K, sizeof(K));
        secure_zero(V, sizeof(V));
        secure_zero(T, sizeof(T));
        secure_zero(seed, sizeof(seed));

        return ok;
    }
};

#endif /* #if !defined(_ECDSA_H_) */

