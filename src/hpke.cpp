/* ========================================================================== */
/**
 * @file    hpke.cpp
 * @brief   HPKE class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "hpke.h"
#include "ecdh.h"
#include "x25519.h"
#include "x448.h"
#include "aesgcm.h"
#include "chacha20poly1305.h"
#include "secure.h"

/* == KEM =================================================================== */

/* ==== P256 ================================================================ */

template<>
BOOL HpkeKemBase<HpkeKemType::P256, HpkeKdfType::Sha256>::DeriveKeyPair(
    UINT8 * sk,
    UINT8 * pk,
    const UINT8 * ikm,
    SIZE_T ikmlen)
{
    UINT8 prk[32];
    UINT8 id[5];
    id[0] = 'K';
    id[1] = 'E';
    id[2] = 'M';
    id[3] = (UINT8)((UINT16)HpkeKemType::P256 >> 8);
    id[4] = (UINT8)HpkeKemType::P256;

    Helper::LabeledExtract(prk, NULL, 0, id, sizeof(id), "dkp_prk", ikm, ikmlen);

    UINT8 cand[32];
    BOOL ok = FALSE;
    for ( INT32 i = 0; i < 256; i++ )
    {
        UINT8 counter = (UINT8)i;
        if ( !Helper::LabeledExpand(cand, 32, prk, id, sizeof(id), "candidate", &counter, sizeof(counter)) )
        {
            break;
        }

        if ( CEcdh<P256>::PrivateKeyToPublicKey(pk, cand) )
        {
            memcpy(sk, cand, 32);
            ok = TRUE;
            break;
        }
    }
    if ( !ok )
    {
        secure_zero(sk, 32);
        secure_zero(pk, 65);
    }
    secure_zero(cand, sizeof(cand));
    secure_zero(prk, sizeof(prk));
    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P256, HpkeKdfType::Sha256>::Encap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske)
{
    UINT8 dh[32];
    UINT8 ctx[130];

    if ( !CEcdh<P256>::PrivateKeyToPublicKey(enc, ske) )
    {
        return FALSE;
    }

    if ( !CEcdh<P256>::GetSharedSecret(dh, ske, pkr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 65);
    memcpy(ctx + 65, pkr, 65);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P256, HpkeKdfType::Sha256>::Decap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr)
{
    UINT8 dh[32];
    UINT8 pkr[65];
    UINT8 ctx[130];

    if ( !CEcdh<P256>::GetSharedSecret(dh, skr, enc) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    if ( !CEcdh<P256>::PrivateKeyToPublicKey(pkr, skr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 65);
    memcpy(ctx + 65, pkr, 65);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P256, HpkeKdfType::Sha256>::AuthEncap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske,
    const UINT8 * sks)
{
    if ( !CEcdh<EcCurve::P256>::PrivateKeyToPublicKey(enc, ske) )
    {
        return FALSE;
    }

    UINT8 dh[64];
    if ( !CEcdh<EcCurve::P256>::GetSharedSecret(dh, ske, pkr) ||
         !CEcdh<EcCurve::P256>::GetSharedSecret(dh + 32, sks, pkr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pks[65];
    if ( !CEcdh<EcCurve::P256>::PrivateKeyToPublicKey(pks, sks) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[195];
    memcpy(ctx, enc, 65);
    memcpy(ctx + 65, pkr, 65);
    memcpy(ctx + 130, pks, 65);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P256, HpkeKdfType::Sha256>::AuthDecap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr,
    const UINT8 * pks)
{
    UINT8 dh[64];
    if ( !CEcdh<EcCurve::P256>::GetSharedSecret(dh, skr, enc) ||
         !CEcdh<EcCurve::P256>::GetSharedSecret(dh + 32, skr, pks) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pkr[65];
    if ( !CEcdh<EcCurve::P256>::PrivateKeyToPublicKey(pkr, skr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[195];
    memcpy(ctx, enc, 65);
    memcpy(ctx + 65, pkr, 65);
    memcpy(ctx + 130, pks, 65);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

/* ==== P384 ================================================================ */

template<>
BOOL HpkeKemBase<HpkeKemType::P384, HpkeKdfType::Sha384>::DeriveKeyPair(
    UINT8 * sk,
    UINT8 * pk,
    const UINT8 * ikm,
    SIZE_T ikmlen)
{
    UINT8 prk[48];
    UINT8 id[5];
    id[0] = 'K';
    id[1] = 'E';
    id[2] = 'M';
    id[3] = (UINT8)((UINT16)HpkeKemType::P384 >> 8);
    id[4] = (UINT8)HpkeKemType::P384;

    Helper::LabeledExtract(prk, NULL, 0, id, sizeof(id), "dkp_prk", ikm, ikmlen);

    UINT8 cand[48];
    BOOL ok = FALSE;
    for ( INT32 i = 0; i < 256; i++ )
    {
        UINT8 counter = (UINT8)i;
        if ( !Helper::LabeledExpand(
                        cand, 48,
                        prk,
                        id, sizeof(id),
                        "candidate",
                        &counter, sizeof(counter)) )
        {
            break;
        }

        if ( CEcdh<P384>::PrivateKeyToPublicKey(pk, cand) )
        {
            memcpy(sk, cand, 48);
            ok = TRUE;
            break;
        }
    }
    if ( !ok )
    {
        secure_zero(sk, 48);
        secure_zero(pk, 97);
    }
    secure_zero(cand, sizeof(cand));
    secure_zero(prk, sizeof(prk));
    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P384, HpkeKdfType::Sha384>::Encap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske)
{
    UINT8 dh[48];
    UINT8 ctx[194];

    if ( !CEcdh<P384>::PrivateKeyToPublicKey(enc, ske) )
    {
        return FALSE;
    }

    if ( !CEcdh<P384>::GetSharedSecret(dh, ske, pkr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 97);
    memcpy(ctx + 97, pkr, 97);

    BOOL ok = ExtractAndExpand(secret, 48, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P384, HpkeKdfType::Sha384>::Decap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr)
{
    UINT8 dh[48];
    UINT8 pkr[97];
    UINT8 ctx[194];

    if ( !CEcdh<P384>::GetSharedSecret(dh, skr, enc) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    if ( !CEcdh<P384>::PrivateKeyToPublicKey(pkr, skr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 97);
    memcpy(ctx + 97, pkr, 97);

    BOOL ok = ExtractAndExpand(secret, 48, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P384, HpkeKdfType::Sha384>::AuthEncap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske,
    const UINT8 * sks)
{
    if ( !CEcdh<EcCurve::P384>::PrivateKeyToPublicKey(enc, ske) )
    {
        return FALSE;
    }

    UINT8 dh[96];
    if ( !CEcdh<EcCurve::P384>::GetSharedSecret(dh, ske, pkr) ||
         !CEcdh<EcCurve::P384>::GetSharedSecret(dh + 48, sks, pkr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pks[97];
    if ( !CEcdh<EcCurve::P384>::PrivateKeyToPublicKey(pks, sks) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[291];
    memcpy(ctx, enc, 97);
    memcpy(ctx + 97, pkr, 97);
    memcpy(ctx + 194, pks, 97);

    BOOL ok = ExtractAndExpand(secret, 48, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P384, HpkeKdfType::Sha384>::AuthDecap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr,
    const UINT8 * pks)
{
    UINT8 dh[96];
    if ( !CEcdh<EcCurve::P384>::GetSharedSecret(dh, skr, enc) ||
         !CEcdh<EcCurve::P384>::GetSharedSecret(dh + 48, skr, pks) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pkr[97];
    if ( !CEcdh<EcCurve::P384>::PrivateKeyToPublicKey(pkr, skr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[291];
    memcpy(ctx, enc, 97);
    memcpy(ctx + 97, pkr, 97);
    memcpy(ctx + 194, pks, 97);

    BOOL ok = ExtractAndExpand(secret, 48, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

/* ==== P521 ================================================================ */

template<>
BOOL HpkeKemBase<HpkeKemType::P521, HpkeKdfType::Sha512>::DeriveKeyPair(
    UINT8 * sk,
    UINT8 * pk,
    const UINT8 * ikm,
    SIZE_T ikmlen)
{
    UINT8 prk[64];
    UINT8 id[5];
    id[0] = 'K';
    id[1] = 'E';
    id[2] = 'M';
    id[3] = (UINT8)((UINT16)HpkeKemType::P521 >> 8);
    id[4] = (UINT8)HpkeKemType::P521;

    Helper::LabeledExtract(prk, NULL, 0, id, sizeof(id), "dkp_prk", ikm, ikmlen);

    UINT8 cand[66];
    BOOL ok = FALSE;
    for ( INT32 i = 0; i < 256; i++ )
    {
        UINT8 counter = (UINT8)i;
        if ( !Helper::LabeledExpand(
                        cand, 66,
                        prk,
                        id, sizeof(id),
                        "candidate",
                        &counter, sizeof(counter)) )
        {
            break;
        }

        cand[0] &= 0x01;

        if ( CEcdh<P521>::PrivateKeyToPublicKey(pk, cand) )
        {
            memcpy(sk, cand, 66);
            ok = TRUE;
            break;
        }
    }
    if ( !ok )
    {
        secure_zero(sk, 66);
        secure_zero(pk, 133);
    }
    secure_zero(cand, sizeof(cand));
    secure_zero(prk, sizeof(prk));
    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P521, HpkeKdfType::Sha512>::Encap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske)
{
    UINT8 dh[66];
    UINT8 ctx[266];

    if ( !CEcdh<P521>::PrivateKeyToPublicKey(enc, ske) )
    {
        return FALSE;
    }

    if ( !CEcdh<P521>::GetSharedSecret(dh, ske, pkr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 133);
    memcpy(ctx + 133, pkr, 133);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P521, HpkeKdfType::Sha512>::Decap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr)
{
    UINT8 dh[66];
    UINT8 pkr[133];
    UINT8 ctx[266];

    if ( !CEcdh<P521>::GetSharedSecret(dh, skr, enc) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    if ( !CEcdh<P521>::PrivateKeyToPublicKey(pkr, skr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 133);
    memcpy(ctx + 133, pkr, 133);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P521, HpkeKdfType::Sha512>::AuthEncap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske,
    const UINT8 * sks)
{
    if ( !CEcdh<EcCurve::P521>::PrivateKeyToPublicKey(enc, ske) )
    {
        return FALSE;
    }

    UINT8 dh[132];
    if ( !CEcdh<EcCurve::P521>::GetSharedSecret(dh, ske, pkr) ||
         !CEcdh<EcCurve::P521>::GetSharedSecret(dh + 66, sks, pkr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pks[133];
    if ( !CEcdh<EcCurve::P521>::PrivateKeyToPublicKey(pks, sks) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[399];
    memcpy(ctx, enc, 133);
    memcpy(ctx + 133, pkr, 133);
    memcpy(ctx + 266, pks, 133);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::P521, HpkeKdfType::Sha512>::AuthDecap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr,
    const UINT8 * pks)
{
    UINT8 dh[132];
    if ( !CEcdh<EcCurve::P521>::GetSharedSecret(dh, skr, enc) ||
         !CEcdh<EcCurve::P521>::GetSharedSecret(dh + 66, skr, pks) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pkr[133];
    if ( !CEcdh<EcCurve::P521>::PrivateKeyToPublicKey(pkr, skr) )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[399];
    memcpy(ctx, enc, 133);
    memcpy(ctx + 133, pkr, 133);
    memcpy(ctx + 266, pks, 133);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}


/* ==== X25519 ============================================================== */

template<>
BOOL HpkeKemBase<HpkeKemType::X25519, HpkeKdfType::Sha256>::DeriveKeyPair(
    UINT8 * sk,
    UINT8 * pk,
    const UINT8 * ikm,
    SIZE_T ikmlen)
{
    UINT8 prk[32];
    UINT8 id[5];
    id[0] = 'K';
    id[1] = 'E';
    id[2] = 'M';
    id[3] = (UINT8)((UINT16)HpkeKemType::X25519 >> 8);
    id[4] = (UINT8)HpkeKemType::X25519;

    Helper::LabeledExtract(prk, NULL, 0, id, sizeof(id), "dkp_prk", ikm, ikmlen);

    BOOL ok = Helper::LabeledExpand(sk, 32, prk, id, sizeof(id), "sk", NULL, 0);

    if ( ok )
    {
        CX25519::PrivateKeyToPublicKey(pk, sk);
    }
    else
    {
        secure_zero(sk, 32);
        secure_zero(pk, 32);
    }

    secure_zero(prk, sizeof(prk));
    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X25519, HpkeKdfType::Sha256>::Encap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske)
{
    UINT8 dh[32];
    UINT8 ctx[64];

    CX25519::PrivateKeyToPublicKey(enc, ske);
    CX25519::GetSharedSecret(dh, ske, pkr);

    UINT8 nonzero = 0;
    for ( SIZE_T i = 0; i < sizeof(dh); i++ )
    {
        nonzero |= dh[i];
    }

    if ( nonzero == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 32);
    memcpy(ctx + 32, pkr, 32);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X25519, HpkeKdfType::Sha256>::Decap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr)
{
    UINT8 dh[32];
    UINT8 pkr[32];
    UINT8 ctx[64];

    CX25519::GetSharedSecret(dh, skr, enc);

    UINT8 nonzero = 0;
    for ( SIZE_T i = 0; i < sizeof(dh); i++ )
    {
        nonzero |= dh[i];
    }

    if ( nonzero == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    CX25519::PrivateKeyToPublicKey(pkr, skr);

    memcpy(ctx, enc, 32);
    memcpy(ctx + 32, pkr, 32);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X25519, HpkeKdfType::Sha256>::AuthEncap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske,
    const UINT8 * sks)
{
    CX25519::PrivateKeyToPublicKey(enc, ske);

    UINT8 dh[64];
    CX25519::GetSharedSecret(dh, ske, pkr);
    CX25519::GetSharedSecret(dh + 32, sks, pkr);

    UINT8 pks[32];
    CX25519::PrivateKeyToPublicKey(pks, sks);

    UINT8 nonzero1 = 0;
    UINT8 nonzero2 = 0;

    for ( SIZE_T i = 0; i < 32; i++ )
    {
        nonzero1 |= dh[i];
        nonzero2 |= dh[i + 32];
    }

    if ( nonzero1 == 0 || nonzero2 == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[96];
    memcpy(ctx, enc, 32);
    memcpy(ctx + 32, pkr, 32);
    memcpy(ctx + 64, pks, 32);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X25519, HpkeKdfType::Sha256>::AuthDecap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr,
    const UINT8 * pks)
{
    UINT8 dh[64];
    CX25519::GetSharedSecret(dh, skr, enc);
    CX25519::GetSharedSecret(dh + 32, skr, pks);

    UINT8 nonzero1 = 0;
    UINT8 nonzero2 = 0;

    for ( SIZE_T i = 0; i < 32; i++ )
    {
        nonzero1 |= dh[i];
        nonzero2 |= dh[i + 32];
    }

    if ( nonzero1 == 0 || nonzero2 == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pkr[32];
    CX25519::PrivateKeyToPublicKey(pkr, skr);

    UINT8 ctx[96];
    memcpy(ctx, enc, 32);
    memcpy(ctx + 32, pkr, 32);
    memcpy(ctx + 64, pks, 32);

    BOOL ok = ExtractAndExpand(secret, 32, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

/* ==== X448 ================================================================ */

template<>
BOOL HpkeKemBase<HpkeKemType::X448, HpkeKdfType::Sha512>::DeriveKeyPair(
    UINT8 * sk,
    UINT8 * pk,
    const UINT8 * ikm,
    SIZE_T ikmlen)
{
    UINT8 prk[64];
    UINT8 id[5];
    id[0] = 'K';
    id[1] = 'E';
    id[2] = 'M';
    id[3] = (UINT8)((UINT16)HpkeKemType::X448 >> 8);
    id[4] = (UINT8)HpkeKemType::X448;

    Helper::LabeledExtract(prk, NULL, 0, id, sizeof(id), "dkp_prk", ikm, ikmlen);

    BOOL ok = Helper::LabeledExpand(sk, 56, prk, id, sizeof(id), "sk", NULL, 0);

    if ( ok )
    {
        CX448::PrivateKeyToPublicKey(pk, sk);
    }
    else
    {
        secure_zero(sk, 56);
        secure_zero(pk, 56);
    }

    secure_zero(prk, sizeof(prk));
    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X448, HpkeKdfType::Sha512>::Encap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske)
{
    UINT8 dh[56];
    UINT8 ctx[112];

    CX448::PrivateKeyToPublicKey(enc, ske);
    CX448::GetSharedSecret(dh, ske, pkr);

    UINT8 nonzero = 0;
    for ( SIZE_T i = 0; i < sizeof(dh); i++ )
    {
        nonzero |= dh[i];
    }

    if ( nonzero == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    memcpy(ctx, enc, 56);
    memcpy(ctx + 56, pkr, 56);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X448, HpkeKdfType::Sha512>::Decap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr)
{
    UINT8 dh[56];
    UINT8 pkr[56];
    UINT8 ctx[112];

    CX448::GetSharedSecret(dh, skr, enc);

    UINT8 nonzero = 0;
    for ( SIZE_T i = 0; i < sizeof(dh); i++ )
    {
        nonzero |= dh[i];
    }

    if ( nonzero == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    CX448::PrivateKeyToPublicKey(pkr, skr);

    memcpy(ctx, enc, 56);
    memcpy(ctx + 56, pkr, 56);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X448, HpkeKdfType::Sha512>::AuthEncap(
    UINT8 * enc,
    UINT8 * secret,
    const UINT8 * pkr,
    const UINT8 * ske,
    const UINT8 * sks)
{
    CX448::PrivateKeyToPublicKey(enc, ske);

    UINT8 dh[112];
    CX448::GetSharedSecret(dh, ske, pkr);
    CX448::GetSharedSecret(dh + 56, sks, pkr);

    UINT8 pks[56];
    CX448::PrivateKeyToPublicKey(pks, sks);

    UINT8 nonzero1 = 0;
    UINT8 nonzero2 = 0;

    for ( SIZE_T i = 0; i < 56; i++ )
    {
        nonzero1 |= dh[i];
        nonzero2 |= dh[i + 56];
    }

    if ( nonzero1 == 0 || nonzero2 == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 ctx[168];
    memcpy(ctx, enc, 56);
    memcpy(ctx + 56, pkr, 56);
    memcpy(ctx + 112, pks, 56);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

template<>
BOOL HpkeKemBase<HpkeKemType::X448, HpkeKdfType::Sha512>::AuthDecap(
    UINT8 * secret,
    const UINT8 * enc,
    const UINT8 * skr,
    const UINT8 * pks)
{
    UINT8 dh[112];
    CX448::GetSharedSecret(dh, skr, enc);
    CX448::GetSharedSecret(dh + 56, skr, pks);

    UINT8 nonzero1 = 0;
    UINT8 nonzero2 = 0;

    for ( SIZE_T i = 0; i < 56; i++ )
    {
        nonzero1 |= dh[i];
        nonzero2 |= dh[i + 56];
    }

    if ( nonzero1 == 0 || nonzero2 == 0 )
    {
        secure_zero(dh, sizeof(dh));
        return FALSE;
    }

    UINT8 pkr[56];
    CX448::PrivateKeyToPublicKey(pkr, skr);

    UINT8 ctx[168];
    memcpy(ctx, enc, 56);
    memcpy(ctx + 56, pkr, 56);
    memcpy(ctx + 112, pks, 56);

    BOOL ok = ExtractAndExpand(secret, 64, dh, sizeof(dh), ctx, sizeof(ctx));

    secure_zero(dh, sizeof(dh));

    return ok;
}

/* == AEAD ================================================================== */

/* ==== AES128GCM =========================================================== */

template<>
BOOL HpkeAeadBase<HpkeAeadType::Aes128Gcm>::Seal(
    UINT8 * cipher,
    const UINT8 * plain,
    SIZE_T plainlen,
    const UINT8 * key,
    const UINT8 * nonce,
    const UINT8 * aad,
    SIZE_T aadlen)
{
    CAesGcm aes;

    aes.SetKeys(key, Aead::KEY_SIZE);
    aes.Init(nonce, Aead::NONCE_SIZE, aad, aadlen);
    aes.Encrypt(cipher, plain, plainlen);
    aes.Finalize();
    aes.GetTag(cipher + plainlen);

    return TRUE;
}
 
template<>
BOOL HpkeAeadBase<HpkeAeadType::Aes128Gcm>::Open(
    UINT8 * plain,
    const UINT8 * cipher,
    SIZE_T cipherlen,
    const UINT8 * key,
    const UINT8 * nonce,
    const UINT8 * aad,
    SIZE_T aadlen)
{
    if ( cipherlen < Aead::TAG_SIZE )
    {
        return FALSE;
    }

    SIZE_T plainlen = cipherlen - Aead::TAG_SIZE;

    CAesGcm aes;

    aes.SetKeys(key, Aead::KEY_SIZE);
    aes.Init(nonce, Aead::NONCE_SIZE, aad, aadlen);
    aes.SetTag(cipher + plainlen);
    aes.Decrypt(plain, cipher, plainlen);
    aes.Finalize();
    BOOL ok = aes.CheckTag();

    if ( !ok )
    {
        secure_zero(plain, plainlen);
    }

    return ok;
}

/* ==== AES256GCM =========================================================== */

template<>
BOOL HpkeAeadBase<HpkeAeadType::Aes256Gcm>::Seal(
    UINT8 * cipher,
    const UINT8 * plain,
    SIZE_T plainlen,
    const UINT8 * key,
    const UINT8 * nonce,
    const UINT8 * aad,
    SIZE_T aadlen)
{
    CAesGcm aes;

    aes.SetKeys(key, Aead::KEY_SIZE);
    aes.Init(nonce, Aead::NONCE_SIZE, aad, aadlen);
    aes.Encrypt(cipher, plain, plainlen);
    aes.Finalize();
    aes.GetTag(cipher + plainlen);

    return TRUE;
}

template<>
BOOL HpkeAeadBase<HpkeAeadType::Aes256Gcm>::Open(
    UINT8 * plain,
    const UINT8 * cipher,
    SIZE_T cipherlen,
    const UINT8 * key,
    const UINT8 * nonce,
    const UINT8 * aad,
    SIZE_T aadlen)
{
    if ( cipherlen < Aead::TAG_SIZE )
    {
        return FALSE;
    }

    SIZE_T plainlen = cipherlen - Aead::TAG_SIZE;

    CAesGcm aes;

    aes.SetKeys(key, Aead::KEY_SIZE);
    aes.Init(nonce, Aead::NONCE_SIZE, aad, aadlen);
    aes.SetTag(cipher + plainlen);
    aes.Decrypt(plain, cipher, plainlen);
    aes.Finalize();
    BOOL ok = aes.CheckTag();

    if ( !ok )
    {
        secure_zero(plain, plainlen);
    }

    return ok;
}

/* ==== ChaCha20-Poly1305 =================================================== */

template<>
BOOL HpkeAeadBase<HpkeAeadType::ChaCha20Poly1305>::Seal(
    UINT8 * cipher,
    const UINT8 * plain,
    SIZE_T plainlen,
    const UINT8 * key,
    const UINT8 * nonce,
    const UINT8 * aad,
    SIZE_T aadlen)
{
    CChacha20Poly1305 chacha;

    chacha.Initialize(key, nonce);
    chacha.UpdateAad(aad, aadlen);
    chacha.Encrypt(cipher, plain, plainlen);
    chacha.Finish(cipher + plainlen);

    return TRUE;
}

template<>
BOOL HpkeAeadBase<HpkeAeadType::ChaCha20Poly1305>::Open(
    UINT8 * plain,
    const UINT8 * cipher,
    SIZE_T cipherlen,
    const UINT8 * key,
    const UINT8 * nonce,
    const UINT8 * aad,
    SIZE_T aadlen)
{
    if ( cipherlen < Aead::TAG_SIZE )
    {
        return FALSE;
    }

    SIZE_T plainlen = cipherlen - Aead::TAG_SIZE;

    CChacha20Poly1305 chacha;

    chacha.Initialize(key, nonce);
    chacha.UpdateAad(aad, aadlen);
    BOOL ok = chacha.VerifyAndDecrypt(plain, cipher, plainlen, cipher + plainlen);

    if ( !ok )
    {
        secure_zero(plain, plainlen);
    }

    return ok;
}

/* ========================================================================== */

