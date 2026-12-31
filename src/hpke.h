/* ========================================================================== */
/**
 * @file    hpke.h
 * @brief   HPKE class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_HPKE_H_)
#define _HPKE_H_

#include "hmac.h"
#include "sha256.h"
#include "sha384.h"
#include "sha512.h"
#include "secure.h"

enum class HpkeMode : UINT8
{
    Base    = 0x00,
    Psk     = 0x01,
    Auth    = 0x02,
    AuthPsk = 0x03
};

enum class HpkeKemType : UINT16
{
    P256   = 0x0010,
    P384   = 0x0011,
    P521   = 0x0012,
    X25519 = 0x0020,
    X448   = 0x0021
};

enum class HpkeKdfType : UINT16
{
    Sha256 = 0x0001,
    Sha384 = 0x0002,
    Sha512 = 0x0003
};

enum class HpkeAeadType : UINT16
{
    Aes128Gcm        = 0x0001,
    Aes256Gcm        = 0x0002,
    ChaCha20Poly1305 = 0x0003,
    ExportOnly       = 0xffff
};

/* ========================================================================== */

template<HpkeKdfType KDFTYPE>
struct HpkeKdfTraits;

template<>
struct HpkeKdfTraits<HpkeKdfType::Sha256>
{
    using KdfHash = CSha256;

    static constexpr SIZE_T HASH_SIZE = 32;
};

template<>
struct HpkeKdfTraits<HpkeKdfType::Sha384>
{
    using KdfHash = CSha384;

    static constexpr SIZE_T HASH_SIZE = 48;
};

template<>
struct HpkeKdfTraits<HpkeKdfType::Sha512>
{
    using KdfHash = CSha512;

    static constexpr SIZE_T HASH_SIZE = 64;
};

/* ========================================================================== */

template<HpkeKdfType KDF>
class HpkeHelper
{
    using Hash = typename HpkeKdfTraits<KDF>::KdfHash;
    using Hmac = CHmac<Hash>;

public:
    static VOID LabeledExtract(
        UINT8 * prk,
        const UINT8 * salt,
        SIZE_T saltlen,
        const UINT8 * suiteid,
        SIZE_T suiteidlen,
        const CHAR8 * label,
        const UINT8 * ikm,
        SIZE_T ikmlen)
    {
        Hmac hmac;
        if ( salt != NULL && saltlen > 0 )
        {
            hmac.Initialize(salt, saltlen);
        }
        else
        {
            UINT8 zero[Hmac::HashSize] = { 0 };
            hmac.Initialize(zero, sizeof(zero));
        }
        hmac.Update((const UINT8 *)m_id, sizeof(m_id) - 1);
        hmac.Update(suiteid, suiteidlen);
        hmac.Update((const UINT8 *)label, _strlen(label));
        hmac.Update(ikm, ikmlen);
        hmac.Finish(prk);
    }

    static BOOL LabeledExpand(
        UINT8 * out,
        SIZE_T outlen,
        const UINT8 * prk,
        const UINT8 * suiteid,
        SIZE_T suiteidlen,
        const CHAR8 * label,
        const UINT8 * info,
        SIZE_T infolen)
    {
        if ( outlen > 65535 || outlen > 255 * Hmac::HashSize )
        {
            return FALSE;
        }

        UINT8 buf[Hmac::HashSize];
        UINT8 len[2];
        SIZE_T buflen = 0;
        UINT8 counter = 1;

        len[0] = (UINT8)(outlen >> 8);
        len[1] = (UINT8)outlen;

        while ( outlen > 0 )
        {
            Hmac hmac;

            hmac.Initialize(prk, Hmac::HashSize);
            hmac.Update(buf, buflen);
            hmac.Update(len, sizeof(len));
            hmac.Update((const UINT8 *)m_id, sizeof(m_id) - 1);
            hmac.Update(suiteid, suiteidlen);
            hmac.Update((const UINT8 *)label, _strlen(label));
            hmac.Update(info, infolen);
            hmac.Update(&counter, sizeof(counter));
            if ( outlen >= Hmac::HashSize )
            {
                hmac.Finish(buf);
                memcpy(out, buf, Hmac::HashSize);
                outlen -= Hmac::HashSize;
                out += Hmac::HashSize;
                buflen = Hmac::HashSize;
                counter++;
            }
            else
            {
                hmac.Finish(buf);
                memcpy(out, buf, outlen);
                outlen = 0;
            }
        }

        secure_zero(buf, sizeof(buf));

        return TRUE;
    }

private:
    static SIZE_T _strlen(const CHAR8 * s)
    {
        SIZE_T n = 0;
        while ( *s++ ) n++;
        return n;
    }
    static constexpr CHAR8 m_id[] = "HPKE-v1";
};

/* ========================================================================== */

template<HpkeKemType KEM, HpkeKdfType KDF>
struct HpkeKemBase
{
    using Kdf = HpkeKdfTraits<KDF>;
    using Helper = HpkeHelper<KDF>;

public:
    static BOOL DeriveKeyPair(UINT8 * sk, UINT8 * pk, const UINT8 * ikm, SIZE_T ikmlen);
    static BOOL Encap( UINT8 * enc, UINT8 * secret, const UINT8 * pkr, const UINT8 * ske);
    static BOOL Decap(UINT8 * secret, const UINT8 * enc, const UINT8 * skr);
    static BOOL AuthEncap(
        UINT8 * enc,
        UINT8 * secret,
        const UINT8 * pkr,
        const UINT8 * ske,
        const UINT8 * sks);
    static BOOL AuthDecap(
        UINT8 * secret,
        const UINT8 * enc,
        const UINT8 * skr,
        const UINT8 * pks);

private:
    static BOOL ExtractAndExpand(
        UINT8 * secret,
        SIZE_T secretlen,
        const UINT8 * dh,
        SIZE_T dhlen,
        const UINT8 * ctx,
        SIZE_T ctxlen)
    {
        UINT8 prk[Kdf::HASH_SIZE];
        UINT8 id[5];
        id[0] = 'K';
        id[1] = 'E';
        id[2] = 'M';
        id[3] = (UINT8)((UINT16)KEM >> 8);
        id[4] = (UINT8)KEM;

        Helper::LabeledExtract(prk, NULL, 0, id, sizeof(id), "eae_prk", dh, dhlen);
        BOOL ok = Helper::LabeledExpand(secret, secretlen, prk, id, sizeof(id), "shared_secret", ctx, ctxlen);
        if ( !ok ){
            secure_zero(secret, secretlen);
        }
        secure_zero(prk, sizeof(prk));
        return ok;
    }
};

/* ========================================================================== */

template<HpkeKemType KEM>
struct HpkeKemTraits
{
    static constexpr SIZE_T PUBLIC_KEY_SIZE  = 0;
    static constexpr SIZE_T PRIVATE_KEY_SIZE = 0;
    static constexpr SIZE_T SECRET_SIZE      = 0;
    static constexpr SIZE_T ENC_SIZE         = 0;
    static constexpr SIZE_T HASH_SIZE        = 0;

    static constexpr BOOL SUPPORTS_AUTH = FALSE;
};

template<>
struct HpkeKemTraits<HpkeKemType::P256> : HpkeKemBase<HpkeKemType::P256, HpkeKdfType::Sha256>
{
    static constexpr SIZE_T PUBLIC_KEY_SIZE  = 65;
    static constexpr SIZE_T PRIVATE_KEY_SIZE = 32;
    static constexpr SIZE_T SECRET_SIZE      = 32;
    static constexpr SIZE_T ENC_SIZE         = 65;
    static constexpr SIZE_T HASH_SIZE        = 32;

    static constexpr BOOL SUPPORTS_AUTH = TRUE;
};

template<>
struct HpkeKemTraits<HpkeKemType::P384> : HpkeKemBase<HpkeKemType::P384, HpkeKdfType::Sha384>
{
    static constexpr SIZE_T PUBLIC_KEY_SIZE  = 97;
    static constexpr SIZE_T PRIVATE_KEY_SIZE = 48;
    static constexpr SIZE_T SECRET_SIZE      = 48;
    static constexpr SIZE_T ENC_SIZE         = 97;
    static constexpr SIZE_T HASH_SIZE        = 48;

    static constexpr BOOL SUPPORTS_AUTH = TRUE;
};

template<>
struct HpkeKemTraits<HpkeKemType::P521> : HpkeKemBase<HpkeKemType::P521, HpkeKdfType::Sha512>
{
    static constexpr SIZE_T PUBLIC_KEY_SIZE  = 133;
    static constexpr SIZE_T PRIVATE_KEY_SIZE = 66;
    static constexpr SIZE_T SECRET_SIZE      = 64;
    static constexpr SIZE_T ENC_SIZE         = 133;
    static constexpr SIZE_T HASH_SIZE        = 64;

    static constexpr BOOL SUPPORTS_AUTH = TRUE;
};

template<>
struct HpkeKemTraits<HpkeKemType::X25519> : HpkeKemBase<HpkeKemType::X25519, HpkeKdfType::Sha256>
{
    static constexpr SIZE_T PUBLIC_KEY_SIZE  = 32;
    static constexpr SIZE_T PRIVATE_KEY_SIZE = 32;
    static constexpr SIZE_T SECRET_SIZE      = 32;
    static constexpr SIZE_T ENC_SIZE         = 32;
    static constexpr SIZE_T HASH_SIZE        = 32;

    static constexpr BOOL SUPPORTS_AUTH = TRUE;
};

template<>
struct HpkeKemTraits<HpkeKemType::X448> : HpkeKemBase<HpkeKemType::X448, HpkeKdfType::Sha512>
{
    static constexpr SIZE_T PUBLIC_KEY_SIZE  = 56;
    static constexpr SIZE_T PRIVATE_KEY_SIZE = 56;
    static constexpr SIZE_T SECRET_SIZE      = 64;
    static constexpr SIZE_T ENC_SIZE         = 56;
    static constexpr SIZE_T HASH_SIZE        = 64;

    static constexpr BOOL SUPPORTS_AUTH = TRUE;
};

/* ========================================================================== */

template<HpkeAeadType AEAD>
struct HpkeAeadTraits;

template<HpkeAeadType AEAD>
struct HpkeAeadBase
{
    using Aead = HpkeAeadTraits<AEAD>;

    static BOOL Seal(
        UINT8 * cipher,
        const UINT8 * plain,
        SIZE_T plainlen,
        const UINT8 * key,
        const UINT8 * nonce,
        const UINT8 * aad,
        SIZE_T aadlen);

    static BOOL Open(
        UINT8 * plain,
        const UINT8 * cipher,
        SIZE_T cipherlen,
        const UINT8 * key,
        const UINT8 * nonce,
        const UINT8 * aad,
        SIZE_T aadlen);
};

template<>
struct HpkeAeadTraits<HpkeAeadType::Aes128Gcm> : HpkeAeadBase<HpkeAeadType::Aes128Gcm>
{
    static constexpr SIZE_T KEY_SIZE   = 16;
    static constexpr SIZE_T NONCE_SIZE = 12;
    static constexpr SIZE_T TAG_SIZE   = 16;
};

template<>
struct HpkeAeadTraits<HpkeAeadType::Aes256Gcm> : HpkeAeadBase<HpkeAeadType::Aes256Gcm>
{
    static constexpr SIZE_T KEY_SIZE   = 32;
    static constexpr SIZE_T NONCE_SIZE = 12;
    static constexpr SIZE_T TAG_SIZE   = 16;
};

template<>
struct HpkeAeadTraits<HpkeAeadType::ChaCha20Poly1305> : HpkeAeadBase<HpkeAeadType::ChaCha20Poly1305>
{
    static constexpr SIZE_T KEY_SIZE   = 32;
    static constexpr SIZE_T NONCE_SIZE = 12;
    static constexpr SIZE_T TAG_SIZE   = 16;
};

template<>
struct HpkeAeadTraits<HpkeAeadType::ExportOnly>
{
    static constexpr SIZE_T KEY_SIZE   = 0;
    static constexpr SIZE_T NONCE_SIZE = 0;
    static constexpr SIZE_T TAG_SIZE   = 0;
};

/* ========================================================================== */

template<HpkeKemType KEM, HpkeKdfType KDF, HpkeAeadType AEAD>
class CHpke
{
    using Kem = HpkeKemTraits<KEM>;
    using Kdf = HpkeKdfTraits<KDF>;
    using Aead = HpkeAeadTraits<AEAD>;
    using Helper = HpkeHelper<KDF>;

public:
    static constexpr SIZE_T NK = Aead::KEY_SIZE;
    static constexpr SIZE_T NN = Aead::NONCE_SIZE;
    static constexpr SIZE_T NH = Kdf::HASH_SIZE;
    static constexpr SIZE_T NE = Kem::ENC_SIZE;

    CHpke() { Clear(); }
    ~CHpke() { Clear(); }

    CHpke(const CHpke &) = delete;
    CHpke &operator=(const CHpke &) = delete;

    static BOOL DeriveKeyPair(UINT8 * sk, UINT8 * pk, const UINT8 * ikm, SIZE_T ikmlen)
    {
        return Kem::DeriveKeyPair(sk, pk, ikm, ikmlen);
    }
    BOOL SetupSender(
        HpkeMode mode,
        UINT8 enc[NE],
        const UINT8 pkr[Kem::PUBLIC_KEY_SIZE],
        const UINT8 ske[Kem::PRIVATE_KEY_SIZE],
        const UINT8 * info,
        SIZE_T infolen,
        const UINT8 * psk = NULL,
        SIZE_T psklen = 0,
        const UINT8 * pskid = NULL,
        SIZE_T pskidlen = 0,
        const UINT8 * sks = NULL)
    {
        Clear();

        UINT8 sharedsecret[Kem::SECRET_SIZE];
        BOOL ok = FALSE;

        switch ( mode )
        {
            case HpkeMode::Base:
            case HpkeMode::Psk:
                ok = Kem::Encap(enc, sharedsecret, pkr, ske);
                break;

            case HpkeMode::Auth:
            case HpkeMode::AuthPsk:
                if ( Kem::SUPPORTS_AUTH )
                {
                    if ( sks != NULL )
                    {
                        ok = Kem::AuthEncap(enc, sharedsecret, pkr, ske, sks);
                    }
                }
                break;

            default:
                break;
        }

        if ( ok )
        {
            ok = KeySchedule(mode, sharedsecret, info, infolen, psk, psklen, pskid, pskidlen);
            m_role = Sender;
        }

        secure_zero(sharedsecret, sizeof(sharedsecret));

        if ( !ok )
        {
            Clear();
        }

        return ok;
    }

    BOOL SetupReceiver(
        HpkeMode mode,
        const UINT8 enc[NE],
        const UINT8 skr[Kem::PRIVATE_KEY_SIZE],
        const UINT8 * info,
        SIZE_T infolen,
        const UINT8 * psk = NULL,
        SIZE_T psklen = 0,
        const UINT8 * pskid = NULL,
        SIZE_T pskidlen = 0,
        const UINT8 * pks = NULL)
    {
        Clear();

        UINT8 sharedsecret[Kem::SECRET_SIZE];
        BOOL ok = FALSE;

        switch ( mode )
        {
            case HpkeMode::Base:
            case HpkeMode::Psk:
                ok = Kem::Decap(sharedsecret, enc, skr);
                break;

            case HpkeMode::Auth:
            case HpkeMode::AuthPsk:
                if ( Kem::SUPPORTS_AUTH )
                {
                    if ( pks != NULL )
                    {
                        ok = Kem::AuthDecap(sharedsecret, enc, skr, pks);
                    }
                }
                break;

            default:
                break;
        }

        if ( ok )
        {
            ok = KeySchedule(mode, sharedsecret, info, infolen, psk, psklen, pskid, pskidlen);
            m_role = Receiver;
        }

        secure_zero(sharedsecret, sizeof(sharedsecret));

        if ( !ok )
        {
            Clear();
        }

        return ok;
    }

    BOOL Seal(
        UINT8 * cipher,
        const UINT8 * plain,
        SIZE_T plainlen,
        const UINT8 * aad,
        SIZE_T aadlen)
    {
        if ( m_role != Sender )
        {
            return FALSE;
        }

        if ( AEAD == HpkeAeadType::ExportOnly )
        {
            return FALSE;
        }
        if ( m_sequence == (UINT64)-1 )
        {
            return FALSE;
        }

        UINT8 nonce[NN];
        ComputeNonce(nonce);

        BOOL ok = Aead::Seal(cipher, plain, plainlen, m_key, nonce, aad, aadlen);

        secure_zero(nonce, sizeof(nonce));

        if ( ok )
        {
            ++m_sequence;
        }

        return ok;
    }

    BOOL Open(
        UINT8 * plain,
        const UINT8 * cipher,
        SIZE_T cipherlen,
        const UINT8 * aad,
        SIZE_T aadlen)
    {
        if ( m_role != Receiver )
        {
            return FALSE;
        }

        if ( AEAD == HpkeAeadType::ExportOnly )
        {
            return FALSE;
        }
        if ( m_sequence == (UINT64)-1 )
        {
            return FALSE;
        }

        UINT8 nonce[NN];
        ComputeNonce(nonce);

        BOOL ok = Aead::Open(plain, cipher, cipherlen, m_key, nonce, aad, aadlen);

        secure_zero(nonce, sizeof(nonce));

        if ( ok )
        {
            ++m_sequence;
        }

        return ok;
    }

    BOOL Export(
        UINT8 * out,
        SIZE_T outlen,
        const UINT8 * exporterctx,
        SIZE_T exporterctxlen)
    {
        if ( m_role == None )
        {
            return FALSE;
        }

        UINT8 id[10];
        id[0] = 'H';
        id[1] = 'P';
        id[2] = 'K';
        id[3] = 'E';
        id[4] = (UINT8)((UINT16)KEM >> 8);
        id[5] = (UINT8)KEM;
        id[6] = (UINT8)((UINT16)KDF >> 8);
        id[7] = (UINT8)KDF;
        id[8] = (UINT8)((UINT16)AEAD >> 8);
        id[9] = (UINT8)AEAD;

        return Helper::LabeledExpand(
            out,
            outlen,
            m_exportersecret,
            id,
            sizeof(id),
            "sec",
            exporterctx,
            exporterctxlen);
    }

private:
    VOID Clear()
    {
        m_role = None;
        secure_zero(m_key, sizeof(m_key));
        secure_zero(m_basenonce, sizeof(m_basenonce));
        secure_zero(m_exportersecret, sizeof(m_exportersecret));
        m_sequence = 0;
    }

    BOOL KeySchedule(
        HpkeMode mode,
        const UINT8 sharedsecret[Kem::SECRET_SIZE],
        const UINT8 * info,
        SIZE_T infolen,
        const UINT8 * psk,
        SIZE_T psklen,
        const UINT8 * pskid,
        SIZE_T pskidlen)
    {
        if ( !VerifyPskInputs(mode, psklen, pskidlen) )
        {
            return FALSE;
        }

        UINT8 id[10];
        id[0] = 'H';
        id[1] = 'P';
        id[2] = 'K';
        id[3] = 'E';
        id[4] = (UINT8)((UINT16)KEM >> 8);
        id[5] = (UINT8)KEM;
        id[6] = (UINT8)((UINT16)KDF >> 8);
        id[7] = (UINT8)KDF;
        id[8] = (UINT8)((UINT16)AEAD >> 8);
        id[9] = (UINT8)AEAD;

        UINT8 ctx[1 + NH * 2];
        ctx[0] = (UINT8)mode;
        Helper::LabeledExtract(ctx + 1, NULL, 0, id, sizeof(id), "psk_id_hash", pskid, pskidlen);
        Helper::LabeledExtract(ctx + 1 + NH, NULL, 0, id, sizeof(id), "info_hash", info, infolen);

        UINT8 secret[NH];
        Helper::LabeledExtract(secret, sharedsecret, Kem::SECRET_SIZE, id, sizeof(id), "secret", psk, psklen);

        BOOL ok =
            (Helper::LabeledExpand(m_key, NK, secret, id, sizeof(id), "key", ctx, sizeof(ctx)) &&
             Helper::LabeledExpand(m_basenonce, NN, secret, id, sizeof(id), "base_nonce", ctx, sizeof(ctx)) &&
             Helper::LabeledExpand(m_exportersecret, NH, secret, id, sizeof(id), "exp", ctx, sizeof(ctx)));
        secure_zero(secret, sizeof(secret));

        if ( !ok )
        {
            Clear();
            return FALSE;
        }

        m_sequence = 0;

        return TRUE;
    }

    BOOL VerifyPskInputs(HpkeMode mode, SIZE_T psklen, SIZE_T pskidlen)
    {
        BOOL hasPsk = (psklen > 0);
        BOOL hasPskId = (pskidlen > 0);

        if ( hasPsk != hasPskId )
        {
            return FALSE;
        }

        switch ( mode )
        {
            case HpkeMode::Base:
            case HpkeMode::Auth:
                return !hasPsk;

            case HpkeMode::Psk:
            case HpkeMode::AuthPsk:
                return hasPsk;

            default:
                return FALSE;
        }
    }

    VOID ComputeNonce(UINT8 nonce[NN])
    {
        memcpy(nonce, m_basenonce, NN);

        UINT64 seq = m_sequence;

        for ( SIZE_T i = 0; i < NN && i < 8; i++ )
        {
            nonce[NN - 1 - i] ^= (UINT8)seq;
            seq >>= 8;
        }
    }

    UINT8 m_key[NK ? NK : 1];
    UINT8 m_basenonce[NN ? NN : 1];
    UINT8 m_exportersecret[NH];

    UINT64 m_sequence;

    enum { None, Sender, Receiver } m_role;
};

#endif // _HPKE_H_

