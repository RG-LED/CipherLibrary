/* ========================================================================== */
/**
 * @file    slhdsahash.h
 * @brief   SLH-DSA hash class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_SLHDSAHASH_H_)
#define _SLHDSAHASH_H_

#include "BasicDefs.h"
#include "slhdsadefs.h"
#include "shake256.h"
#include "sha256.h"
#include "hmacsha256.h"
#include "hmacsha512.h"
#include "sha512.h"

#define USE_SHAKESHORT  1

template<SlhDsaHash HASH, SlhDsaSecurity SECURITY>
class CSlhDsaHash
{
};

template<SlhDsaSecurity SECURITY>
class CSlhDsaHash<SlhDsaHash::SHAKE, SECURITY>
{
public:
    static constexpr UINT32 N =
        (SECURITY == SlhDsaSecurity::S128) ? 16 :
        (SECURITY == SlhDsaSecurity::S192) ? 24 : 32;

    static VOID H_msg(
        UINT8 out[],
        SIZE_T outlen,
        const UINT8 r[N],
        const UINT8 seed[N],
        const UINT8 root[N],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CShake256 shake;
        shake.Absorb(r, N);
        shake.Absorb(seed, N);
        shake.Absorb(root, N);
        shake.Absorb(pre, prelen);
        shake.Absorb(msg, msglen);
        shake.Finish();
        shake.Squeeze(out, outlen);
    }

    static VOID PRF_msg(
        UINT8 out[N],
        const UINT8 prf[N],
        const UINT8 opt[N],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CShake256 shake;
        shake.Absorb(prf, N);
        shake.Absorb(opt, N);
        shake.Absorb(pre, prelen);
        shake.Absorb(msg, msglen);
        shake.Finish();
        shake.Squeeze(out, N);
    }

    static VOID PRF(
        UINT8 out[N],
        const UINT8 pkseed[N],
        const UINT8 skseed[N],
        const SlhDsaAddress & adrs)
    {
#if USE_SHAKESHORT
        UINT8 buf[N * 2 + sizeof(adrs.data)];
        memcpy(buf, pkseed, N);
        memcpy(buf + N, adrs.data, sizeof(adrs.data));
        memcpy(buf + N + sizeof(adrs.data), skseed, N);
        CShake256 shake;
        shake.ShakeShort(out, N, buf, sizeof(buf));
#else
        CShake256 shake;
        shake.Absorb(pkseed, N);
        shake.Absorb(adrs.data, sizeof(adrs.data));
        shake.Absorb(skseed, N);
        shake.Finish();
        shake.Squeeze(out, N);
#endif
    }

    static VOID T_l(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CShake256 shake;
        shake.Absorb(seed, N);
        shake.Absorb(adrs.data, sizeof(adrs.data));
        shake.Absorb(msg, msglen);
        shake.Finish();
        shake.Squeeze(out, N);
    }

    static VOID H(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 msg[N * 2])
    {
#if USE_SHAKESHORT
        UINT8 buf[N * 3 + sizeof(adrs.data)];
        memcpy(buf, seed, N);
        memcpy(buf + N, adrs.data, sizeof(adrs.data));
        memcpy(buf + N + sizeof(adrs.data), msg, N * 2);
        CShake256 shake;
        shake.ShakeShort(out, N, buf, sizeof(buf));
#else
        CShake256 shake;
        shake.Absorb(seed, N);
        shake.Absorb(adrs.data, sizeof(adrs.data));
        shake.Absorb(msg, N * 2);
        shake.Finish();
        shake.Squeeze(out, N);
#endif
    }

    static VOID F(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 msg[N])
    {
#if USE_SHAKESHORT
        UINT8 buf[N * 2 + sizeof(adrs.data)];
        memcpy(buf, seed, N);
        memcpy(buf + N, adrs.data, sizeof(adrs.data));
        memcpy(buf + N + sizeof(adrs.data), msg, N);
        CShake256 shake;
        shake.ShakeShort(out, N, buf, sizeof(buf));
#else
        CShake256 shake;
        shake.Absorb(seed, N);
        shake.Absorb(adrs.data, sizeof(adrs.data));
        shake.Absorb(msg, N);
        shake.Finish();
        shake.Squeeze(out, N);
#endif
    }
};

template<>
class CSlhDsaHash<SlhDsaHash::SHA2, SlhDsaSecurity::S128>
{
public:
    static constexpr UINT32 N = 16;

    static VOID H_msg(
        UINT8 out[],
        SIZE_T outlen,
        const UINT8 r[N],
        const UINT8 seed[N],
        const UINT8 root[N],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CSha256 sha;
        sha.Update(r, N);
        sha.Update(seed, N);
        sha.Update(root, N);
        sha.Update(pre, prelen);
        sha.Update(msg, msglen);

        UINT8 digest[32];
        sha.Finish(digest);

        UINT32 counter = 0;
        UINT8 c[4];

        while ( outlen > 0 )
        {
            sha.Initialize();
            sha.Update(r, N);
            sha.Update(seed, N);
            sha.Update(digest, sizeof(digest));

            c[0] = (UINT8)(counter >> 24);
            c[1] = (UINT8)(counter >> 16);
            c[2] = (UINT8)(counter >> 8);
            c[3] = (UINT8)counter;

            sha.Update(c, sizeof(c));

            UINT8 buf[32];
            sha.Finish(buf);

            SIZE_T len = (outlen < sizeof(buf)) ? outlen : sizeof(buf);

            memcpy(out, buf, len);

            out += len;
            outlen -= len;
            counter++;
        }
    }

    static VOID PRF_msg(
        UINT8 out[N],
        const UINT8 prf[N],
        const UINT8 opt[N],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CHmacSha256 sha;
        sha.Initialize(prf, N);
        sha.Update(opt, N);
        sha.Update(pre, prelen);
        sha.Update(msg, msglen);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID PRF(
        UINT8 out[N],
        const UINT8 pkseed[N],
        const UINT8 skseed[N],
        const SlhDsaAddress & adrs)
    {
        CSha256 sha;
        sha.Update(pkseed, N);
        UINT8 zero[64 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(skseed, N);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID T_l(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CSha256 sha;
        sha.Update(seed, N);
        UINT8 zero[64 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(msg, msglen);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID H(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 msg[N * 2])
    {
        CSha256 sha;
        sha.Update(seed, N);
        UINT8 zero[64 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(msg, N * 2);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID F(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 msg[N])
    {
        CSha256 sha;
        sha.Update(seed, N);
        UINT8 zero[64 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(msg, N);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }
};

template<SlhDsaSecurity SECURITY>
class CSlhDsaHash<SlhDsaHash::SHA2, SECURITY>
{
public:
    static constexpr UINT32 N = (SECURITY == SlhDsaSecurity::S192) ? 24 : 32;

    static VOID H_msg(
        UINT8 out[],
        SIZE_T outlen,
        const UINT8 r[N],
        const UINT8 seed[N],
        const UINT8 root[N],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CSha512 sha;
        sha.Update(r, N);
        sha.Update(seed, N);
        sha.Update(root, N);
        sha.Update(pre, prelen);
        sha.Update(msg, msglen);

        UINT8 digest[64];
        sha.Finish(digest);

        UINT32 counter = 0;
        UINT8 c[4];

        while ( outlen > 0 )
        {
            sha.Initialize();
            sha.Update(r, N);
            sha.Update(seed, N);
            sha.Update(digest, sizeof(digest));

            c[0] = (UINT8)(counter >> 24);
            c[1] = (UINT8)(counter >> 16);
            c[2] = (UINT8)(counter >> 8);
            c[3] = (UINT8)counter;

            sha.Update(c, sizeof(c));

            UINT8 buf[64];
            sha.Finish(buf);

            SIZE_T len = (outlen < sizeof(buf)) ? outlen : sizeof(buf);

            memcpy(out, buf, len);

            out += len;
            outlen -= len;
            counter++;
        }
    }

    static VOID PRF_msg(
        UINT8 out[N],
        const UINT8 prf[N],
        const UINT8 opt[N],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CHmacSha512 sha;
        sha.Initialize(prf, N);
        sha.Update(opt, N);
        sha.Update(pre, prelen);
        sha.Update(msg, msglen);
        UINT8 buf[64];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID PRF(
        UINT8 out[N],
        const UINT8 pkseed[N],
        const UINT8 skseed[N],
        const SlhDsaAddress & adrs)
    {
        CSha256 sha;
        sha.Update(pkseed, N);
        UINT8 zero[64 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(skseed, N);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID T_l(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 * msg,
        SIZE_T msglen)
    {
        CSha512 sha;
        sha.Update(seed, N);
        UINT8 zero[128 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(msg, msglen);
        UINT8 buf[64];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID H(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 msg[N * 2])
    {
        CSha512 sha;
        sha.Update(seed, N);
        UINT8 zero[128 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(msg, N * 2);
        UINT8 buf[64];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }

    static VOID F(
        UINT8 out[N],
        const UINT8 seed[N],
        const SlhDsaAddress & adrs,
        const UINT8 msg[N])
    {
        CSha256 sha;
        sha.Update(seed, N);
        UINT8 zero[64 - N] = { 0 };
        sha.Update(zero, sizeof(zero));
        SlhDsaAddressC adrsc;
        adrsc.Compress(adrs);
        sha.Update(adrsc.data, sizeof(adrsc.data));
        sha.Update(msg, N);
        UINT8 buf[32];
        sha.Finish(buf);
        memcpy(out, buf, N);
    }
};

#endif // _SLHDSAHASH_H_

