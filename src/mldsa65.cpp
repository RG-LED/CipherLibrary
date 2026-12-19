/* ========================================================================== */
/**
 * @file    mldsa65.cpp
 * @brief   ML-DSA-65 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "mldsa65.h"
#include "shake128.h"

CMlDsa65::~CMlDsa65()
{
    secure_zero(&m_s1NTT, sizeof(m_s1NTT));
    secure_zero(&m_s2NTT, sizeof(m_s2NTT));
    secure_zero(&m_t0NTT, sizeof(m_t0NTT));
    secure_zero(&m_w, sizeof(m_w));
    secure_zero(&m_w1, sizeof(m_w1));
    secure_zero(&m_yNTT, sizeof(m_yNTT));
    secure_zero(&m_r, sizeof(m_r));
}

static inline VOID Decompose(INT32 r, INT32 & r1, INT32 & r0)
{
    r1 = (r + 261887) / 523776;
    r0 = r - (r1 * 523776);
    UINT32 mask = BOOL_TO_MASK32(r1 == 16);
    r1 &= ~mask;
    r0 += (INT32)mask;
}

VOID CMlDsa65::ExpandMaskPoly(Poly & a, const UINT8 rhoprime[64], UINT16 nonce)
{
    UINT8 n[2];

    n[0] = (UINT8)nonce;
    n[1] = (UINT8)(nonce >> 8);

    CShake256 shake;
    UINT8 buf[640];
    shake.Absorb(rhoprime, 64);
    shake.Absorb(n, sizeof(n));
    shake.Finish();
    shake.Squeeze(buf, sizeof(buf));

    for ( INT32 i = 0; i < 128; i++ )
    {
        const UINT8 * p = &buf[i * 5];
        a.coeffs[i * 2    ] = 524288 - (INT32)( (UINT32)p[0]       | ((UINT32)p[1] << 8) | (((UINT32)p[2] & 0x0f) << 16));
        a.coeffs[i * 2 + 1] = 524288 - (INT32)(((UINT32)p[2] >> 4) | ((UINT32)p[3] << 4) | ( (UINT32)p[4]         << 12));
    }

    secure_zero(buf, sizeof(buf));
}

VOID CMlDsa65::ByteEncodeW1(UINT8 out[128], const Poly & a)
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        out[i] = (UINT8)(a.coeffs[i * 2] | (a.coeffs[i * 2 + 1] << 4));
    }
}

VOID CMlDsa65::ByteEncodeZ(UINT8 out[640], const Poly & z)
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        UINT32 p[2];
        p[0] = (UINT32)(524288 - z.coeffs[i * 2    ]);
        p[1] = (UINT32)(524288 - z.coeffs[i * 2 + 1]);

        out[i * 5    ] = (UINT8)  p[0];
        out[i * 5 + 1] = (UINT8) (p[0] >>  8);
        out[i * 5 + 2] = (UINT8)((p[0] >> 16) | (p[1] << 4));
        out[i * 5 + 3] = (UINT8) (p[1] >>  4);
        out[i * 5 + 4] = (UINT8) (p[1] >> 12);
    }
}

VOID CMlDsa65::ByteDecodeZ(Poly & z, const UINT8 in[640])
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        const UINT8 * p = &in[i * 5];
        z.coeffs[i * 2    ] = 524288 - (INT32)( (UINT32)p[0]       | ((UINT32)p[1] << 8) | (((UINT32)p[2] & 0x0f) << 16));
        z.coeffs[i * 2 + 1] = 524288 - (INT32)(((UINT32)p[2] >> 4) | ((UINT32)p[3] << 4) | ( (UINT32)p[4]         << 12));
    }
}

BOOL CMlDsa65::ByteEncodeHint(UINT8 out[61], const PolyVecK & h)
{
    INT32 count = 0;
    INT32 pos = 0;
    for ( INT32 i = 0; i < 6; i++ )
    {
        for ( INT32 j = 0; j < 256; j++ )
        {
            if ( h.vec[i].coeffs[j] != 0 )
            {
                if ( pos >= 55 )
                {
                    secure_zero(out, 61);
                    return FALSE;
                }
                out[pos++] = (UINT8)j;
                count++;
            }
        }
        out[55 + i] = (UINT8)count;
    }
    while ( pos < 55 )
    {
        out[pos++] = 0;
    }
    return TRUE;
}

BOOL CMlDsa65::ByteDecodeHint(PolyVecK & h, const UINT8 in[61])
{
    secure_zero(&h, sizeof(h));

    INT32 pos = 0;

    for ( INT32 i = 0; i < 6; i++ )
    {
        INT32 end = in[55 + i];

        if ( end < pos || end > 55 )
        {
            return FALSE;
        }

        INT32 prev = -1;

        for ( INT32 j = pos; j < end; j++ )
        {
            INT32 index = in[j];

            if ( index <= prev )
            {
                return FALSE;
            }

            h.vec[i].coeffs[index] = 1;
            prev = index;
        }

        pos = end;
    }

    // check unused bytes
    for ( INT32 i = pos; i < 55; i++ )
    {
        if ( in[i] != 0 )
        {
            return FALSE;
        }
    }

    return TRUE;
}

VOID CMlDsa65::SampleInBall(Poly & a, const UINT8 seed[48])
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        a.coeffs[i] = 0;
    }

    UINT8 buf[136];
    CShake256 shake;
    shake.Absorb(seed, 48);
    shake.Finish();
    shake.Squeeze(buf, sizeof(buf));

    UINT64 signs = 0;

    for ( INT32 i = 0; i < 8; i++ )
    {
        signs |= (UINT64)buf[i] << (8 * i);
    }

    SIZE_T off = 8;

    for ( INT32 i = 256 - 49; i < 256; i++ )
    {
        INT32 j;

        do
        {
            if ( off >= sizeof(buf) )
            {
                shake.Squeeze(buf, sizeof(buf));
                off = 0;
            }

            j = buf[off++];
        }
        while ( j > i );

        a.coeffs[i] = a.coeffs[j];
        a.coeffs[j] = (signs & 1) ? -1 : 1;
        signs >>= 1;
    }

    secure_zero(buf, sizeof(buf));
    secure_zero(&signs, sizeof(signs));
}

INT32 CMlDsa65::MakeHint(PolyVecK & h, PolyVecK & ct0, PolyVecK & wcs2)
{
    INT32 count = 0;

    for ( INT32 i = 0; i < 6; i++ )
    {
        for ( INT32 j = 0; j < 256; j++ )
        {
            INT32 rz = wcs2.vec[i].coeffs[j];
            INT32 r = ModQ((INT64)rz + ct0.vec[i].coeffs[j]);
            INT32 r1;
            INT32 r0;
            Decompose(r, r1, r0);
            INT32 v1;
            Decompose(rz, v1, r0);
            count += h.vec[i].coeffs[j] = (r1 != v1);
        }
    }
    return count;
}

INT32 CMlDsa65::UseHint(INT32 hint, INT32 r)
{
    INT32 r1;
    INT32 r0;
    Decompose(r, r1, r0);
    if ( !hint )
    {
        return r1;
    }
    return (r1 + ((r0 > 0) ? 1 : 15)) % 16;
}

VOID CMlDsa65::KeyGen(UINT8 pk[1952], UINT8 sk[4032], const UINT8 seed[32])
{
    const static UINT8 buf[2] = { 6, 5 };
    UINT8 rho[32];
    UINT8 rhoprime[64];
    UINT8 k[32];
    CShake256 shake;
    shake.Absorb(seed, 32);
    shake.Absorb(buf, sizeof(buf));
    shake.Finish();
    shake.Squeeze(rho, sizeof(rho));
    shake.Squeeze(rhoprime, sizeof(rhoprime));
    shake.Squeeze(k, sizeof(k));

    PolyVecL s1;
    PolyVecK s2;

    for ( INT32 i = 0; i < 5; i++ )
    {
        RejBoundedPolyEta4(s1.vec[i], rhoprime, (UINT16)i);
    }
    for ( INT32 i = 0; i < 6; i++ )
    {
        RejBoundedPolyEta4(s2.vec[i], rhoprime, (UINT16)(i + 5));
    }

    secure_zero(rhoprime, sizeof(rhoprime));

    for ( INT32 i = 0; i < 6; i++ )
    {
        for ( INT32 j = 0; j < 5; j++ )
        {
            RejNTTPoly(m_A.mat[i][j], rho, i, j);
        }
    }

    Poly tmp1;
    Poly tmp2;

    for ( INT32 i = 0; i < 5; i++ )
    {
        PolyPositiveModQ(tmp1, s1.vec[i]);
        PolyNTT(m_s1NTT.vec[i], tmp1);
    }

    PolyVecK t1;
    PolyVecK t0;

    for ( INT32 i = 0; i < 6; i++ )
    {
        // t = A * s1NTT + s2
        PolyMulNTT(tmp1, m_A.mat[i][0], m_s1NTT.vec[0]);
        for ( INT32 j = 1; j < 5; j++ )
        {
            PolyMulNTT(tmp2, m_A.mat[i][j], m_s1NTT.vec[j]);
            PolyAdd(tmp1, tmp1, tmp2);
        }
        PolyInvNTT(tmp2, tmp1);
        PolyAdd(tmp1, tmp2, s2.vec[i]);
        // Power2Round
        for ( INT32 j = 0; j < 256; j++ )
        {
            INT32 r = tmp1.coeffs[j];
            INT32 r1 = (r + 4095) >> 13;
            t1.vec[i].coeffs[j] = r1;
            t0.vec[i].coeffs[j] = r - (r1 << 13);
        }
    }

    secure_zero(&m_s1NTT, sizeof(m_s1NTT));
    secure_zero(&tmp1, sizeof(tmp1));
    secure_zero(&tmp2, sizeof(tmp2));

    // build public key
    memcpy(pk, rho, 32);
    for ( INT32 i = 0; i < 6; i++ )
    {
        ByteEncode10(pk + 32 + 320 * i, t1.vec[i]);
    }

    // build secret key
    memcpy(sk, rho, 32);
    memcpy(sk + 32, k, 32);

    shake.Shake256(sk + 32 + 32, 64, pk, 1952);

    for ( INT32 i = 0; i < 5; i++ )
    {
        ByteEncodeEta4(sk + 128 + 128 * i, s1.vec[i]);
    }
    for ( INT32 i = 0; i < 6; i++ )
    {
        ByteEncodeEta4(sk + 128 + 128 * 5 + 128 * i, s2.vec[i]);
        ByteEncodeT0(sk + 128 + 128 * 11 + 416 * i, t0.vec[i]);
    }

    secure_zero(k, sizeof(k));
    secure_zero(&s1, sizeof(s1));
    secure_zero(&s2, sizeof(s2));
    secure_zero(&t1, sizeof(t1));
    secure_zero(&t0, sizeof(t0));
}

BOOL CMlDsa65::Sign(UINT8 sig[3309],
                    const UINT8 sk[4032],
                    const UINT8 * ctx,
                    SIZE_T ctxlen,
                    const UINT8 * msg,
                    SIZE_T msglen,
                    const UINT8 rnd[32],
                    CMlDsa65::ML_DSA_HASH hash)
{
    BOOL ret = TRUE;
    UINT8 rho[32];
    UINT8 k[32];
    UINT8 tr[64];

    // extract secret key
    memcpy(rho, sk, 32);
    memcpy(k, sk + 32, 32);
    memcpy(tr, sk + 32 + 32, 64);

    PolyVecL s1;
    PolyVecK s2;
    PolyVecK t0;

    for ( INT32 i = 0; i < 5; i++ )
    {
        ByteDecodeEta4(s1.vec[i], sk + 128 + 128 * i);
    }
    for ( INT32 i = 0; i < 6; i++ )
    {
        ByteDecodeEta4(s2.vec[i], sk + 128 + 128 * 5 + 128 * i);
        ByteDecodeT0(t0.vec[i], sk + 128 + 128 * 11 + 416 * i);
    }

    CShake256 shake;
    shake.Absorb(tr, sizeof(tr));

    if ( !AbsorbContext(shake, ctx, ctxlen, hash) ||
         !AbsorbMessage(shake, msg, msglen, hash) )
    {
        secure_zero(rho, sizeof(rho));
        secure_zero(k, sizeof(k));
        secure_zero(tr, sizeof(tr));
        secure_zero(&s1, sizeof(s1));
        secure_zero(&s2, sizeof(s2));
        secure_zero(&t0, sizeof(t0));
        secure_zero(sig, 3309);
        return FALSE;
    }

    UINT8 mu[64];
    shake.Squeeze(mu, sizeof(mu));

    UINT8 rhoprime[64];
    shake.Clear();
    shake.Absorb(k, sizeof(k));
    shake.Absorb(rnd, 32);
    shake.Absorb(mu, sizeof(mu));
    shake.Finish();
    shake.Squeeze(rhoprime, sizeof(rhoprime));

    for ( INT32 i = 0; i < 6; i++ )
    {
        for ( INT32 j = 0; j < 5; j++ )
        {
            RejNTTPoly(m_A.mat[i][j], rho, i, j);
        }
    }

    secure_zero(rho, sizeof(rho));
    secure_zero(k, sizeof(k));
    secure_zero(tr, sizeof(tr));

    Poly tmp1;
    Poly tmp2;

    for ( INT32 i = 0; i < 5; i++ )
    {
        PolyPositiveModQ(tmp1, s1.vec[i]);
        PolyNTT(m_s1NTT.vec[i], tmp1);
    }

    for ( INT32 i = 0; i < 6; i++ )
    {
        PolyPositiveModQ(tmp1, s2.vec[i]);
        PolyNTT(m_s2NTT.vec[i], tmp1);

        PolyPositiveModQ(tmp1, t0.vec[i]);
        PolyNTT(m_t0NTT.vec[i], tmp1);
    }

    secure_zero(&s1, sizeof(s1));
    secure_zero(&s2, sizeof(s2));
    secure_zero(&t0, sizeof(t0));

    PolyVecL y;
    UINT8 ctilde[48];
    Poly c;
    Poly cNTT;
    PolyVecL z;
    PolyVecK ct0;

    for ( UINT32 kappa = 0; ; kappa += 5 )
    {
        if ( kappa >= 0x10000 - 4 )
        {
            secure_zero(sig, 3309);
            ret = FALSE;
            break;
        }
        for ( INT32 i = 0; i < 5; i++ )
        {
            ExpandMaskPoly(y.vec[i], rhoprime, (UINT16)(kappa + i));
            PolyPositiveModQ(tmp1, y.vec[i]);
            PolyNTT(m_yNTT.vec[i], tmp1);
        }

        for ( INT32 i = 0; i < 6; i++ )
        {
            PolyMulNTT(tmp1, m_A.mat[i][0], m_yNTT.vec[0]);

            for ( INT32 j = 1; j < 5; j++ )
            {
                PolyMulNTT(tmp2, m_A.mat[i][j], m_yNTT.vec[j]);
                PolyAdd(tmp1, tmp1, tmp2);
            }
            PolyInvNTT(m_w.vec[i], tmp1);  // w

            // extract high part of w into w1
            for ( INT32 j = 0; j < 256; j++ )
            {
                INT32 r1;
                INT32 r0;
                Decompose(m_w.vec[i].coeffs[j] ,r1, r0);
                m_w1.vec[i].coeffs[j] = r1;
            }
        }

        shake.Clear();
        shake.Absorb(mu, sizeof(mu));

        UINT8 buf[128];
        for (INT32 i = 0; i < 6; i++)
        {
            ByteEncodeW1(buf, m_w1.vec[i]);
            shake.Absorb(buf, sizeof(buf));
        }
        shake.Finish();
        shake.Squeeze(ctilde, sizeof(ctilde));

        SampleInBall(c, ctilde);
        PolyPositiveModQ(cNTT, c);
        PolyNTT(cNTT, cNTT);

        BOOL ng = FALSE;
        for ( INT32 i = 0; i < 6; i++ )
        {
            PolyMulNTT(tmp2, cNTT, m_s2NTT.vec[i]);
            PolyInvNTT(tmp2, tmp2);
            PolySub(m_r.vec[i], m_w.vec[i], tmp2);  // w - c * s2

            PolyMulNTT(ct0.vec[i], cNTT, m_t0NTT.vec[i]);
            PolyInvNTT(ct0.vec[i], ct0.vec[i]);
            PolyCenterModQ(ct0.vec[i], ct0.vec[i]);
            for ( INT32 j = 0; j < 256; j++ )
            {
                INT32 r1;
                INT32 r0;
                Decompose(m_r.vec[i].coeffs[j], r1, r0);
                ng |= (r0 <= -261692) | (r0 >= 261692);

                INT32 a = ct0.vec[i].coeffs[j];
                ng |= (a <= -261888) | (a >= 261888);
            }
        }
        for ( INT32 i = 0; i < 5; i++ )
        {
            PolyMulNTT(tmp1, cNTT, m_s1NTT.vec[i]);
            PolyInvNTT(tmp1, tmp1);
            PolyCenterModQ(tmp1, tmp1);
            for ( INT32 j = 0; j < 256; j++ )
            {
                INT32 a = y.vec[i].coeffs[j] + tmp1.coeffs[j];
                ng |= (a <= -524092) | (a >= 524092);
                z.vec[i].coeffs[j] = a;
            }
        }
        if ( ng )
        {
            continue;
        }
        if ( MakeHint(m_h, ct0, m_r) > 55 )
        {
            continue;
        }

        memcpy(sig, ctilde, sizeof(ctilde));
        for ( INT32 i = 0; i < 5; i++ )
        {
            ByteEncodeZ(sig + 48 + i * 640, z.vec[i]);
        }
        if ( !ByteEncodeHint(sig + 48 + 640 * 5, m_h) )
        {
            secure_zero(sig, 3309);
            ret = FALSE;
        }
        break;
    }

    secure_zero(mu, sizeof(mu));
    secure_zero(rhoprime, sizeof(rhoprime));
    secure_zero(&m_s1NTT, sizeof(m_s1NTT));
    secure_zero(&m_s2NTT, sizeof(m_s2NTT));
    secure_zero(&m_t0NTT, sizeof(m_t0NTT));
    secure_zero(&tmp1, sizeof(tmp1));
    secure_zero(&tmp2, sizeof(tmp2));
    secure_zero(&y, sizeof(y));
    secure_zero(&m_yNTT, sizeof(m_yNTT));
    secure_zero(&m_w, sizeof(m_w));
    secure_zero(&m_w1, sizeof(m_w1));
    secure_zero(&cNTT, sizeof(cNTT));
    secure_zero(&z, sizeof(z));
    secure_zero(&m_r, sizeof(m_r));
    secure_zero(&ct0, sizeof(ct0));

    return ret;
}

BOOL CMlDsa65::Verify(
                    const UINT8 pk[1952],
                    const UINT8 sig[3309],
                    const UINT8 * ctx,
                    SIZE_T ctxlen,
                    const UINT8 * msg,
                    SIZE_T msglen,
                    CMlDsa65::ML_DSA_HASH hash)
{
    UINT8 ctilde[48];
    memcpy(ctilde, sig, 48);

    PolyVecL z;
    for ( INT32 i = 0; i < 5; i++ )
    {
        ByteDecodeZ(z.vec[i], sig + 48 + 640 * i);
        for ( INT32 j = 0; j < 256; j++ )
        {
            if ( z.vec[i].coeffs[j] <= -524092 || z.vec[i].coeffs[j] >= 524092 )
            {
                return FALSE;
            }
        }
    }

    if ( !ByteDecodeHint(m_h, sig + 48 + 640 * 5) )
    {
        return FALSE;
    }

    UINT8 rho[32];
    PolyVecK t1;
    memcpy(rho, pk, 32);
    for ( INT32 i = 0; i < 6; i++ )
    {
        ByteDecode10(t1.vec[i], pk + 32 + 320 * i);
    }

    Poly c;
    Poly cNTT;
    SampleInBall(c, ctilde);
    PolyPositiveModQ(cNTT, c);
    PolyNTT(cNTT, cNTT);

    PolyVecL zNTT;
    Poly tmp1;
    Poly tmp2;

    for ( INT32 i = 0; i < 5; i++ )
    {
        PolyPositiveModQ(tmp1, z.vec[i]);
        PolyNTT(zNTT.vec[i], tmp1);
    }

    for ( INT32 i = 0; i < 6; i++ )
    {
        for ( INT32 j = 0; j < 5; j++ )
        {
            RejNTTPoly(m_A.mat[i][j], rho, i, j);
        }
    }

    PolyVecK t1NTT;

    for ( INT32 i = 0; i < 6; i++ )
    {
        PolyMulNTT(tmp1, m_A.mat[i][0], zNTT.vec[0]);
        for ( INT32 j = 1; j < 5; j++ )
        {
            PolyMulNTT(tmp2, m_A.mat[i][j], zNTT.vec[j]);
            PolyAdd(tmp1, tmp1, tmp2);
        }
        PolyInvNTT(m_w.vec[i], tmp1);
        for ( INT32 j = 0; j < 256; j++ )
        {
            t1.vec[i].coeffs[j] <<= 13;
        }
        PolyNTT(t1NTT.vec[i], t1.vec[i]);
        PolyMulNTT(tmp1, cNTT, t1NTT.vec[i]);
        PolyInvNTT(tmp1, tmp1);
        PolySub(m_w.vec[i], m_w.vec[i], tmp1);
        for ( INT32 j = 0; j < 256; j++ )
        {
            m_w1.vec[i].coeffs[j] = UseHint(m_h.vec[i].coeffs[j], m_w.vec[i].coeffs[j]);
        }
    }

    UINT8 tr[64];
    CShake256 shake;
    shake.Shake256(tr, 64, pk, 1952);

    shake.Clear();
    shake.Absorb(tr, sizeof(tr));

    if ( !AbsorbContext(shake, ctx, ctxlen, hash) ||
         !AbsorbMessage(shake, msg, msglen, hash) )
    {
        return FALSE;
    }

    UINT8 mu[64];
    shake.Squeeze(mu, sizeof(mu));

    UINT8 ctilde2[48];
    UINT8 buf[128];
    shake.Clear();
    shake.Absorb(mu, sizeof(mu));
    for ( INT32 i = 0; i < 6; i++ )
    {
        ByteEncodeW1(buf, m_w1.vec[i]);
        shake.Absorb(buf, sizeof(buf));
    }
    shake.Finish();
    shake.Squeeze(ctilde2, sizeof(ctilde2));

    return memcmp(ctilde, ctilde2, sizeof(ctilde)) == 0;
}

