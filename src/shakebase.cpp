/* ========================================================================== */
/**
 * @file    shakebase.cpp
 * @brief   SHAKE128/256 hash base class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "shakebase.h"
#include "secure.h"

#define SPREAD_LOOP 0

#define ROL64(x, n) (((x) << ((n) & 63)) | ((x) >> ((64 - (n)) & 63)))

/* ======== load/store little-endian ======== */
UINT64 CShakeBase::Load64le(const UINT8 *p)
{
    UINT64 v = 0;
    for ( INT32 i = 0; i < 8; i++ )
    {
        v |= (UINT64)p[i] << (8 * i);
    }
    return v;
}

VOID CShakeBase::Store64le(UINT8 *p, UINT64 v)
{
    for ( INT32 i = 0; i < 8; i++ )
    {
        p[i] = (UINT8)(v >> (8 * i));
    }
}

/* ======== Keccak-f[1600] permutation (24 rounds) ======== */
VOID CShakeBase::Keccakf1600()
{
    /* ======== Keccak-f[1600] constants ======== */
    static const UINT64 KECCAKF_ROUND_CONST[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL,
        0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL,
        0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL,
        0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL,
        0x0000000080000001ULL, 0x8000000080008008ULL
    };

#if !SPREAD_LOOP
    static const INT32 keccakf_rotc[24] = {
         1,  3,  6, 10, 15, 21, 28, 36,
        45, 55,  2, 14, 27, 41, 56,  8,
        25, 43, 62, 18, 39, 61, 20, 44
    };
    static const INT32 keccakf_piln[24] = {
        10,  7, 11, 17, 18,  3,  5, 16,
         8, 21, 24,  4, 15, 23, 19, 13,
        12,  2, 20, 14, 22,  9,  6,  1
    };
#endif

    UINT64 bc[5];

    for ( INT32 round = 0; round < 24; round++ )
    {
        for ( INT32 i = 0; i < 5; i++ )
        {
            bc[i] = m_A[i] ^ m_A[i + 5] ^ m_A[i + 10] ^ m_A[i + 15] ^ m_A[i + 20];
        }
        for ( INT32 i = 0; i < 5; i++ )
        {
            UINT64 d = bc[(i + 4) % 5] ^ ROL64(bc[(i + 1) % 5], 1);
            for ( INT32 j = 0; j < 25; j += 5 )
            {
                m_A[j + i] ^= d;
            }
        }

#if SPREAD_LOOP
        UINT64 t1;
        UINT64 t2;
        t1 = m_A[10];
        m_A[10] = ROL64(m_A[1], 1);
        t2 = m_A[7];
        m_A[7] = ROL64(t1, 3);
        t1 = m_A[11];
        m_A[11] = ROL64(t2, 6);
        t2 = m_A[17];
        m_A[17] = ROL64(t1, 10);
        t1 = m_A[18];
        m_A[18] = ROL64(t2, 15);
        t2 = m_A[3];
        m_A[3] = ROL64(t1, 21);
        t1 = m_A[5];
        m_A[5] = ROL64(t2, 28);
        t2 = m_A[16];
        m_A[16] = ROL64(t1, 36);
        t1 = m_A[8];
        m_A[8] = ROL64(t2, 45);
        t2 = m_A[21];
        m_A[21] = ROL64(t1, 55);
        t1 = m_A[24];
        m_A[24] = ROL64(t2, 2);
        t2 = m_A[4];
        m_A[4] = ROL64(t1, 14);
        t1 = m_A[15];
        m_A[15] = ROL64(t2, 27);
        t2 = m_A[23];
        m_A[23] = ROL64(t1, 41);
        t1 = m_A[19];
        m_A[19] = ROL64(t2, 56);
        t2 = m_A[13];
        m_A[13] = ROL64(t1, 8);
        t1 = m_A[12];
        m_A[12] = ROL64(t2, 25);
        t2 = m_A[2];
        m_A[2] = ROL64(t1, 43);
        t1 = m_A[20];
        m_A[20] = ROL64(t2, 62);
        t2 = m_A[14];
        m_A[14] = ROL64(t1, 18);
        t1 = m_A[22];
        m_A[22] = ROL64(t2, 39);
        t2 = m_A[9];
        m_A[9] = ROL64(t1, 61);
        t1 = m_A[6];
        m_A[6] = ROL64(t2, 20);
        t2 = m_A[1];
        m_A[1] = ROL64(t1, 44);
#else
        UINT64 t = m_A[1];
        for ( INT32 i = 0; i < 24; i++ )
        {
            INT32 j = keccakf_piln[i];
            UINT64 tmp = m_A[j];
            m_A[j] = ROL64(t, keccakf_rotc[i]);
            t = tmp;
        }
#endif

        for ( INT32 j = 0; j < 25; j += 5 )
        {
            UINT64 b0 = m_A[j+0];
            UINT64 b1 = m_A[j+1];
            UINT64 b2 = m_A[j+2];
            UINT64 b3 = m_A[j+3];
            UINT64 b4 = m_A[j+4];
            m_A[j+0] = b0 ^ ((~b1) & b2);
            m_A[j+1] = b1 ^ ((~b2) & b3);
            m_A[j+2] = b2 ^ ((~b3) & b4);
            m_A[j+3] = b3 ^ ((~b4) & b0);
            m_A[j+4] = b4 ^ ((~b0) & b1);
        }
        m_A[0] ^= KECCAKF_ROUND_CONST[round];
    }
    m_squeezePos = 0;

    secure_zero(bc, sizeof(bc));
}

/* ======== SHAKE256 context & API ======== */

CShakeBase::CShakeBase()
{
    Clear();
}

CShakeBase::~CShakeBase()
{
    Clear();
}

VOID CShakeBase::Clear()
{
    secure_zero(m_A, sizeof(m_A));
    secure_zero(m_Q, sizeof(m_Q));
    m_Qlen = 0;
    m_squeezePos = 0;
}

VOID CShakeBase::Absorb(const UINT8 * in, SIZE_T inlen)
{
    SIZE_T i;
    /* If there is buffered data, fill to a block first */
    if ( m_Qlen )
    {
        SIZE_T take = m_rate - m_Qlen;
        if ( take > inlen )
        {
            take = inlen;
        }
        memcpy(m_Q + m_Qlen, in, take);
        m_Qlen += take;
        in += take;
        inlen -= take;
        if ( m_Qlen < m_rate )
        {
            return;
        }
        /* XOR the block into state and permute */
        for ( i = 0; i < m_rate / 8; i++ )
        {
            m_A[i] ^= Load64le(m_Q + 8 * i);
        }
        Keccakf1600();
        m_Qlen = 0;
    }
    /* Absorb full blocks directly from input */
    while ( inlen >= m_rate )
    {
        for ( i = 0; i < m_rate / 8; i++ )
        {
            m_A[i] ^= Load64le(in + 8 * i);
        }
        Keccakf1600();
        in += m_rate;
        inlen -= m_rate;
    }
    /* Buffer remaining */
    if ( inlen )
    {
        memcpy(m_Q, in, inlen);
        m_Qlen = inlen;
    }
}

/* apply domain separation + padding, then one permutation */
VOID CShakeBase::Finish()
{
    /* domain separation suffix (0x1F for SHAKE), then pad10*1 (0x80 at block end) */
    m_Q[m_Qlen++] = SHAKE_DSBYTE;
#if 0
    if ( m_Qlen >= m_rate )
    { /* should not happen for SHAKE, but be safe */
        while ( m_Qlen < m_rate )
        {
            m_Q[m_Qlen++] = 0;
        }
        for ( SIZE_T i = 0; i < m_rate / 8; i++ )
        {
            m_A[i] ^= Load64le(m_Q + 8*i);
        }
        Keccakf1600();
        m_Qlen = 0;
    }
#endif
    while ( m_Qlen < m_rate )
    {
        m_Q[m_Qlen++] = 0;
    }
    m_Q[m_rate - 1] ^= 0x80; /* final bit 1 */
    for ( SIZE_T i = 0; i < m_rate / 8; i++ )
    {
        m_A[i] ^= Load64le(m_Q + 8 * i);
    }
    Keccakf1600();
    m_Qlen = 0; /* ready to squeeze */
}

VOID CShakeBase::Squeeze(UINT8 * out, SIZE_T outlen)
{
    UINT8 buf[MAX_SHAKE_RATE];

    while ( outlen )
    {
        if ( m_squeezePos >= m_rate )
        {
            Keccakf1600();
        }
        SIZE_T rest = m_rate - m_squeezePos;
        SIZE_T take = (outlen < rest) ? outlen : rest;
        for ( SIZE_T i = m_squeezePos / 8; i < (m_squeezePos + take + 7) / 8; i++ )
        {
            Store64le(buf + 8 * i, m_A[i]);
        }
        memcpy(out, buf + m_squeezePos, take);
        out += take;
        outlen -= take;
        m_squeezePos += take;
    }

    secure_zero(buf, sizeof(buf));
}

/* one-shot helper */
VOID CShakeBase::Shake(UINT8 * out, SIZE_T outlen, const UINT8 * in, SIZE_T inlen)
{
    Clear();
    Absorb(in, inlen);
    Finish();
    Squeeze(out, outlen);
}

VOID CShakeBase::ShakeShort(UINT8 * out, SIZE_T outlen, const UINT8 * in, SIZE_T inlen)
{
    if ( inlen >= m_rate || outlen > m_rate )
    {
        return;
    }
    memcpy(m_Q, in, inlen);
    m_Q[inlen++] = SHAKE_DSBYTE;
    while ( inlen < m_rate )
    {
        m_Q[inlen++] = 0;
    }
    m_Q[m_rate - 1] ^= 0x80; /* final bit 1 */
    for ( SIZE_T i = 0; i < m_rate / 8; i++ )
    {
        m_A[i] = Load64le(m_Q + 8 * i);
    }
    for ( SIZE_T i = m_rate / 8; i < sizeof(m_A) / sizeof(m_A[0]); i++ )
    {
        m_A[i] = 0;
    }
    Keccakf1600();
    SIZE_T out64 = outlen >> 3;
    SIZE_T out8 = outlen & 7;
    for ( SIZE_T i = 0; i < out64; i++ )
    {
        Store64le(out + 8 * i, m_A[i]);
    }
    if ( out8 > 0 )
    {
        UINT8 buf[8];
        Store64le(buf, m_A[out64]);
        memcpy(out + out64 * 8, buf, out8);
    }
}

