/* ========================================================================== */
/**
 * @file    mlkem1024.cpp
 * @brief   ML-KEM1024 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "mlkem1024.h"
#include "shake256.h"
#include "sha3.h"
#include "secure.h"

VOID CMlKem1024::ByteEncode11(UINT8 out[352], const Poly & a)
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        const INT16 * p = &a.coeffs[i * 8];

        out[i * 11     ] = (UINT8) ((UINT16)p[0]      );
        out[i * 11 +  1] = (UINT8)(((UINT16)p[0] >>  8) | ((UINT16)p[1] << 3));
        out[i * 11 +  2] = (UINT8)(((UINT16)p[1] >>  5) | ((UINT16)p[2] << 6));
        out[i * 11 +  3] = (UINT8) ((UINT16)p[2] >>  2);
        out[i * 11 +  4] = (UINT8)(((UINT16)p[2] >> 10) | ((UINT16)p[3] << 1));
        out[i * 11 +  5] = (UINT8)(((UINT16)p[3] >>  7) | ((UINT16)p[4] << 4));
        out[i * 11 +  6] = (UINT8)(((UINT16)p[4] >>  4) | ((UINT16)p[5] << 7));
        out[i * 11 +  7] = (UINT8) ((UINT16)p[5] >>  1);
        out[i * 11 +  8] = (UINT8)(((UINT16)p[5] >>  9) | ((UINT16)p[6] << 2));
        out[i * 11 +  9] = (UINT8)(((UINT16)p[6] >>  6) | ((UINT16)p[7] << 5));
        out[i * 11 + 10] = (UINT8) ((UINT16)p[7] >>  3);
    }
}

VOID CMlKem1024::ByteDecode11(Poly & a, const UINT8 in[352])
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        const UINT8 * p = &in[i * 11];
        a.coeffs[i * 8    ] = (((UINT16)p[ 0]     ) | ((UINT16)p[ 1] << 8)) & 0x07ff;
        a.coeffs[i * 8 + 1] = (((UINT16)p[ 1] >> 3) | ((UINT16)p[ 2] << 5)) & 0x07ff;
        a.coeffs[i * 8 + 2] = (((UINT16)p[ 2] >> 6) | ((UINT16)p[ 3] << 2) | ((UINT16)p[ 4] << 10)) & 0x07ff;
        a.coeffs[i * 8 + 3] = (((UINT16)p[ 4] >> 1) | ((UINT16)p[ 5] << 7)) & 0x07ff;
        a.coeffs[i * 8 + 4] = (((UINT16)p[ 5] >> 4) | ((UINT16)p[ 6] << 4)) & 0x07ff;
        a.coeffs[i * 8 + 5] = (((UINT16)p[ 6] >> 7) | ((UINT16)p[ 7] << 1) | ((UINT16)p[ 8] <<  9)) & 0x07ff;
        a.coeffs[i * 8 + 6] = (((UINT16)p[ 8] >> 2) | ((UINT16)p[ 9] << 6)) & 0x07ff;
        a.coeffs[i * 8 + 7] = (((UINT16)p[ 9] >> 5) | ((UINT16)p[10] << 3)) & 0x07ff;
    }
}

VOID CMlKem1024::ByteEncode5(UINT8 out[160], const Poly & a)
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        const INT16 * p = &a.coeffs[i * 8];

        out[i * 5    ] = (UINT8)(((UINT16)p[0]     ) | ((UINT16)p[1] << 5));
        out[i * 5 + 1] = (UINT8)(((UINT16)p[1] >> 3) | ((UINT16)p[2] << 2) | ((UINT16)p[3] << 7));
        out[i * 5 + 2] = (UINT8)(((UINT16)p[3] >> 1) | ((UINT16)p[4] << 4));
        out[i * 5 + 3] = (UINT8)(((UINT16)p[4] >> 4) | ((UINT16)p[5] << 1) | ((UINT16)p[6] << 6));
        out[i * 5 + 4] = (UINT8)(((UINT16)p[6] >> 2) | ((UINT16)p[7] << 3));
    }
}

VOID CMlKem1024::ByteDecode5(Poly & a, const UINT8 in[160])
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        const UINT8 * p = &in[i * 5];
        a.coeffs[i * 8    ] =  ((UINT16)p[0]     ) & 0x1f;
        a.coeffs[i * 8 + 1] = (((UINT16)p[0] >> 5) | ((UINT16)p[1] << 3)) & 0x1f;
        a.coeffs[i * 8 + 2] =  ((UINT16)p[1] >> 2) & 0x1f;
        a.coeffs[i * 8 + 3] = (((UINT16)p[1] >> 7) | ((UINT16)p[2] << 1)) & 0x1f;
        a.coeffs[i * 8 + 4] = (((UINT16)p[2] >> 4) | ((UINT16)p[3] << 4)) & 0x1f;
        a.coeffs[i * 8 + 5] =  ((UINT16)p[3] >> 1) & 0x1f;
        a.coeffs[i * 8 + 6] = (((UINT16)p[3] >> 6) | ((UINT16)p[4] << 2)) & 0x1f;
        a.coeffs[i * 8 + 7] =  ((UINT16)p[4] >> 3) & 0x1f;
    }
}

VOID CMlKem1024::Compress11(Poly & c, const Poly & a)
{
    for (INT32 i = 0; i < 256; i++)
    {
        c.coeffs[i] = ((((UINT32)a.coeffs[i] << 12) + 3329) / (2 * 3329)) & 0x07ff;
    }
}

VOID CMlKem1024::Decompress11(Poly & c, const Poly & a)
{
    for (INT32 i = 0; i < 256; i++)
    {
        c.coeffs[i] = (INT16)((3329U * a.coeffs[i] + 0x0400) >> 11);
    }
}

VOID CMlKem1024::Compress5(Poly & c, const Poly & a)
{
    for (INT32 i = 0; i < 256; i++)
    {
        c.coeffs[i] = ((((UINT32)a.coeffs[i] << 6) + 3329) / (2 * 3329)) & 0x001f;
    }
}

VOID CMlKem1024::Decompress5(Poly & c, const Poly & a)
{
    for (INT32 i = 0; i < 256; i++)
    {
        c.coeffs[i] = (INT16)((3329U * a.coeffs[i] + 0x0010) >> 5);
    }
}

VOID CMlKem1024::KPkeKeyGen(UINT8 ek[1568], UINT8 dk[1536], const UINT8 d[32])
{
    UINT8 input[33];
    UINT8 hash[64];

    memcpy(input, d, 32);
    input[32] = 4;

    CSha3_512 sha3;
    sha3.Update(input, 33);
    sha3.Finish(hash);

    const UINT8 * rho = hash;
    const UINT8 * sigma = hash + 32;

    PolyMatrix A;

    for ( INT32 i = 0; i < 4; i++ )
    {
        for ( INT32 j = 0; j < 4; j++ )
        {
            SampleNTT(A.mat[i][j], rho, i, j);
        }
    }

    PolyVec s;
    PolyVec e;

    for ( INT32 i = 0; i < 4; i++ )
    {
        SamplePolyEta2(s.vec[i], sigma, i);
        SamplePolyEta2(e.vec[i], sigma, i + 4);
    }

    for ( INT32 i = 0; i < 4; i++ )
    {
        PolyNTT(s.vec[i], s.vec[i]);
        PolyNTT(e.vec[i], e.vec[i]);
    }

    // t = A*s + e
    PolyVec t;
    Poly tmp1;
    Poly tmp2;

    for ( INT32 i = 0; i < 4; i++ )
    {
        PolyBaseMul(tmp1, A.mat[i][0], s.vec[0]);
        PolyBaseMul(tmp2, A.mat[i][1], s.vec[1]);
        PolyAdd(tmp1, tmp1, tmp2);
        PolyBaseMul(tmp2, A.mat[i][2], s.vec[2]);
        PolyAdd(tmp1, tmp1, tmp2);
        PolyBaseMul(tmp2, A.mat[i][3], s.vec[3]);
        PolyAdd(tmp1, tmp1, tmp2);
        PolyAdd(t.vec[i], tmp1, e.vec[i]);
    }

    // ek = Encode(t) || rho
    ByteEncode12(ek, t.vec[0]);
    ByteEncode12(ek + 384, t.vec[1]);
    ByteEncode12(ek + 384 * 2, t.vec[2]);
    ByteEncode12(ek + 384 * 3, t.vec[3]);
    memcpy(ek + 384 * 4, rho, 32);

    // dk = Encode(s)
    ByteEncode12(dk, s.vec[0]);
    ByteEncode12(dk + 384, s.vec[1]);
    ByteEncode12(dk + 384 * 2, s.vec[2]);
    ByteEncode12(dk + 384 * 3, s.vec[3]);

    secure_zero(input, sizeof(input));
    secure_zero(hash, sizeof(hash));
    secure_zero(&s, sizeof(s));
    secure_zero(&e, sizeof(e));
    secure_zero(&tmp1, sizeof(tmp1));
    secure_zero(&tmp2, sizeof(tmp2));
}

BOOL CMlKem1024::Encrypt(UINT8 c[1568], const UINT8 ek[1568], const UINT8 m[32], const UINT8 r[32])
{
    PolyVec t;

    if ( !ByteDecode12(t.vec[0], ek) |
         !ByteDecode12(t.vec[1], ek + 384) |
         !ByteDecode12(t.vec[2], ek + 384 * 2) |
         !ByteDecode12(t.vec[3], ek + 384 * 3) )
    {
        return FALSE;
    }

    UINT8 rho[32];

    memcpy(rho, ek + 384 * 4, sizeof(rho));

    PolyMatrix A;

    for ( INT32 i = 0; i < 4; i++ )
    {
        for ( INT32 j = 0; j < 4; j++ )
        {
            SampleNTT(A.mat[i][j], rho, i, j);
        }
    }

    PolyVec y;
    PolyVec e1;

    for ( INT32 i = 0; i < 4; i++ )
    {
        SamplePolyEta2(y.vec[i], r, i);
        SamplePolyEta2(e1.vec[i], r, i + 4);
    }

    Poly e2;

    SamplePolyEta2(e2, r, 8);

    for ( INT32 i = 0; i < 4; i++ )
    {
        PolyNTT(y.vec[i], y.vec[i]);
    }

    Poly t1;
    Poly t2;
    PolyVec u;

    for ( INT32 i = 0; i < 4; i++ )
    {
        PolyBaseMul(t1, A.mat[0][i], y.vec[0]);
        PolyBaseMul(t2, A.mat[1][i], y.vec[1]);
        PolyAdd(t1, t1, t2);
        PolyBaseMul(t2, A.mat[2][i], y.vec[2]);
        PolyAdd(t1, t1, t2);
        PolyBaseMul(t2, A.mat[3][i], y.vec[3]);
        PolyAdd(t1, t1, t2);
        PolyInvNTT(u.vec[i], t1);
        PolyAdd(u.vec[i], u.vec[i], e1.vec[i]);
    }

    Poly v;

    PolyBaseMul(t1, t.vec[0], y.vec[0]);
    PolyBaseMul(t2, t.vec[1], y.vec[1]);
    PolyAdd(t1, t1, t2);
    PolyBaseMul(t2, t.vec[2], y.vec[2]);
    PolyAdd(t1, t1, t2);
    PolyBaseMul(t2, t.vec[3], y.vec[3]);
    PolyAdd(t1, t1, t2);
    PolyInvNTT(t2, t1);
    PolyAdd(t1, t2, e2);
    MessageToPoly(t2, m);
    PolyAdd(v, t1, t2);

    Compress11(t1, u.vec[0]);
    ByteEncode11(c, t1);
    Compress11(t1, u.vec[1]);
    ByteEncode11(c + 352, t1);
    Compress11(t1, u.vec[2]);
    ByteEncode11(c + 352 * 2, t1);
    Compress11(t1, u.vec[3]);
    ByteEncode11(c + 352 * 3, t1);
    Compress5(t1, v);
    ByteEncode5(c + 352 * 4, t1);

    secure_zero(&y, sizeof(y));
    secure_zero(&e1, sizeof(e1));
    secure_zero(&e2, sizeof(e2));
    secure_zero(&t1, sizeof(t1));
    secure_zero(&t2, sizeof(t2));
    secure_zero(&u, sizeof(u));

    return TRUE;
}

BOOL CMlKem1024::Decrypt(UINT8 m[32], const UINT8 dk[1536], const UINT8 c[1568])
{
    PolyVec s;

    if ( !ByteDecode12(s.vec[0], dk) ||
         !ByteDecode12(s.vec[1], dk + 384) ||
         !ByteDecode12(s.vec[2], dk + 384 * 2) ||
         !ByteDecode12(s.vec[3], dk + 384 * 3) )
    {
        secure_zero(&s, sizeof(s));
        secure_zero(m, 32);
        return FALSE;
    }

    PolyVec u;
    Poly v;
    Poly t1;
    Poly t2;

    ByteDecode11(t1, c);
    Decompress11(u.vec[0], t1);
    ByteDecode11(t1, c + 352);
    Decompress11(u.vec[1], t1);
    ByteDecode11(t1, c + 352 * 2);
    Decompress11(u.vec[2], t1);
    ByteDecode11(t1, c + 352 * 3);
    Decompress11(u.vec[3], t1);
    ByteDecode5(t1, c + 352 * 4);
    Decompress5(v, t1);

    PolyNTT(u.vec[0], u.vec[0]);
    PolyNTT(u.vec[1], u.vec[1]);
    PolyNTT(u.vec[2], u.vec[2]);
    PolyNTT(u.vec[3], u.vec[3]);

    PolyBaseMul(t1, s.vec[0], u.vec[0]);
    PolyBaseMul(t2, s.vec[1], u.vec[1]);
    PolyAdd(t1, t1, t2);
    PolyBaseMul(t2, s.vec[2], u.vec[2]);
    PolyAdd(t1, t1, t2);
    PolyBaseMul(t2, s.vec[3], u.vec[3]);
    PolyAdd(t1, t1, t2);
    PolyInvNTT(t1, t1);

    PolySub(t2, v, t1);

    PolyToMessage(m, t2);

    secure_zero(&u, sizeof(u));
    secure_zero(&s, sizeof(s));
    secure_zero(&t1, sizeof(t1));
    secure_zero(&t2, sizeof(t2));

    return TRUE;
}

VOID CMlKem1024::KeyGen(UINT8 ek[1568], UINT8 dk[3168], const UINT8 d[32], const UINT8 z[32])
{
    KPkeKeyGen(ek, dk, d);

    memcpy(dk + 384 * 4, ek, 1568);

    CSha3_256 sha3;
    sha3.GetHash(dk + 384 * 4 + 1568, ek, 1568);

    memcpy(dk + 384 * 4 + 1568 + 32, z, 32);
}

BOOL CMlKem1024::Encaps(UINT8 c[1568], UINT8 k[32], const UINT8 ek[1568], const UINT8 m[32])
{
    CSha3_256 sha256;
    UINT8 h1[32];
    sha256.GetHash(h1, ek, 1568);

    // m || H(ek)
    UINT8 input[64];
    memcpy(input, m, 32);
    memcpy(input + 32, h1, 32);

    CSha3_512 sha512;
    UINT8 h2[64];
    sha512.GetHash(h2, input, 64);

    memcpy(k, h2, 32);

    BOOL ok;
    ok = Encrypt(c, ek, m, h2 + 32);
    if ( !ok )
    {
        secure_zero(c, 1568);
        secure_zero(k, 32);
    }

    secure_zero(h1, sizeof(h1));
    secure_zero(h2, sizeof(h2));
    secure_zero(input, sizeof(input));

    return ok;
}

BOOL CMlKem1024::Decaps(UINT8 k[32], const UINT8 dk[3168], const UINT8 c[1568])
{
    const UINT8 * ek  = dk + 384 * 4;
    const UINT8 * h   = dk + 384 * 4 + 1568;
    const UINT8 * z   = dk + 384 * 4 + 1568 + 32;

    UINT8 hash[32];
    CSha3_256 sha256;
    BOOL ok;
    sha256.GetHash(hash, ek, 1568);
    ok = secure_equal(hash, h, sizeof(hash));
    secure_zero(hash, sizeof(hash));
    if (!ok)
    {
        secure_zero(k, 32);
        return FALSE;
    }

    UINT8 m[32];
    if ( !Decrypt(m, dk, c) )
    {
        secure_zero(m, sizeof(m));
        secure_zero(k, 32);
        return FALSE;
    }

    UINT8 input[64];
    memcpy(input, m, 32);
    memcpy(input + 32, h, 32);

    CSha3_512 sha512;
    UINT8 g[64];
    sha512.GetHash(g, input, 64);

    UINT8 c2[1568];
    if ( !Encrypt(c2, ek, m, g + 32) )
    {
        secure_zero(m, sizeof(m));
        secure_zero(input, sizeof(input));
        secure_zero(g, sizeof(g));
        secure_zero(k, 32);
        return FALSE;
    }

    UINT8 input2[1568 + 32];
    memcpy(input2, z, 32);
    memcpy(input2 + 32, c, 1568);

    CShake256 shake;
    UINT8 kbar[32];
    shake.Shake256(kbar, 32, input2, sizeof(input2));

    ok = secure_equal(c2, c, sizeof(c2));
    UINT8 mask = (UINT8)NON_ZERO_MASK32(ok);
    for ( INT32 i = 0; i < 32; i++ )
    {
        k[i] = (g[i] & mask) | (kbar[i] & ~mask);
    }

    secure_zero(m, sizeof(m));
    secure_zero(input, sizeof(input));
    secure_zero(g, sizeof(g));
    secure_zero(input2, sizeof(input2));
    secure_zero(kbar, sizeof(kbar));

    return TRUE;
}

BOOL CMlKem1024::IsValidPublicKey(const UINT8 ek[1568])
{
    return IsValidPoly12(ek, 4);
}

BOOL CMlKem1024::IsValidPrivateKey(const UINT8 dk[3168])
{
    const UINT8 * ek = dk + 384 * 4;
    const UINT8 * h  = dk + 384 * 4 + 1568;

    if ( !IsValidPoly12(dk, 4) ||
         !IsValidPoly12(ek, 4) )
    {
        return FALSE;
    }

    UINT8 hash[32];
    CSha3_256 sha256;
    sha256.GetHash(hash, ek, 1568);
    BOOL ok = secure_equal(hash, h, 32);

    secure_zero(hash, sizeof(hash));

    return ok;
}

