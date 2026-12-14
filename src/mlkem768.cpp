/* ========================================================================== */
/**
 * @file    mlkem768.cpp
 * @brief   ML-KEM768 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "mlkem768.h"
#include "shake256.h"
#include "sha3.h"
#include "secure.h"

VOID CMlKem768::KPkeKeyGen(UINT8 ek[1184], UINT8 dk[1152], const UINT8 d[32])
{
    UINT8 input[33];
    UINT8 hash[64];

    memcpy(input, d, 32);
    input[32] = 3;

    CSha3_512 sha3;
    sha3.Update(input, 33);
    sha3.Finish(hash);

    const UINT8 * rho = hash;
    const UINT8 * sigma = hash + 32;

    PolyMatrix A;

    for ( INT32 i = 0; i < 3; i++ )
    {
        for ( INT32 j = 0; j < 3; j++ )
        {
            SampleNTT(A.mat[i][j], rho, i, j);
        }
    }

    PolyVec s;
    PolyVec e;

    for ( INT32 i = 0; i < 3; i++ )
    {
        SamplePolyEta2(s.vec[i], sigma, i);
        SamplePolyEta2(e.vec[i], sigma, i + 3);
    }

    for ( INT32 i = 0; i < 3; i++ )
    {
        PolyNTT(s.vec[i], s.vec[i]);
        PolyNTT(e.vec[i], e.vec[i]);
    }

    // t = A*s + e
    PolyVec t;
    Poly tmp1;
    Poly tmp2;
    Poly tmp3;

    for ( INT32 i = 0; i < 3; i++ )
    {
        PolyBaseMul(tmp1, A.mat[i][0], s.vec[0]);
        PolyBaseMul(tmp2, A.mat[i][1], s.vec[1]);
        PolyAdd(tmp3, tmp1, tmp2);
        PolyBaseMul(tmp1, A.mat[i][2], s.vec[2]);
        PolyAdd(tmp2, tmp1, tmp3);
        PolyAdd(t.vec[i], tmp2, e.vec[i]);
    }

    // ek = Encode(t) || rho
    ByteEncode12(ek, t.vec[0]);
    ByteEncode12(ek + 384, t.vec[1]);
    ByteEncode12(ek + 384 * 2, t.vec[2]);
    memcpy(ek + 384 * 3, rho, 32);

    // dk = Encode(s)
    ByteEncode12(dk, s.vec[0]);
    ByteEncode12(dk + 384, s.vec[1]);
    ByteEncode12(dk + 384 * 2, s.vec[2]);

    secure_zero(input, sizeof(input));
    secure_zero(hash, sizeof(hash));
    secure_zero(&s, sizeof(s));
    secure_zero(&e, sizeof(e));
    secure_zero(&tmp1, sizeof(tmp1));
    secure_zero(&tmp2, sizeof(tmp2));
    secure_zero(&tmp3, sizeof(tmp3));
}

BOOL CMlKem768::Encrypt(UINT8 c[1088], const UINT8 ek[1184], const UINT8 m[32], const UINT8 r[32])
{
    PolyVec t;

    if ( !ByteDecode12(t.vec[0], ek) |
         !ByteDecode12(t.vec[1], ek + 384) |
         !ByteDecode12(t.vec[2], ek + 384 * 2) )
    {
        return FALSE;
    }

    UINT8 rho[32];

    memcpy(rho, ek + 384 * 3, sizeof(rho));

    PolyMatrix A;

    for ( INT32 i = 0; i < 3; i++ )
    {
        for ( INT32 j = 0; j < 3; j++ )
        {
            SampleNTT(A.mat[i][j], rho, i, j);
        }
    }

    PolyVec y;
    PolyVec e1;

    for ( INT32 i = 0; i < 3; i++ )
    {
        SamplePolyEta2(y.vec[i], r, i);
        SamplePolyEta2(e1.vec[i], r, i + 3);
    }

    Poly e2;

    SamplePolyEta2(e2, r, 6);

    for ( INT32 i = 0; i < 3; i++ )
    {
        PolyNTT(y.vec[i], y.vec[i]);
    }

    Poly t1;
    Poly t2;
    PolyVec u;

    for ( INT32 i = 0; i < 3; i++ )
    {
        PolyBaseMul(t1, A.mat[0][i], y.vec[0]);
        PolyBaseMul(t2, A.mat[1][i], y.vec[1]);
        PolyAdd(t1, t1, t2);
        PolyBaseMul(t2, A.mat[2][i], y.vec[2]);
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
    PolyInvNTT(t2, t1);
    PolyAdd(t1, t2, e2);
    MessageToPoly(t2, m);
    PolyAdd(v, t1, t2);

    Compress10(t1, u.vec[0]);
    ByteEncode10(c, t1);
    Compress10(t1, u.vec[1]);
    ByteEncode10(c + 320, t1);
    Compress10(t1, u.vec[2]);
    ByteEncode10(c + 320 * 2, t1);
    Compress4(t1, v);
    ByteEncode4(c + 320 * 3, t1);

    secure_zero(&y, sizeof(y));
    secure_zero(&e1, sizeof(e1));
    secure_zero(&e2, sizeof(e2));
    secure_zero(&t1, sizeof(t1));
    secure_zero(&t2, sizeof(t2));
    secure_zero(&u, sizeof(u));

    return TRUE;
}

BOOL CMlKem768::Decrypt(UINT8 m[32], const UINT8 dk[1152], const UINT8 c[1088])
{
    PolyVec s;

    if ( !ByteDecode12(s.vec[0], dk) ||
         !ByteDecode12(s.vec[1], dk + 384) ||
         !ByteDecode12(s.vec[2], dk + 384 * 2) )
    {
        secure_zero(&s, sizeof(s));
        secure_zero(m, 32);
        return FALSE;
    }

    PolyVec u;
    Poly v;
    Poly t1;
    Poly t2;

    ByteDecode10(t1, c);
    Decompress10(u.vec[0], t1);
    ByteDecode10(t1, c + 320);
    Decompress10(u.vec[1], t1);
    ByteDecode10(t1, c + 320 * 2);
    Decompress10(u.vec[2], t1);
    ByteDecode4(t1, c + 320 * 3);
    Decompress4(v, t1);

    PolyNTT(u.vec[0], u.vec[0]);
    PolyNTT(u.vec[1], u.vec[1]);
    PolyNTT(u.vec[2], u.vec[2]);

    PolyBaseMul(t1, s.vec[0], u.vec[0]);
    PolyBaseMul(t2, s.vec[1], u.vec[1]);
    PolyAdd(t1, t1, t2);
    PolyBaseMul(t2, s.vec[2], u.vec[2]);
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

VOID CMlKem768::KeyGen(UINT8 ek[1184], UINT8 dk[2400], const UINT8 d[32], const UINT8 z[32])
{
    KPkeKeyGen(ek, dk, d);

    memcpy(dk + 384 * 3, ek, 1184);

    CSha3_256 sha3;
    sha3.GetHash(dk + 384 * 3 + 1184, ek, 1184);

    memcpy(dk + 384 * 3 + 1184 + 32, z, 32);
}

BOOL CMlKem768::Encaps(UINT8 c[1088], UINT8 k[32], const UINT8 ek[1184], const UINT8 m[32])
{
    CSha3_256 sha256;
    UINT8 h1[32];
    sha256.GetHash(h1, ek, 1184);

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
        secure_zero(c, 1088);
        secure_zero(k, 32);
    }

    secure_zero(h1, sizeof(h1));
    secure_zero(h2, sizeof(h2));
    secure_zero(input, sizeof(input));

    return ok;
}

BOOL CMlKem768::Decaps(UINT8 k[32], const UINT8 dk[2400], const UINT8 c[1088])
{
    const UINT8 * ek  = dk + 384 * 3;
    const UINT8 * h   = dk + 384 * 3 + 1184;
    const UINT8 * z   = dk + 384 * 3 + 1184 + 32;

    UINT8 hash[32];
    CSha3_256 sha256;
    BOOL ok;
    sha256.GetHash(hash, ek, 1184);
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

    UINT8 c2[1088];
    if ( !Encrypt(c2, ek, m, g + 32) )
    {
        secure_zero(m, sizeof(m));
        secure_zero(input, sizeof(input));
        secure_zero(g, sizeof(g));
        secure_zero(k, 32);
        return FALSE;
    }

    UINT8 input2[1088 + 32];
    memcpy(input2, z, 32);
    memcpy(input2 + 32, c, 1088);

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

BOOL CMlKem768::IsValidPublicKey(const UINT8 ek[1184])
{
    return IsValidPoly12(ek, 3);
}

BOOL CMlKem768::IsValidPrivateKey(const UINT8 dk[2400])
{
    const UINT8 * ek = dk + 384 * 3;
    const UINT8 * h  = dk + 384 * 3 + 1184;

    if ( !IsValidPoly12(dk, 3) ||
         !IsValidPoly12(ek, 3) )
    {
        return FALSE;
    }

    UINT8 hash[32];
    CSha3_256 sha256;
    sha256.GetHash(hash, ek, 1184);
    BOOL ok = secure_equal(hash, h, 32);

    secure_zero(hash, sizeof(hash));

    return ok;
}

