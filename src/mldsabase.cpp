/* ========================================================================== */
/**
 * @file    mldsabase.cpp
 * @brief   ML-DSA base class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "mldsabase.h"
#include "sha224.h"
#include "sha256.h"
#include "sha384.h"
#include "sha512.h"
#include "sha512_224.h"
#include "sha512_256.h"
#include "sha3.h"
#include "shake128.h"
#include "shake256.h"
#include "secure.h"

static const INT32 Zeta[] = {
          1, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178,  557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292,  676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
     394148,  928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354,  556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066,  482649, 1148858, 5418153, 7814814,  169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313,  235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980,  621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
     348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
       1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243,   87208,  636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605,  822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411,  635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219,  141835, 8291116, 2513018, 7025525,  613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610,  586241, 7200804,  527981, 5637006,
    6903432, 1994046, 2491325, 6987258,  507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469,  749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542,  214880,  545376, 7609976,
    3105558, 7277073,  508145, 7826699,  860144, 3430436,  140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983
};

static const INT32 InvZeta[] = {
          1, 3572223, 4618904, 4614810, 3201430, 3145678, 2883726, 3201494,
    1221177, 7822959, 1005239, 4615550, 6250525, 5698129, 4837932,  601683,
    6096684, 5564778, 3585098,  642628, 6919699, 5926434, 6666122, 3227876,
    1335936, 7703827,  434125, 3524442, 1674615, 5717039, 4063053, 3370349,
    6522001, 5034454, 6526611, 5463079, 4510100, 7823561, 5188063, 2897314,
    3950053, 1716988, 1935799, 4623627, 3574466,  817536, 6621070, 4965348,
    6224367, 5138445, 4018989, 6308588, 3506380, 7284949, 7451668, 7986269,
    7220542, 4675594, 6279007, 3110818, 3586446, 5639874, 5197539, 4778199,
    6635910, 2236726, 1922253, 3818627, 2354215, 7369194,  327848, 8031605,
     459163,  653275, 6067579, 3467665, 2778788, 5697147, 2775755, 7023969,
    5006167, 5454601, 1226661, 4478945, 7759253, 5344437, 5919030, 1317678,
    2362063, 1300016, 4182915, 4898211, 2254727, 2391089, 6592474, 2579253,
    5121960, 3250154, 8145010, 6644104, 3197248, 6392603, 3488383, 4166425,
    3334383, 5917973, 8210729,  565603, 2962264, 7231559, 7897768, 6852351,
    4222329, 1109516, 2983781, 5569126, 3815725, 6442847, 6352299, 5871437,
     274060, 3121440, 3222807, 4197045, 4528402, 2635473, 7102792, 5307408,
     731434, 7325939,  781875, 6480365, 3773731, 3974485, 4849188,  303005,
     392707, 5454363, 1716814, 3014420, 2193087, 6022044, 5256655, 2185084,
    1514152, 8240173, 4949981, 7520273,  553718, 7872272, 1103344, 5274859,
     770441, 7835041, 8165537, 5016875, 5360024, 1370517,   11879, 4385746,
    3369273, 7216819, 6352379, 6715099, 6657188, 1615530, 5811406, 4399818,
    4022750, 7630840, 4231948, 2612853, 5370669, 5732423,  338420, 3033742,
    1834526,  724804, 1187885, 7872490, 1393159, 5889092, 6386371, 1476985,
    2743411, 7852436, 1179613, 7794176, 2033807, 2374402, 6275131, 1623354,
    2178965,  818761, 1879878, 6341273, 3472069, 4340221, 1921994,  458740,
    2218467, 1310261, 7767179, 1354892, 5867399,   89301, 8238582, 5382198,
      12417, 7126227, 5737437, 5184741, 3838479, 7140506, 6084318, 4633167,
    3180456,  268456, 3611750, 5992904, 1727088, 6187479, 1772588, 4146264,
    2455377,  250446, 7744461, 3551006, 3768948, 5702139, 3410568, 1685153,
    3759465, 3956944, 6783595, 1979497, 2454145, 7371052, 7557876,   27812,
    3716946, 3284915, 2296397, 3956745, 3965306, 7743490, 8293209, 7198174,
    5607817,   59148, 1780227, 5720009, 1455890, 2659525, 1935420, 8378664
};

// Precondition: -(Q-1)^2 <= x <= (Q-1)^2
// Returns x mod Q in [0, Q).
INT32 CMlDsaBase::ModQ(INT64 x)
{
//  INT64 r = x % 8380417;
//  return (INT32)((r < 0) ? r + 8380417 : r);

    constexpr UINT64 Q = 8380417;

    // make absolute value of x
    UINT64 sign = BOOL_TO_MASK64(x < 0);
    UINT64 a64 = ((UINT64)x ^ sign) - sign;

    // 2^23 = 8191 (mod q)
    for ( INT32 i = 0; i < 2; i++ )
    {
        UINT64 hi = a64 >> 23;
        UINT64 lo = a64 & 0x7fffff;
        a64 = lo + (hi << 13) - hi;
    }

    UINT32 hi = (UINT32)(a64 >> 23);
    UINT32 lo = a64 & 0x7fffff;
    UINT32 a32 = lo + (hi << 13) - hi;

    // 0 <= a < 2q
    UINT32 mask = BOOL_TO_MASK32(a32 >= (UINT32)Q);
    a32 -= (UINT32)Q & mask;

    // choose q-a32 if negative (0 if a32=0)
    UINT32 neg = ((UINT32)Q - a32) & BOOL_TO_MASK32(a32 != 0);
    a32 = (a32 & ~(UINT32)sign) | (neg & (UINT32)sign);

    return a32;
}

VOID CMlDsaBase::PolyCenterModQ(Poly & b, const Poly & a)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        INT32 v = a.coeffs[i];
        UINT32 mask = BOOL_TO_MASK32(v > 8380417 / 2);
        v -= (INT32)(mask & 8380417);
        b.coeffs[i] = v;
    }
}

VOID CMlDsaBase::PolyPositiveModQ(Poly & b, const Poly & a)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        INT32 v = a.coeffs[i];
        UINT32 mask = BOOL_TO_MASK32(v < 0);
        v += (INT32)(mask & 8380417);
        b.coeffs[i] = v;
    }
}

VOID CMlDsaBase::PolyAdd(Poly & c, const Poly & a, const Poly & b)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = a.coeffs[i] + b.coeffs[i];
        UINT32 mask = BOOL_TO_MASK32(c.coeffs[i] >= 8380417);
        c.coeffs[i] -= (INT32)(mask & 8380417);
        mask = BOOL_TO_MASK32(c.coeffs[i] < 0);
        c.coeffs[i] += (INT32)(mask & 8380417);
    }
}

VOID CMlDsaBase::PolySub(Poly & c, const Poly & a, const Poly & b)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = a.coeffs[i] - b.coeffs[i];
        UINT32 mask = BOOL_TO_MASK32(c.coeffs[i] < 0);
        c.coeffs[i] += (INT32)(mask & 8380417);
        mask = BOOL_TO_MASK32(c.coeffs[i] >= 8380417);
        c.coeffs[i] -= (INT32)(mask & 8380417);
    }
}

VOID CMlDsaBase::PolyNTT(Poly & r, const Poly & a)
{
    INT32 k = 1;

    r = a;

    for ( INT32 len = 128; len >= 1; len >>= 1 )
    {
        for ( INT32 start = 0; start < 256; start += 2 * len )
        {
            INT32 z = Zeta[k++];

            for ( INT32 j = start; j < start + len; j++ )
            {
                INT32 t = ModQ((INT64)z * r.coeffs[j + len]);
                INT32 u = r.coeffs[j];

                INT32 n = u + t;
                UINT32 mask = BOOL_TO_MASK32(n >= 8380417);
                n -= (INT32)(mask & 8380417);
                r.coeffs[j] = n;
                n = u - t;
                mask = BOOL_TO_MASK32(n < 0);
                n += (INT32)(mask & 8380417);
                r.coeffs[j + len] = n;
            }
        }
    }
}

VOID CMlDsaBase::PolyInvNTT(Poly & r, const Poly & a)
{
    r = a;

    for ( INT32 len = 1; len <= 128; len <<= 1 )
    {
        INT32 k = 128 / len;

        for ( INT32 start = 0; start < 256; start += 2 * len )
        {
            INT32 zi = InvZeta[k++];

            for ( INT32 j = start; j < start + len; j++ )
            {
                INT32 u = r.coeffs[j];
                INT32 v = r.coeffs[j + len];

                INT32 n = u + v;
                UINT32 mask = BOOL_TO_MASK32(n >= 8380417);
                n -= (INT32)(mask & 8380417);
                r.coeffs[j] = n;
                r.coeffs[j + len] = ModQ((INT64)(u - v) * zi);
            }
        }
    }

    // invert of 256 = 8347681 (mod 8380417)
    for ( INT32 i = 0; i < 256; i++ )
    {
        r.coeffs[i] = ModQ((INT64)r.coeffs[i] * 8347681);
    }
}

VOID CMlDsaBase::PolyMulNTT(Poly & c, const Poly & a, const Poly & b)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = ModQ((INT64)a.coeffs[i] * b.coeffs[i]);
    }
}

VOID CMlDsaBase::RejNTTPoly(Poly & a, const UINT8 rho[32], INT32 i, INT32 j)
{
    UINT8 seed[34];
    memcpy(seed, rho, 32);
    seed[32] = (UINT8)j;
    seed[33] = (UINT8)i;

    CShake128 shake;
    shake.Absorb(seed, sizeof(seed));
    shake.Finish();

    for ( INT32 k = 0; ; )
    {
        UINT8 buf[3];
        shake.Squeeze(buf, sizeof(buf));
        UINT32 d = (UINT32)buf[0] | ((UINT32)buf[1] << 8) | ((UINT32)(buf[2] & 0x7f) << 16);
        if ( d < 8380417 )
        {
            a.coeffs[k] = d;
            if ( ++k >= 256 )
            {
                break;
            }
        }
    }
}

VOID CMlDsaBase::RejBoundedPolyEta2(Poly & a, const UINT8 seed[64], UINT16 nonce)
{
    UINT8 n[2];

    n[0] = (UINT8)nonce;
    n[1] = (UINT8)(nonce >> 8);

    CShake256 shake;
    shake.Absorb(seed, 64);
    shake.Absorb(n, sizeof(n));
    shake.Finish();

    UINT8 buf[8];
    INT32 i = sizeof(buf);
    for ( INT32 k = 0; ; )
    {
        if ( i >= sizeof(buf) )
        {
            shake.Squeeze(buf, sizeof(buf));
            i = 0;
        }
        UINT8 d1 = buf[i] & 0x0f;
        UINT8 d2 = buf[i++] >> 4;
        if ( d1 != 15 )
        {
            a.coeffs[k] = 2 - d1 % 5;
            if ( ++k >= 256 )
            {
                break;
            }
        }
        if ( d2 != 15 )
        {
            a.coeffs[k] = 2 - d2 % 5;
            if ( ++k >= 256 )
            {
                break;
            }
        }
    }
    secure_zero(buf, sizeof(buf));
}

VOID CMlDsaBase::RejBoundedPolyEta4(Poly & a, const UINT8 seed[64], UINT16 nonce)
{
    UINT8 n[2];

    n[0] = (UINT8)nonce;
    n[1] = (UINT8)(nonce >> 8);

    CShake256 shake;
    shake.Absorb(seed, 64);
    shake.Absorb(n, sizeof(n));
    shake.Finish();

    UINT8 buf[8];
    INT32 i = sizeof(buf);
    for ( INT32 k = 0; ; )
    {
        if ( i >= sizeof(buf) )
        {
            shake.Squeeze(buf, sizeof(buf));
            i = 0;
        }
        UINT8 d1 = buf[i] & 0x0f;
        UINT8 d2 = buf[i++] >> 4;
        if ( d1 < 9 )
        {
            a.coeffs[k] = 4 - d1;
            if ( ++k >= 256 )
            {
                break;
            }
        }
        if ( d2 < 9 )
        {
            a.coeffs[k] = 4 - d2;
            if ( ++k >= 256 )
            {
                break;
            }
        }
    }
    secure_zero(buf, sizeof(buf));
}


VOID CMlDsaBase::ByteEncode10(UINT8 out[320], const Poly & a)
{
    for ( INT32 i = 0; i < 64; i++ )
    {
        UINT16 n1 = (UINT16)a.coeffs[i * 4    ] & 0x3ff;
        UINT16 n2 = (UINT16)a.coeffs[i * 4 + 1] & 0x3ff;
        UINT16 n3 = (UINT16)a.coeffs[i * 4 + 2] & 0x3ff;
        UINT16 n4 = (UINT16)a.coeffs[i * 4 + 3] & 0x3ff;

        out[i * 5]     = (UINT8) (n1     );
        out[i * 5 + 1] = (UINT8)((n1 >> 8) | (n2 << 2));
        out[i * 5 + 2] = (UINT8)((n2 >> 6) | (n3 << 4));
        out[i * 5 + 3] = (UINT8)((n3 >> 4) | (n4 << 6));
        out[i * 5 + 4] = (UINT8) (n4 >> 2);
    }
}

VOID CMlDsaBase::ByteDecode10(Poly & a, const UINT8 in[320])
{
    for ( INT32 i = 0; i < 64; i++ )
    {
        a.coeffs[i * 4    ] = (in[i * 5    ]     ) | (((UINT16)in[i * 5 + 1] & 0x03) << 8);
        a.coeffs[i * 4 + 1] = (in[i * 5 + 1] >> 2) | (((UINT16)in[i * 5 + 2] & 0x0f) << 6);
        a.coeffs[i * 4 + 2] = (in[i * 5 + 2] >> 4) | (((UINT16)in[i * 5 + 3] & 0x3f) << 4);
        a.coeffs[i * 4 + 3] = (in[i * 5 + 3] >> 6) | (((UINT16)in[i * 5 + 4]       ) << 2);
    }
}

VOID CMlDsaBase::ByteEncodeEta2(UINT8 out[96], const Poly & a)
{
    UINT32 p[8];
    for ( INT32 i = 0; i < 32; i++ )
    {
        for ( INT32 j = 0; j < 8; j++ )
        {
            p[j] = (UINT32)(2 - a.coeffs[i * 8 + j]);
        }
        out[i * 3    ] = (UINT8)( p[0]       | (p[1] << 3) | (p[2] << 6));
        out[i * 3 + 1] = (UINT8)((p[2] >> 2) | (p[3] << 1) | (p[4] << 4) | (p[5] << 7));
        out[i * 3 + 2] = (UINT8)((p[5] >> 1) | (p[6] << 2) | (p[7] << 5));
    }
    secure_zero(p, sizeof(p));
}

VOID CMlDsaBase::ByteDecodeEta2(Poly & a, const UINT8 in[96])
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        const UINT8 * p = &in[i * 3];
        a.coeffs[i * 8    ] = 2 - (p[0] & 0x07);
        a.coeffs[i * 8 + 1] = 2 - ((p[0] >> 3) & 0x07);
        a.coeffs[i * 8 + 2] = 2 - (((p[0] >> 6) | (p[1] << 2)) & 0x07);
        a.coeffs[i * 8 + 3] = 2 - ((p[1] >> 1) & 0x07);
        a.coeffs[i * 8 + 4] = 2 - ((p[1] >> 4) & 0x07);
        a.coeffs[i * 8 + 5] = 2 - (((p[1] >> 7) | (p[2] << 1)) & 0x07);
        a.coeffs[i * 8 + 6] = 2 - ((p[2] >> 2) & 0x07);
        a.coeffs[i * 8 + 7] = 2 - ((p[2] >> 5) & 0x07);
    }
}

VOID CMlDsaBase::ByteEncodeEta4(UINT8 out[128], const Poly & a)
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        UINT8 lo = (UINT8)(4 - a.coeffs[i * 2]);
        UINT8 hi = (UINT8)(4 - a.coeffs[i * 2 + 1]);
        out[i] = (UINT8)((lo & 0x0f) | (hi << 4));
    }
}

VOID CMlDsaBase::ByteDecodeEta4(Poly & a, const UINT8 in[128])
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        a.coeffs[i * 2    ] = 4 - (in[i] & 0x0f);
        a.coeffs[i * 2 + 1] = 4 - ((in[i] >> 4) & 0x0f);
    }
}

VOID CMlDsaBase::ByteEncodeT0(UINT8 out[416], const Poly & a)
{
    UINT32 p[8];
    for ( INT32 i = 0; i < 32; i++ )
    {
        for ( INT32 j = 0; j < 8; j++ )
        {
            p[j] = (UINT32)(4096 - a.coeffs[i * 8 + j]);
        }

        out[i * 13     ] = (UINT8) ((UINT32)p[0]      );
        out[i * 13 +  1] = (UINT8)(((UINT32)p[0] >>  8) | ((UINT32)p[1] << 5));
        out[i * 13 +  2] = (UINT8) ((UINT32)p[1] >>  3);
        out[i * 13 +  3] = (UINT8)(((UINT32)p[1] >> 11) | ((UINT32)p[2] << 2));
        out[i * 13 +  4] = (UINT8)(((UINT32)p[2] >>  6) | ((UINT32)p[3] << 7));
        out[i * 13 +  5] = (UINT8) ((UINT32)p[3] >>  1);
        out[i * 13 +  6] = (UINT8)(((UINT32)p[3] >>  9) | ((UINT32)p[4] << 4));
        out[i * 13 +  7] = (UINT8) ((UINT32)p[4] >>  4);
        out[i * 13 +  8] = (UINT8)(((UINT32)p[4] >> 12) | ((UINT32)p[5] << 1));
        out[i * 13 +  9] = (UINT8)(((UINT32)p[5] >>  7) | ((UINT32)p[6] << 6));
        out[i * 13 + 10] = (UINT8) ((UINT32)p[6] >>  2);
        out[i * 13 + 11] = (UINT8)(((UINT32)p[6] >> 10) | ((UINT32)p[7] << 3));
        out[i * 13 + 12] = (UINT8) ((UINT32)p[7] >>  5);
    }
    secure_zero(p, sizeof(p));
}

VOID CMlDsaBase::ByteDecodeT0(Poly & a, const UINT8 in[416])
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        const UINT8 * p = &in[i * 13];
        a.coeffs[i * 8    ] = 4096 - ((((UINT16)p[ 0]     ) | ((UINT16)p[ 1] << 8)) & 0x1fff);
        a.coeffs[i * 8 + 1] = 4096 - ((((UINT16)p[ 1] >> 5) | ((UINT16)p[ 2] << 3) | ((UINT16)p[ 3] << 11)) & 0x1fff);
        a.coeffs[i * 8 + 2] = 4096 - ((((UINT16)p[ 3] >> 2) | ((UINT16)p[ 4] << 6)) & 0x1fff);
        a.coeffs[i * 8 + 3] = 4096 - ((((UINT16)p[ 4] >> 7) | ((UINT16)p[ 5] << 1) | ((UINT16)p[ 6] <<  9)) & 0x1fff);
        a.coeffs[i * 8 + 4] = 4096 - ((((UINT16)p[ 6] >> 4) | ((UINT16)p[ 7] << 4) | ((UINT16)p[ 8] << 12)) & 0x1fff);
        a.coeffs[i * 8 + 5] = 4096 - ((((UINT16)p[ 8] >> 1) | ((UINT16)p[ 9] << 7)) & 0x1fff);
        a.coeffs[i * 8 + 6] = 4096 - ((((UINT16)p[ 9] >> 6) | ((UINT16)p[10] << 2) | ((UINT16)p[11] << 10)) & 0x1fff);
        a.coeffs[i * 8 + 7] = 4096 - ((((UINT16)p[11] >> 3) | ((UINT16)p[12] << 5)) & 0x1fff);
    }
}

BOOL CMlDsaBase::AbsorbContext(CShake256 & shake, const UINT8 * ctx, SIZE_T ctxlen, CMlDsaBase::MlDsaHash hash)
{
    if ( ctxlen > 255 )
    {
        return FALSE;
    }

    UINT8 pre[2];
    switch ( hash )
    {
        case Pure:
            pre[0] = 0;
            break;

        case SHA224:
        case SHA256:
        case SHA384:
        case SHA512:
        case SHA512_224:
        case SHA512_256:
        case SHA3_224:
        case SHA3_256:
        case SHA3_384:
        case SHA3_512:
        case SHAKE128:
        case SHAKE256:
            pre[0] = 1;
            break;

        default:
            return FALSE;
    }

    pre[1] = (UINT8)ctxlen;
    shake.Absorb(pre, sizeof(pre));
    shake.Absorb(ctx, ctxlen);

    return TRUE;
}


BOOL CMlDsaBase::AbsorbMessage(CShake256 & shake, const UINT8 * msg, SIZE_T msglen, CMlDsaBase::MlDsaHash hash)
{
    UINT8 oid;
    UINT8 buf[64];
    SIZE_T len;

    switch ( hash )
    {
        case Pure:
            shake.Absorb(msg, msglen);
            shake.Finish();
            return TRUE;

        case SHA224:
            {
                CSha224 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 28;
                oid = 0x04;
            }
            break;

        case SHA256:
            {
                CSha256 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 32;
                oid = 0x01;
            }
            break;

        case SHA384:
            {
                CSha384 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 48;
                oid = 0x02;
            }
            break;

        case SHA512:
            {
                CSha512 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 64;
                oid = 0x03;
            }
            break;

        case SHA512_224:
            {
                CSha512_224 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 28;
                oid = 0x05;
            }
            break;

        case SHA512_256:
            {
                CSha512_256 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 32;
                oid = 0x06;
            }
            break;

        case SHA3_224:
            {
                CSha3_224 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 28;
                oid = 0x07;
            }
            break;

        case SHA3_256:
            {
                CSha3_256 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 32;
                oid = 0x08;
            }
            break;

        case SHA3_384:
            {
                CSha3_384 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 48;
                oid = 0x09;
            }
            break;

        case SHA3_512:
            {
                CSha3_512 sha;
                sha.Update(msg, msglen);
                sha.Finish(buf);
                len = 64;
                oid = 0x0a;
            }
            break;

        case SHAKE128:
            {
                CShake128 shake128;
                shake128.Shake128(buf, 32, msg, msglen);
                len = 32;
                oid = 0x0b;
            }
            break;

        case SHAKE256:
            {
                CShake256 shake256;
                shake256.Shake256(buf, 64, msg, msglen);
                len = 64;
                oid = 0x0c;
            }
            break;

        default:
            return FALSE;
    }

    static const UINT8 id[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };
    shake.Absorb(id, sizeof(id));
    shake.Absorb(&oid, 1);
    shake.Absorb(buf, len);
    shake.Finish();

    secure_zero(buf, sizeof(buf));

    return TRUE;
}

