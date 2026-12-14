/* ========================================================================== */
/**
 * @file    mlkembase.cpp
 * @brief   ML-KEM base class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "mlkembase.h"
#include "shake128.h"
#include "shake256.h"
#include "secure.h"

static const INT16 Zeta[] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154
};

static const INT16 InvZeta[] = {
       1, 1600,   40,  749, 2481, 1432, 2699,  687,
    1583, 2760,   69,  543, 2532, 3136, 1410, 2267,
    2508, 1355,  450,  936,  447, 2794, 1235, 1903,
    1996, 1089, 3273,  283, 1853, 1990,  882, 3033,
    2419, 2102,  219,  855, 2681, 1848,  712,  682,
     927, 1795,  461, 1891, 2877, 2522, 1894, 1010,
    1414, 2009, 3296,  464, 2697,  816, 1352, 2679,
    1274, 1052, 1025, 2132, 1573,   76, 2998, 3040,
    1175, 2444,  394, 1219, 2300, 1455, 2117, 1607,
    2443,  554, 1179, 2186, 2303, 2926, 2237,  525,
     735,  863, 2768, 1230, 2572,  556, 3010, 2266,
    1684, 1239,  780, 2954,  109, 1292, 1031, 1745,
    2688, 3061,  992, 2596,  941,  892, 1021, 2390,
     642, 1868, 2377, 1482, 1540,  540, 1678, 1626,
     279,  314, 1173, 2573, 3096,   48,  667, 1920,
    2229, 1041, 2606, 1692,  680, 2746,  568, 3312
};

static const INT16 CBD3[] = {
       0,    1,    1,    2,    1,    2,    2,    3, 3328,    0,    0,    1,    0,    1,    1,    2,
    3328,    0,    0,    1,    0,    1,    1,    2, 3327, 3328, 3328,    0, 3328,    0,    0,    1,
    3328,    0,    0,    1,    0,    1,    1,    2, 3327, 3328, 3328,    0, 3328,    0,    0,    1,
    3327, 3328, 3328,    0, 3328,    0,    0,    1, 3326, 3327, 3327, 3328, 3327, 3328, 3328,    0
};

static const INT16 CBD2[] = {
       0,    1,    1,    2, 3328,    0,    0,    1, 3328,    0,    0,    1, 3327, 3328, 3328,    0
};

INT16 CMlKemBase::ModQ(INT32 x)
{
    INT32 r = x % 3329;
    if ( r < 0 )
    {
        r += 3329;
    }
    return (INT16)r;
}

VOID CMlKemBase::PolyAdd(Poly & c, const Poly & a, const Poly & b)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = a.coeffs[i] + b.coeffs[i];
        if ( c.coeffs[i] >= 3329 )
        {
            c.coeffs[i] -= 3329;
        }
    }
}

VOID CMlKemBase::PolySub(Poly & c, const Poly & a, const Poly & b)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = a.coeffs[i] - b.coeffs[i];
        if ( c.coeffs[i] < 0 )
        {
            c.coeffs[i] += 3329;
        }
    }
}

VOID CMlKemBase::PolyNTT(Poly & r, const Poly & a)
{
    INT32 k = 1;

    r = a;

    for ( INT32 len = 128; len >= 2; len >>= 1 )
    {
        for ( INT32 start = 0; start < 256; start += 2 * len )
        {
            INT16 z = Zeta[k++];

            for ( INT32 j = start; j < start + len; j++ )
            {
                INT16 t = ModQ((INT32)z * r.coeffs[j + len]);
                INT16 u = r.coeffs[j];

                INT32 n = (INT32)u + t;
                if ( n >= 3329 )
                {
                    n -= 3329;
                }
                r.coeffs[j] = (INT16)n;
                n = (INT32)u - t;
                if ( n < 0 )
                {
                    n += 3329;
                }
                r.coeffs[j + len] = (INT16)n;
            }
        }
    }
}

VOID CMlKemBase::PolyInvNTT(Poly & r, const Poly & a)
{
    r = a;

    for ( INT32 len = 2; len <= 128; len <<= 1 )
    {
        INT32 k = 128 / len;

        for ( INT32 start = 0; start < 256; start += 2 * len )
        {
            INT16 zi = InvZeta[k++];

            for ( INT32 j = start; j < start + len; j++ )
            {
                INT16 u = r.coeffs[j];
                INT16 v = r.coeffs[j + len];

                INT32 n = (INT32)u + v;
                if ( n >= 3329 )
                {
                    n -= 3329;
                }
                r.coeffs[j] = (INT16)n;
                r.coeffs[j + len] = ModQ((INT32)(u - v) * zi);
            }
        }
    }

    // invert of 128 = 3303 (mod 3329)
    for ( INT32 i = 0; i < 256; i++ )
    {
        r.coeffs[i] = ModQ((INT32)r.coeffs[i] * 3303);
    }
}

VOID CMlKemBase::BaseMul(INT16 a0, INT16 a1, INT16 b0, INT16 b1, INT16 gamma, INT16 & c0, INT16 & c1)
{
    c0 = ModQ((INT32)a0 * b0 + ModQ((INT32)gamma * ModQ((INT32)a1 * b1)));
    c1 = ModQ((INT32)a0 * b1 + (INT32)a1 * b0);
}

VOID CMlKemBase::PolyBaseMul(Poly & c, const Poly & a, const Poly & b)
{
    for ( INT32 i = 0; i < 64; i++ )
    {
        INT16 gamma = Zeta[64 + i];

        BaseMul(
            a.coeffs[4 * i + 0],
            a.coeffs[4 * i + 1],
            b.coeffs[4 * i + 0],
            b.coeffs[4 * i + 1],
            gamma,
            c.coeffs[4 * i + 0],
            c.coeffs[4 * i + 1]
        );

        BaseMul(
            a.coeffs[4 * i + 2],
            a.coeffs[4 * i + 3],
            b.coeffs[4 * i + 2],
            b.coeffs[4 * i + 3],
            3329 - gamma,
            c.coeffs[4 * i + 2],
            c.coeffs[4 * i + 3]
        );
    }
}

VOID CMlKemBase::SampleNTT(Poly & a, const UINT8 rho[32], INT32 i, INT32 j)
{
    UINT8 seed[34];
    memcpy(seed, rho, 32);
    seed[32] = (UINT8)j;
    seed[33] = (UINT8)i;

    CShake128 shake;

    shake.Clear();
    shake.Absorb(seed, sizeof(seed));
    shake.Finish();

    for ( INT32 k = 0; ; )
    {
        UINT8 buf[3];
        shake.Squeeze(buf, sizeof(buf));
        INT16 d1 = buf[0] | ((buf[1] & 0x0f) << 8);
        INT16 d2 = (buf[1] >> 4) | (buf[2] << 4);
        if ( d1 < 3329 )
        {
            a.coeffs[k] = d1;
            if ( ++k >= 256 )
            {
                break;
            }
        }
        if ( d2 < 3329 )
        {
            a.coeffs[k] = d2;
            if ( ++k >= 256 )
            {
                break;
            }
        }
    }
}

VOID CMlKemBase::SamplePolyCBD3(Poly & a, const UINT8 buf[192])
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        INT32 idx = i * 6 / 8;
        INT32 bit = (i * 6) % 8;
        UINT32 img = buf[idx] >> bit;
        if ( bit > 2 )
        {
            img |= (UINT32)buf[idx + 1] << (8 - bit);
        }
        a.coeffs[i] = CBD3[img & 0x3f];
    }
}

VOID CMlKemBase::SamplePolyCBD2(Poly & a, const UINT8 buf[128])
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        INT32 idx = i / 2;
        INT32 bit = (i % 2) * 4;
        a.coeffs[i] = CBD2[(buf[idx] >> bit) & 0x0f];
    }
}

VOID CMlKemBase::SamplePolyEta3(Poly & a, const UINT8 sigma[32], INT32 n)
{
    UINT8 seed[33];
    memcpy(seed, sigma, 32);
    seed[32] = (UINT8)n;

    UINT8 buf[192];
    CShake256 shake;
    shake.Shake256(buf, sizeof(buf), seed, sizeof(seed));

    SamplePolyCBD3(a, buf);

    secure_zero(seed, sizeof(seed));
    secure_zero(buf, sizeof(buf));
}

VOID CMlKemBase::SamplePolyEta2(Poly & a, const UINT8 sigma[32], INT32 n)
{
    UINT8 seed[33];
    memcpy(seed, sigma, 32);
    seed[32] = (UINT8)n;

    UINT8 buf[128];
    CShake256 shake;
    shake.Shake256(buf, sizeof(buf), seed, sizeof(seed));

    SamplePolyCBD2(a, buf);

    secure_zero(seed, sizeof(seed));
    secure_zero(buf, sizeof(buf));
}

VOID CMlKemBase::ByteEncode12(UINT8 out[384], const Poly & a)
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        UINT16 x = (UINT16)a.coeffs[i * 2    ];
        UINT16 y = (UINT16)a.coeffs[i * 2 + 1];

        out[i * 3    ] = (UINT8) (x     );
        out[i * 3 + 1] = (UINT8)((x >> 8) | (y << 4));
        out[i * 3 + 2] = (UINT8) (y >> 4);
    }
}

BOOL CMlKemBase::ByteDecode12(Poly & a, const UINT8 in[384])
{
    BOOL ng = FALSE;
    for ( INT32 i = 0; i < 128; i++ )
    {
        UINT16 x = (in[i * 3    ]     ) | ((UINT16)(in[i * 3 + 1] & 0x0f) << 8);
        UINT16 y = (in[i * 3 + 1] >> 4) | ((UINT16) in[i * 3 + 2]         << 4);

        a.coeffs[i * 2    ] = (INT16)x;
        a.coeffs[i * 2 + 1] = (INT16)y;
        ng |= (x >= 3329) | (y >= 3329);
    }
    return !ng;
}

VOID CMlKemBase::ByteEncode10(UINT8 out[320], const Poly & a)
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

VOID CMlKemBase::ByteDecode10(Poly & a, const UINT8 in[320])
{
    for ( INT32 i = 0; i < 64; i++ )
    {
        a.coeffs[i * 4    ] = (in[i * 5    ]     ) | (((UINT16)in[i * 5 + 1] & 0x03) << 8);
        a.coeffs[i * 4 + 1] = (in[i * 5 + 1] >> 2) | (((UINT16)in[i * 5 + 2] & 0x0f) << 6);
        a.coeffs[i * 4 + 2] = (in[i * 5 + 2] >> 4) | (((UINT16)in[i * 5 + 3] & 0x3f) << 4);
        a.coeffs[i * 4 + 3] = (in[i * 5 + 3] >> 6) | (((UINT16)in[i * 5 + 4]       ) << 2);
    }
}

VOID CMlKemBase::ByteEncode4(UINT8 out[128], const Poly & a)
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        out[i] = (UINT8)((a.coeffs[i * 2] & 0x0f) | (a.coeffs[i * 2 + 1] << 4));
    }
}

VOID CMlKemBase::ByteDecode4(Poly & a, const UINT8 in[128])
{
    for ( INT32 i = 0; i < 128; i++ )
    {
        a.coeffs[i * 2    ] = in[i] & 0x0f;
        a.coeffs[i * 2 + 1] = in[i] >> 4;
    }
}

VOID CMlKemBase::Compress10(Poly & c, const Poly & a)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = ((((UINT32)a.coeffs[i] << 11) + 3329) / (2 * 3329)) & 0x03ff;
    }
}

VOID CMlKemBase::Decompress10(Poly & c, const Poly & a)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = (INT16)((3329U * a.coeffs[i] + 0x0200) >> 10);
    }
}

VOID CMlKemBase::Compress4(Poly & c, const Poly & a)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = ((((UINT32)a.coeffs[i] << 5) + 3329) / (2 * 3329)) & 0x000f;
    }
}

VOID CMlKemBase::Decompress4(Poly & c, const Poly & a)
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        c.coeffs[i] = (INT16)((3329U * a.coeffs[i] + 0x0008) >> 4);
    }
}

VOID CMlKemBase::MessageToPoly(Poly & a, const UINT8 m[32])
{
    for ( INT32 i = 0; i < 256; i++ )
    {
        INT32 idx = i / 8;
        UINT8 bit = 1 << (i & 7);
        a.coeffs[i] = ((m[idx] & bit) != 0) ? 1665 : 0;
    }
}

VOID CMlKemBase::PolyToMessage(UINT8 m[32], const Poly & a)
{
    for ( INT32 i = 0; i < 32; i++ )
    {
        UINT8 sum = 0;
        for ( INT32 j = 0; j < 8; j++ )
        {
            sum |= (UINT8)(((((INT32)a.coeffs[i * 8 + j] * 4 + 3329) / (2 * 3329)) & 1) << j);
        }
        m[i] = sum;
    }
}

BOOL CMlKemBase::IsValidPoly12(const UINT8 poly[], INT32 num)
{
    for ( INT32 i = 0; i < num; i++ )
    {
        const UINT8 * p = &poly[i * 384];
        for ( INT32 j = 0; j < 128; j++ )
        {
            if ( ((UINT16)p[j * 3] | ((UINT16)(p[j * 3 + 1] & 0x0f) << 8)) >= 3329 ||
                 (((UINT16)p[j * 3 + 1] >> 4) | ((UINT16)p[j * 3 + 2] << 4)) >= 3329 )
            {
                return FALSE;
            }
        }

    }
    return TRUE;
}

