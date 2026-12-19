/* ========================================================================== */
/**
 * @file    mldsa87.h
 * @brief   ML-DSA-87 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLDSA87_H_)
#define _MLDSA87_H_

#include "mldsabase.h"
#include "secure.h"

class CMlDsa87 : public CMlDsaBase
{
public:
    CMlDsa87() { }
    ~CMlDsa87();
    CMlDsa87(const CMlDsa87 &) = delete;
    CMlDsa87 & operator=(const CMlDsa87 &) = delete;

    VOID KeyGen(UINT8 pk[2592], UINT8 sk[4896], const UINT8 seed[32]);
    BOOL Sign(
            UINT8 sig[4627],
            const UINT8 sk[4896],
            const UINT8 * ctx,
            SIZE_T ctxlen,
            const UINT8 * msg,
            SIZE_T msglen,
            const UINT8 rnd[32],
            ML_DSA_HASH hash = Pure);
    BOOL Verify(
            const UINT8 pk[2592],
            const UINT8 sig[4627],
            const UINT8 * ctx,
            SIZE_T ctxlen,
            const UINT8 * msg,
            SIZE_T msglen,
            ML_DSA_HASH hash = Pure);

private:
    struct PolyVecL {
        Poly vec[7];
    };

    struct PolyVecK {
        Poly vec[8];
    };

    struct PolyMatrix {
        Poly mat[8][7];
    };

    static VOID ExpandMaskPoly(Poly & a, const UINT8 rhoprime[64], UINT16 nonce);

    static VOID ByteEncodeW1(UINT8 out[128], const Poly & a);
    static VOID ByteEncodeZ(UINT8 out[640], const Poly & z);
    static VOID ByteDecodeZ(Poly & z, const UINT8 in[640]);
    static BOOL ByteEncodeHint(UINT8 out[83], const PolyVecK & h);
    static BOOL ByteDecodeHint(PolyVecK & h, const UINT8 in[83]);

    static VOID SampleInBall(Poly & a, const UINT8 seed[64]);
    static INT32 MakeHint(PolyVecK & h, PolyVecK & ct0, PolyVecK & wcs2);
    static INT32 UseHint(INT32 hint, INT32 r);

    // These variables are here in order to reduce stack consumption
    PolyMatrix m_A;
    PolyVecL m_s1NTT;
    PolyVecK m_s2NTT;
    PolyVecK m_t0NTT;
    PolyVecK m_w;
    PolyVecK m_w1;
    PolyVecL m_yNTT;
    PolyVecK m_r;
    PolyVecK m_h;
};

#endif // _MLDSA87_H_

