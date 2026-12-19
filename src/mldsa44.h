/* ========================================================================== */
/**
 * @file    mldsa44.h
 * @brief   ML-DSA-44 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLDSA44_H_)
#define _MLDSA44_H_

#include "mldsabase.h"
#include "secure.h"

class CMlDsa44 : public CMlDsaBase
{
public:
    CMlDsa44() { }
    ~CMlDsa44();
    CMlDsa44(const CMlDsa44 &) = delete;
    CMlDsa44 & operator=(const CMlDsa44 &) = delete;

    VOID KeyGen(UINT8 pk[1312], UINT8 sk[2560], const UINT8 seed[32]);
    BOOL Sign(
            UINT8 sig[2420],
            const UINT8 sk[2560],
            const UINT8 * ctx,
            SIZE_T ctxlen,
            const UINT8 * msg,
            SIZE_T msglen,
            const UINT8 rnd[32],
            ML_DSA_HASH hash = Pure);
    BOOL Verify(
            const UINT8 pk[1312],
            const UINT8 sig[2420],
            const UINT8 * ctx,
            SIZE_T ctxlen,
            const UINT8 * msg,
            SIZE_T msglen,
            ML_DSA_HASH hash = Pure);

private:
    struct PolyVec {
        Poly vec[4];
    };

    struct PolyMatrix {
        Poly mat[4][4];
    };

    static VOID ExpandMaskPoly(Poly & a, const UINT8 rhoprime[64], UINT16 nonce);

    static VOID ByteEncodeW1(UINT8 out[192], const Poly & a);
    static VOID ByteEncodeZ(UINT8 out[576], const Poly & z);
    static VOID ByteDecodeZ(Poly & z, const UINT8 in[576]);
    static BOOL ByteEncodeHint(UINT8 out[84], const PolyVec & h);
    static BOOL ByteDecodeHint(PolyVec & h, const UINT8 in[84]);

    static VOID SampleInBall(Poly & a, const UINT8 seed[32]);
    static INT32 MakeHint(PolyVec & h, PolyVec & ct0, PolyVec & wcs2);
    static INT32 UseHint(INT32 hint, INT32 r);

    // These variables are here in order to reduce stack consumption
    PolyMatrix m_A;
    PolyVec m_s1NTT;
    PolyVec m_s2NTT;
    PolyVec m_t0NTT;
    PolyVec m_w;
    PolyVec m_w1;
    PolyVec m_yNTT;
    PolyVec m_r;
    PolyVec m_h;
};

#endif // _MLDSA44_H_

