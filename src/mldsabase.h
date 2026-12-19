/* ========================================================================== */
/**
 * @file    mldsabase.h
 * @brief   ML-DSA base class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLDSABASE_H_)
#define _MLDSABASE_H_

#include "BasicDefs.h"
#include "shake256.h"

class CMlDsaBase
{
public:
    enum ML_DSA_HASH
    {
        Pure = 0,
        SHA224,
        SHA256,
        SHA384,
        SHA512,
        SHA512_224,
        SHA512_256,
        SHA3_224,
        SHA3_256,
        SHA3_384,
        SHA3_512,
        SHAKE128,
        SHAKE256
    };

protected:
    struct Poly {
        INT32 coeffs[256];
    };

    static INT32 ModQ(INT64 x);

    static VOID PolyCenterModQ(Poly & b, const Poly & a);
    static VOID PolyPositiveModQ(Poly & b, const Poly & a);

    static VOID PolyAdd(Poly & c, const Poly & a, const Poly & b);
    static VOID PolySub(Poly & c, const Poly & a, const Poly & b);
    static VOID PolyNTT(Poly & r, const Poly & a);
    static VOID PolyInvNTT(Poly & r, const Poly & a);

    static VOID PolyMulNTT(Poly & c, const Poly & a, const Poly & b);

    static VOID RejNTTPoly(Poly & a, const UINT8 rho[32], INT32 i, INT32 j);
    static VOID RejBoundedPolyEta2(Poly & a, const UINT8 seed[64], UINT16 nonce);
    static VOID RejBoundedPolyEta4(Poly & a, const UINT8 seed[64], UINT16 nonce);

    static VOID ByteEncode10(UINT8 out[320], const Poly & a);
    static VOID ByteDecode10(Poly & a, const UINT8 in[320]);
    static VOID ByteEncodeEta2(UINT8 out[96], const Poly & a);
    static VOID ByteDecodeEta2(Poly & a, const UINT8 in[96]);
    static VOID ByteEncodeEta4(UINT8 out[128], const Poly & a);
    static VOID ByteDecodeEta4(Poly & a, const UINT8 in[128]);
    static VOID ByteEncodeT0(UINT8 out[416], const Poly & a);
    static VOID ByteDecodeT0(Poly & a, const UINT8 in[416]);

    static BOOL AbsorbContext(CShake256 & shake, const UINT8 * ctx, SIZE_T ctxlen, ML_DSA_HASH hash);
    static BOOL AbsorbMessage(CShake256 & shake, const UINT8 * msg, SIZE_T msglen, ML_DSA_HASH hash);

};

#endif // _MLDSABASE_H_

