/* ========================================================================== */
/**
 * @file    mlkembase.h
 * @brief   ML-KEM base class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLKEMBASE_H_)
#define _MLKEMBASE_H_

#include "BasicDefs.h"

class CMlKemBase
{
protected:
    struct Poly {
        INT16 coeffs[256];
    };

    static INT16 ModQ(INT32 x);

    static VOID PolyAdd(Poly & c, const Poly & a, const Poly & b);
    static VOID PolySub(Poly & c, const Poly & a, const Poly & b);
    static VOID PolyNTT(Poly & r, const Poly & a);
    static VOID PolyInvNTT(Poly & r, const Poly & a);
    static VOID BaseMul(INT16 a0, INT16 a1, INT16 b0, INT16 b1, INT16 gamma, INT16 & c0, INT16 & c1);
    static VOID PolyBaseMul(Poly & c, const Poly & a, const Poly & b);

    static VOID SampleNTT(Poly & a, const UINT8 rho[32], INT32 i, INT32 j);

    static VOID SamplePolyCBD3(Poly & a, const UINT8 buf[192]);
    static VOID SamplePolyCBD2(Poly & a, const UINT8 buf[128]);
    static VOID SamplePolyEta3(Poly & a, const UINT8 sigma[32], INT32 n);
    static VOID SamplePolyEta2(Poly & a, const UINT8 sigma[32], INT32 n);

    static VOID ByteEncode12(UINT8 out[384], const Poly & a);
    static BOOL ByteDecode12(Poly & a, const UINT8 in[384]);
    static VOID ByteEncode10(UINT8 out[320], const Poly & a);
    static VOID ByteDecode10(Poly & a, const UINT8 in[320]);
    static VOID ByteEncode4(UINT8 out[128], const Poly & a);
    static VOID ByteDecode4(Poly & a, const UINT8 in[128]);

    static VOID Compress10(Poly & c, const Poly & a);
    static VOID Decompress10(Poly & c, const Poly & a);
    static VOID Compress4(Poly & c, const Poly & a);
    static VOID Decompress4(Poly & c, const Poly & a);

    static VOID MessageToPoly(Poly & a, const UINT8 m[32]);
    static VOID PolyToMessage(UINT8 m[32], const Poly & a);

    static BOOL IsValidPoly12(const UINT8 poly[], INT32 num);
};

#endif // _MLKEMBASE_H_

