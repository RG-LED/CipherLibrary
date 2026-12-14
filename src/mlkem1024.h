/* ========================================================================== */
/**
 * @file    mlkem1024.h
 * @brief   ML-KEM1024 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLKEM1024_H_)
#define _MLKEM1024_H_

#include "mlkembase.h"

class CMlKem1024 : public CMlKemBase
{
public:
    static VOID KeyGen(UINT8 ek[1568], UINT8 dk[3168], const UINT8 d[32], const UINT8 z[32]);
    static BOOL Encaps(UINT8 c[1568], UINT8 k[32], const UINT8 ek[1568], const UINT8 m[32]);
    static BOOL Decaps(UINT8 k[32], const UINT8 dk[3168], const UINT8 c[1568]);

    static BOOL IsValidPublicKey(const UINT8 ek[1568]);
    static BOOL IsValidPrivateKey(const UINT8 dk[3168]);

private:
    struct PolyVec {
        Poly vec[4];
    };

    struct PolyMatrix {
        Poly mat[4][4];
    };

    static VOID ByteEncode11(UINT8 out[352], const Poly & a);
    static VOID ByteDecode11(Poly & a, const UINT8 in[352]);
    static VOID ByteEncode5(UINT8 out[160], const Poly & a);
    static VOID ByteDecode5(Poly & a, const UINT8 in[160]);
    static VOID Compress11(Poly & c, const Poly & a);
    static VOID Decompress11(Poly & c, const Poly & a);
    static VOID Compress5(Poly & c, const Poly & a);
    static VOID Decompress5(Poly & c, const Poly & a);

    static VOID KPkeKeyGen(UINT8 ek[1568], UINT8 dk[1536], const UINT8 d[32]);
    static BOOL Encrypt(UINT8 c[1568], const UINT8 ek[1568], const UINT8 m[32], const UINT8 r[32]);
    static BOOL Decrypt(UINT8 m[32], const UINT8 dk[1536], const UINT8 c[1568]);
};

#endif // _MLKEM1024_H_

