/* ========================================================================== */
/**
 * @file    mlkem768.h
 * @brief   ML-KEM768 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLKEM768_H_)
#define _MLKEM768_H_

#include "mlkembase.h"

class CMlKem768 : public CMlKemBase
{
public:
    static VOID KeyGen(UINT8 ek[1184], UINT8 dk[2400], const UINT8 d[32], const UINT8 z[32]);
    static BOOL Encaps(UINT8 c[1088], UINT8 k[32], const UINT8 ek[1184], const UINT8 m[32]);
    static BOOL Decaps(UINT8 k[32], const UINT8 dk[2400], const UINT8 c[1088]);

    static BOOL IsValidPublicKey(const UINT8 ek[1184]);
    static BOOL IsValidPrivateKey(const UINT8 dk[2400]);

private:
    struct PolyVec {
        Poly vec[3];
    };

    struct PolyMatrix {
        Poly mat[3][3];
    };

    static VOID KPkeKeyGen(UINT8 ek[1184], UINT8 dk[1152], const UINT8 d[32]);
    static BOOL Encrypt(UINT8 c[1088], const UINT8 ek[1184], const UINT8 m[32], const UINT8 r[32]);
    static BOOL Decrypt(UINT8 m[32], const UINT8 dk[1152], const UINT8 c[1088]);
};

#endif // _MLKEM768_H_

