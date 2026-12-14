/* ========================================================================== */
/**
 * @file    mlkem512.h
 * @brief   ML-KEM512 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_MLKEM512_H_)
#define _MLKEM512_H_

#include "mlkembase.h"

class CMlKem512 : public CMlKemBase
{
public:
    static VOID KeyGen(UINT8 ek[800], UINT8 dk[1632], const UINT8 d[32], const UINT8 z[32]);
    static BOOL Encaps(UINT8 c[768], UINT8 K[32], const UINT8 ek[800], const UINT8 m[32]);
    static BOOL Decaps(UINT8 k[32], const UINT8 dk[1632], const UINT8 c[768]);

    static BOOL IsValidPublicKey(const UINT8 ek[800]);
    static BOOL IsValidPrivateKey(const UINT8 dk[1632]);

private:
    struct PolyVec {
        Poly vec[2];
    };

    struct PolyMatrix {
        Poly mat[2][2];
    };

    static VOID KPkeKeyGen(UINT8 ek[800], UINT8 dk[768], const UINT8 d[32]);
    static BOOL Encrypt(UINT8 c[768], const UINT8 ek[800], const UINT8 m[32], const UINT8 r[32]);
    static BOOL Decrypt(UINT8 m[32], const UINT8 dk[768], const UINT8 c[768]);
};

#endif // _MLKEM512_H_

