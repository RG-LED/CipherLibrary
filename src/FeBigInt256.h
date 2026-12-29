/* ========================================================================== */
/**
 * @file    FeBigInt256.h
 * @brief   256-bit BigInt class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_FEBIGINT256_H_)
#define _FEBIGINT256_H_

#include "FeBigInt.h"

class CFeBigInt256 : public CFeBigInt<256>
{
public:
    CFeBigInt256() : CFeBigInt<256>() { }
    CFeBigInt256(UINT32 n) : CFeBigInt<256>(n) { }
    CFeBigInt256(const UINT8 s[IntBytes]) : CFeBigInt<256>(s) { }
    CFeBigInt256(const CFeBigInt<256> & n) : CFeBigInt<256>(n) { }

    static CFeBigInt256 Zero;      // 0
    static CFeBigInt256 One;       // 1
    static CFeBigInt256 Two;       // 2
};

#endif // _FEBIGINT256_H_

