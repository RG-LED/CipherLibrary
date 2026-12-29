/* ========================================================================== */
/**
 * @file    FeBigInt512.h
 * @brief   512-bit BigInt class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_FEBIGINT512_H_)
#define _FEBIGINT512_H_

#include "FeBigInt.h"

class CFeBigInt512 : public CFeBigInt<512>
{
public:
    CFeBigInt512() : CFeBigInt<512>() { }
    CFeBigInt512(UINT32 n) : CFeBigInt<512>(n) { }
    CFeBigInt512(const UINT8 s[IntBytes]) : CFeBigInt<512>(s) { }
    CFeBigInt512(const CFeBigInt512 & n) : CFeBigInt<512>(n) { }

    static CFeBigInt512 Zero;      // 0
    static CFeBigInt512 One;       // 1
    static CFeBigInt512 Two;       // 2
};

#endif // _FEBIGINT512_H_
