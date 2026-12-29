/* ========================================================================== */
/**
 * @file    FeBigInt384.h
 * @brief   384-bit BigInt class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_FEBIGINT384_H_)
#define _FEBIGINT384_H_

#include "FeBigInt.h"

class CFeBigInt384 : public CFeBigInt<384>
{
public:
    CFeBigInt384() : CFeBigInt<384>() { }
    CFeBigInt384(UINT32 n) : CFeBigInt<384>(n) { }
    CFeBigInt384(const UINT8 s[IntBytes]) : CFeBigInt<384>(s) { }
    CFeBigInt384(const CFeBigInt384 & n) : CFeBigInt<384>(n) { }

    static CFeBigInt384 Zero;      // 0
    static CFeBigInt384 One;       // 1
    static CFeBigInt384 Two;       // 2
};

#endif // _FEBIGINT384_H_

