/* ========================================================================== */
/**
 * @file    FeBigInt544.h
 * @brief   544-bit BigInt class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_FEBIGINT544_H_)
#define _FEBIGINT544_H_

#include "FeBigInt.h"

class CFeBigInt544 : public CFeBigInt<544>
{
public:
    CFeBigInt544() : CFeBigInt<544>() { }
    CFeBigInt544(UINT32 n) : CFeBigInt<544>(n) { }
    CFeBigInt544(const UINT8 s[IntBytes]) : CFeBigInt<544>(s) { }
    CFeBigInt544(const CFeBigInt544 & n) : CFeBigInt<544>(n) { }

    static CFeBigInt544 Zero;      // 0
    static CFeBigInt544 One;       // 1
    static CFeBigInt544 Two;       // 2
};

#endif // _FEBIGINT544_H_

