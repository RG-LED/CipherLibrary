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

#include "BasicDefs.h"

class CFeBigInt544
{
public:
#define BI544_BASE_SIZE 4   /* 4 = dword */

    typedef UINT32  BASE_TYPE;
    typedef INT32   SBASE_TYPE;
    typedef UINT64  CALC_TYPE;
    typedef INT64   SCALC_TYPE;
#define BI544_BASE_SHIFT    32
#define BI544_CALC_SHIFT    64

#define BI544_BYTES     68
#define BI544_LIMBS     (BI544_BYTES / BI544_BASE_SIZE)   // number of limbs
#define BI544_FOLD_SIZE (BI544_LIMBS * 2 + 1)  // must satisfy BI544_FOLD_SIZE >= BI544_LIMBS * 2

#if BI544_LIMBS * 2 > BI544_FOLD_SIZE
#error "Invalid size order definition"
#endif

#define BI544_SHIFT_RIGHT_LIMB(n)   ((n) >>= BI544_BASE_SHIFT)
#define BI544_SHIFT_RIGHT_CARRY(c)  ((c) = ((c) >> (BI544_CALC_SHIFT - 1)) & 1)

public:
    CFeBigInt544();
    CFeBigInt544(UINT32 n);
    CFeBigInt544(const UINT8 s[BI544_BYTES]);
    CFeBigInt544(const CFeBigInt544 & n) { copy(n); }
    ~CFeBigInt544();

    static VOID Add(CFeBigInt544 & out, const CFeBigInt544 & n, const CFeBigInt544 & m);
    static VOID Sub(CFeBigInt544 & out, const CFeBigInt544 & n, const CFeBigInt544 & m);
    static VOID Mod(CFeBigInt544 & out, const CFeBigInt544 & n, const CFeBigInt544 & m);
    // static VOID Neg(CFeBigInt544 & out, const CFeBigInt544 & n);

    INT32 GetBit(INT32 bit) const;

    BOOL operator==(const CFeBigInt544 & rhs) const { return Cmp(rhs) == 0; }
    BOOL operator!=(const CFeBigInt544 & rhs) const { return Cmp(rhs) != 0; }
    BOOL operator>(const CFeBigInt544 & rhs) const { return Cmp(rhs) > 0; }
    BOOL operator>=(const CFeBigInt544 & rhs) const { return Cmp(rhs) >= 0; }
    BOOL operator<(const CFeBigInt544 & rhs) const { return Cmp(rhs) < 0; }
    BOOL operator<=(const CFeBigInt544 & rhs) const { return Cmp(rhs) <= 0; }

    BOOL operator==(INT32 rhs) const { return Cmp(rhs) == 0; }
    BOOL operator!=(INT32 rhs) const { return Cmp(rhs) != 0; }
    BOOL operator>(INT32 rhs) const { return Cmp(rhs) > 0; }
    BOOL operator>=(INT32 rhs) const { return Cmp(rhs) >= 0; }
    BOOL operator<(INT32 rhs) const { return Cmp(rhs) < 0; }
    BOOL operator<=(INT32 rhs) const { return Cmp(rhs) <= 0; }

    BOOL IsOdd() const { return (m_Limbs[0] & 1) != 0; }
    BOOL IsEven() const { return (m_Limbs[0] & 1) == 0; }

    BOOL IsMinus() const { return (m_Limbs[BI544_LIMBS - 1] & ((BASE_TYPE)1 << (BI544_BASE_SHIFT - 1))) != 0; }
    // BOOL IsPlus() const;
    BOOL IsZero() const;

    VOID fromBytesLE(const UINT8 * s, SIZE_T size = BI544_BYTES);
    VOID toBytesLE(UINT8 * out, SIZE_T size = BI544_BYTES) const;

    VOID fromBytesBE(const UINT8 * s, SIZE_T size = BI544_BYTES);
    VOID toBytesBE(UINT8 * out, SIZE_T size = BI544_BYTES) const;

    VOID cmux(const CFeBigInt544 & other, BASE_TYPE mask);
    VOID cswap(CFeBigInt544 & other, BASE_TYPE mask);
    VOID copy(const CFeBigInt544 & n);

    static CFeBigInt544 Zero;      // 0
    static CFeBigInt544 One;       // 1
    static CFeBigInt544 Two;       // 2

#if 0
    VOID ToHexText(CHAR8 * buf) const;
    VOID ToHex(CHAR8 * buf) const;
    VOID ToText(CHAR8 * buf) const;
    VOID FromText(const CHAR8 * buf);
#endif

protected:
    typedef BASE_TYPE FOLD_BUF[BI544_FOLD_SIZE];

    INT32 Cmp(const CFeBigInt544 & a) const { return Compare(*this, a); }
    static VOID Expand(FOLD_BUF & buf, const CFeBigInt544 & n);
    static VOID Extract(CFeBigInt544 & out, const FOLD_BUF & buf);
    static VOID Sub(FOLD_BUF & out, const CFeBigInt544 & a);
    static VOID Mul(FOLD_BUF & buf, const CFeBigInt544 & a, const CFeBigInt544 & b);
    static VOID Mul(FOLD_BUF & buf, const FOLD_BUF & a, const CFeBigInt544 & b);
    static VOID Mod(FOLD_BUF & buf, const CFeBigInt544 & a);
    static INT32 Compare(const CFeBigInt544 & a, const CFeBigInt544 & b);
    static INT32 GreaterEqual(const FOLD_BUF & a, const CFeBigInt544 & b);
    VOID Init();

    BASE_TYPE m_Limbs[BI544_LIMBS];  // fixed precision version
};

#endif // _FEBIGINT544_H_

