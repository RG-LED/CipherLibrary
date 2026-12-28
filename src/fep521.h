/* ========================================================================== */
/**
 * @file    fep521.h
 * @brief   P521 finit field number class for ECDSA
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_FEP521_H_)
#define _FEP521_H_

#include "FeBigInt544.h"

class CFeP521Base : public CFeBigInt544
{
public:
    CFeP521Base() { }
    CFeP521Base(UINT32 n) : CFeBigInt544(n) { }
    CFeP521Base(const UINT8 s[68]) : CFeBigInt544(s) { }
    CFeP521Base(const CFeBigInt544 & n) : CFeBigInt544(n) { }

    VOID fromBytesBE(const UINT8 s[], SIZE_T size = 66) { CFeBigInt544::fromBytesBE(s, size); }
    VOID toBytesBE(UINT8 out[], SIZE_T size = 66) const { CFeBigInt544::toBytesBE(out, size); }

protected:
    static VOID ConditionalAdd(CFeP521Base & a, const CFeP521Base & n);
    static VOID ConditionalSub(CFeP521Base & a, const CFeP521Base & n);
};

// field element: F_p (p = 2^521 - 1)
class CFeP521 : public CFeP521Base
{
public:
    CFeP521() { }
    CFeP521(UINT32 n) : CFeP521Base(n) { }
    CFeP521(const UINT8 s[66]) : CFeP521Base(s) { }
    CFeP521(const CFeBigInt544 & n) : CFeP521Base(n) { }

    // basic operations (mod p)
    static VOID Add(CFeP521 & out, const CFeP521 & a, const CFeP521 & b);
    static VOID Sub(CFeP521 & out, const CFeP521 & a, const CFeP521 & b);
    static VOID Mul(CFeP521 & out, const CFeP521 & a, const CFeP521 & b);
    static VOID Neg(CFeP521 & out, const CFeP521 & a);
    static VOID Inv(CFeP521 & out, const CFeP521 & a); // inverse
    static VOID Pow(CFeP521 & out, const CFeP521 & a, const CFeP521 & b);

    static CFeP521 P;   // 2^521 - 1
    static CFeP521 P2;  // P - 2
    static CFeP521 A;   // -3 = P - 3
    static CFeP521 B;
    static CFeP521 Gx;
    static CFeP521 Gy;
    VOID ReduceModP() { ModP(*this, *this); }

private:
    static VOID Mul(FOLD_BUF & out, const FOLD_BUF & a, const CFeP521 & b);
    static VOID ModP(CFeP521 & out, const CFeP521 & a);
    static VOID ModP(CFeP521 & out, FOLD_BUF & buf);
    static VOID ModP(FOLD_BUF & buf);

    static VOID FoldP(FOLD_BUF & a);
};


class CScalarN521 : public CFeP521Base
{
public:
    CScalarN521();
    CScalarN521(UINT32 n) : CFeP521Base(n) { }
    CScalarN521(const UINT8 s[66]) : CFeP521Base(s) { }
    CScalarN521(const CFeBigInt544 & n) : CFeP521Base(n) { }

    static VOID Add(CScalarN521 & out, const CScalarN521 & a, const CScalarN521 & b);
    static VOID Sub(CScalarN521 & out, const CScalarN521 & a, const CScalarN521 & b);
    static VOID Mul(CScalarN521 & out, const CScalarN521 & a, const CScalarN521 & b);
    static VOID Inv(CScalarN521 & out, const CScalarN521 & a); // inverse
    static VOID Pow(CScalarN521 & out, const CScalarN521 & a, const CScalarN521 & b);
 
    VOID ReduceModN() { ModN(*this, *this); }
    VOID Normalize();

    static CScalarN521 N;       // N
    static CScalarN521 N2;      // N - 2
    static CScalarN521 Nhalf;   // N / 2

private:
    static VOID Mul(FOLD_BUF & out, const CScalarN521 & a, const CScalarN521 & b);
    static VOID Mul(FOLD_BUF & out, const FOLD_BUF & a, const CScalarN521 & b);
    static VOID ModN(CScalarN521 & out, const CScalarN521 & a);
    static VOID ModN(CScalarN521 & out, FOLD_BUF & buf);
};

#endif // _FEP521_H_

