/* ========================================================================== */
/**
 * @file    ristretto255.h
 * @brief   Ristretto255 class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_RISTRETTO255_H_)
#define _RISTRETTO255_H_

#include "fe25519.h"

#define TIME_CONSTANT_TABLE 1

class CRistretto255
{
public:
    struct Point
    {
    public:
        Point() { Identity(); }
        Point(const UINT8 c[4][CFe25519::IntBytes]) : x(c[0]), y(c[1]), z(c[2]), t(c[3]) { }

        BOOL Decode(const UINT8 in[CFe25519::IntBytes]) { return CRistretto255::Decode(*this, in); }
        VOID Encode(UINT8 out[CFe25519::IntBytes]) const { CRistretto255::Encode(out, *this); }

        /* Group operations */
        VOID Add(const Point & p) { CRistretto255::Add(*this, *this, p); }
        VOID Sub(const Point & p) { CRistretto255::Sub(*this, *this, p); }
        VOID Negate() { CRistretto255::Negate(*this, *this); }
        BOOL Equal(const Point & a) const { return CRistretto255::Equal(*this, a); }

        /* Scalar multiplication */
        VOID ScalarMult(const CScalarL25519 & s) { CRistretto255::ScalarMult(*this, s, *this); }
        VOID ScalarMultBase(const CScalarL25519 & s) { CRistretto255::ScalarMultBase(*this, s); }

        /* Constants */
        VOID Identity() { CRistretto255::Identity(*this); }
        VOID BasePoint() { CRistretto255::BasePoint(*this); }

        /* Element derivation */
        VOID FromUniformBytes(const UINT8 uniform[64]) { CRistretto255::FromUniformBytes(*this, uniform); }

    private:
        friend CRistretto255;
        /* Internal extended Edwards coordinates */
        CFe25519 x;
        CFe25519 y;
        CFe25519 z;
        CFe25519 t;
    };

    /* Encoding */
    static BOOL Decode(Point & p, const UINT8 in[32]);
    static VOID Encode(UINT8 out[32], const Point & p);

    /* Group operations */
    static VOID Add(Point & r, const Point & p, const Point & q);
    static VOID Sub(Point & r, const Point & p, const Point & q);
    static VOID Negate(Point & r, const Point & p);
    static BOOL Equal(const Point & a, const Point & b);

    /* Scalar multiplication */
    static VOID ScalarMult(Point & r, const CScalarL25519 & s, const Point & p);
    static VOID ScalarMultBase(Point & r, const CScalarL25519 & s);

    /* Constants */
    static VOID Identity(Point & r);
    static VOID BasePoint(Point & r);

    /* Element derivation */
    static VOID FromUniformBytes(Point & r, const UINT8 uniform[64]);

private:
    static BOOL IsNegative(const CFe25519 & a) { return a.IsOdd(); }
    static BOOL IsZero(const CFe25519 & a) { return a.IsZero(); }
    static BOOL Equal(const CFe25519 & a, const CFe25519 & b) { return a == b; }
    static VOID Absolute(CFe25519 & out, const CFe25519 & a);
    static VOID Double(Point & r, const Point & P);
    static VOID ConditionalMove(Point & p, const Point & q, INT32 flag);
    static BOOL SqrtRatioM1(CFe25519 & r, const CFe25519 & u, const CFe25519 & v);
    static VOID Map(CRistretto255::Point & r, const CFe25519 & t);
#if TIME_CONSTANT_TABLE
    static VOID SelectTable(Point & m, INT32 n);
#endif
};

#endif // _RISTRETTO255_H_

