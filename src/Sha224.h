/* ========================================================================== */
/**
 * @file    Sha224.h
 * @brief   SHA-224 hash class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_SHA224_H_)
#define _SHA224_H_

#include "BasicDefs.h"

#define SHA224_BUFFER_SIZE 64

/* ========================================================================== */
/**
 * SHA-224 hash class
 */
/* ========================================================================== */

class CSha224
{
////////////////////////////////////////
// PUBLIC
////////////////////////////////////////
public:
    CSha224() { Initialize(); }
    ~CSha224();
    VOID Initialize(VOID);
    VOID Update(const UINT8 * data, SIZE_T len);
    VOID Finish(UINT8 hash[28]);

    static constexpr SIZE_T BlockSize = 64;
    static constexpr SIZE_T OutputSize = 32;

////////////////////////////////////////
// PROTECTED
////////////////////////////////////////
protected:

////////////////////////////////////////
// PRIVATE
////////////////////////////////////////
private:
    VOID CalculateHash(const UINT8 * data);
    VOID UpdateHash(const UINT32 w[64]);
    UINT8 m_Buffer[SHA224_BUFFER_SIZE];
    SIZE_T m_BufLen;
    UINT64 m_Len;
    UINT32 m_H[8];
};

#endif /* #if !defined(_SHA224_H_) */

