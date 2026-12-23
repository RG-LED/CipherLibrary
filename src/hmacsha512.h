/* ========================================================================== */
/**
 * @file    hmacsha512.h
 * @brief   HMAC-SHA512 hash class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_HMACSHA512_H_)
#define _HMACSHA512_H_

#include "sha512.h"

class CHmacSha512
{
public:
    VOID Initialize(const UINT8 key[], SIZE_T len);
    VOID Update(const UINT8 * msg, SIZE_T len);
    VOID Finish(UINT8 hash[64]);

private:
    CSha512 m_iSha;
    CSha512 m_oSha;
};

#endif // #if !defined(_HMACSHA512_H_)

