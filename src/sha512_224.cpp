/* ========================================================================== */
/**
 * @file    Sha512_224.cpp
 * @brief   SHA-512/224 hash class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "sha512_224.h"
#include "secure.h"

/* ========================================================================== */
/**
 * SHA-512/224 hash class
 */
/* ========================================================================== */

/* ========================================================================== */
/**
 * initialize instance
 *
 * prepare calculation
 * @param           none
 * @return          none
 */
/* ========================================================================== */
VOID CSha512_224::Initialize(VOID)
{
    static const UINT64 Initial_H[8] =
    {
        0x8c3d37c819544da2ULL, 0x73e1996689dcd4d6ULL,
        0x1dfab7ae32ff9c82ULL, 0x679dd514582f9fcfULL,
        0x0f6d2b697bd44da8ULL, 0x77e36f7304c48942ULL,
        0x3f9d85a86a1d36c8ULL, 0x1112e6ad91d692a1ULL
    };

    CSha512Base::Initialize(Initial_H);
}


/* ========================================================================== */
/**
 * finish calculation
 *
 * calculate last part to get hash value
 * @param[out]      hash        pointer to store result
 * @return          none
 */
/* ========================================================================== */
VOID CSha512_224::Finish(UINT8 hash[28])
{
    CSha512Base::Finish();

    for ( INT32 i = 0; i < 3; i++ )
    {
        hash[i * 8    ] = (UINT8)(m_H[i] >> 56);
        hash[i * 8 + 1] = (UINT8)(m_H[i] >> 48);
        hash[i * 8 + 2] = (UINT8)(m_H[i] >> 40);
        hash[i * 8 + 3] = (UINT8)(m_H[i] >> 32);
        hash[i * 8 + 4] = (UINT8)(m_H[i] >> 24);
        hash[i * 8 + 5] = (UINT8)(m_H[i] >> 16);
        hash[i * 8 + 6] = (UINT8)(m_H[i] >>  8);
        hash[i * 8 + 7] = (UINT8) m_H[i];
    }
    hash[24] = (UINT8)(m_H[3] >> 56);
    hash[25] = (UINT8)(m_H[3] >> 48);
    hash[26] = (UINT8)(m_H[3] >> 40);
    hash[27] = (UINT8)(m_H[3] >> 32);
}

