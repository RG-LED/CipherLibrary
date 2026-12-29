/* ========================================================================== */
/**
 * @file    Sha512_256.cpp
 * @brief   SHA-512/256 hash class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "sha512_256.h"
#include "secure.h"

/* ========================================================================== */
/**
 * SHA-512/256 hash class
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
VOID CSha512_256::Initialize(VOID)
{
    static const UINT64 Initial_H[8] =
    {
        0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL,
        0x2393b86b6f53b151ULL, 0x963877195940eabdULL,
        0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL,
        0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL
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
VOID CSha512_256::Finish(UINT8 hash[32])
{
    CSha512Base::Finish();

    for ( INT32 i = 0; i < 4; i++ )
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
}

