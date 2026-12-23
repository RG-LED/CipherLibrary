/* ========================================================================== */
/**
 * @file    slhdsadefs.h
 * @brief   SLH-DSA definition class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_SLHDSADEFS_H_)
#define _SLHDSADEFS_H_

#include "BasicDefs.h"

enum class SlhDsaHash
{
    SHA2,
    SHAKE
};

enum class SlhDsaSecurity
{
    S128,
    S192,
    S256
};

enum class SlhDsaVariant
{
    Small,
    Fast
};

enum class SlhDsaAddressType : UINT32
{
    WotsHash  = 0,
    WotsPk    = 1,
    Tree      = 2,
    ForsTree  = 3,
    ForsRoots = 4,
    WotsPrf   = 5,
    ForsPrf   = 6
};

struct SlhDsaAddress
{
    UINT8 data[32] = { 0 };

    VOID SetLayer(UINT32 layer)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[3 - i] = (UINT8)(layer >> (i * 8));
        }
    }

    VOID SetTree(UINT64 tree)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[4 + i] = 0;
        }
        for ( INT32 i = 0; i < 8; i++ )
        {
            data[15 - i] = (UINT8)(tree >> (i * 8));
        }
    }

    VOID SetType(SlhDsaAddressType type)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[19 - i] = (UINT8)((UINT32)type >> (i * 8));
        }
        for ( INT32 i = 0; i < 12; i++ )
        {
            data[20 + i] = 0;
        }
    }

    VOID SetKeyPair(UINT32 keyPair)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[23 - i] = (UINT8)(keyPair >> (i * 8));
        }
    }

    UINT32 GetKeyPair() const
    {
        UINT32 keyPair = 0;
        for ( INT32 i = 0; i < 4; i++ )
        {
            keyPair |= ((UINT32)data[23 - i] << (i * 8));
        }
        return keyPair;
    }

    VOID SetChain(UINT32 chain)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[27 - i] = (UINT8)(chain >> (i * 8));
        }
    }

    VOID SetHash(UINT32 hash)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[31 - i] = (UINT8)(hash >> (i * 8));
        }
    }

    VOID SetTreeHeight(UINT32 height)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[27 - i] = (UINT8)(height >> (i * 8));
        }
    }

    VOID SetTreeIndex(UINT32 index)
    {
        for ( INT32 i = 0; i < 4; i++ )
        {
            data[31 - i] = (UINT8)(index >> (i * 8));
        }
    }

    UINT32 GetTreeIndex() const
    {
        UINT32 index = 0;
        for ( INT32 i = 0; i < 4; i++ )
        {
            index |= ((UINT32)data[31 - i] << (i * 8));
        }
        return index;
    }
};

struct SlhDsaAddressC
{
    UINT8 data[22] = { 0 };

    VOID Compress(const SlhDsaAddress & a)
    {
        data[0] = a.data[3];
        memcpy(&data[1], &a.data[8], 8);
        data[9] = a.data[19];
        memcpy(&data[10], &a.data[20], 12);
    }
};

#endif // _SLHDSADEFS_H_

