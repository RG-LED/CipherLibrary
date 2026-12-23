/* ========================================================================== */
/**
 * @file    slhdsa.cpp
 * @brief   SLH-DSA class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#include "slhdsa.h"
#include "sha224.h"
#include "sha256.h"
#include "sha384.h"
#include "sha512.h"
#include "sha512_224.h"
#include "sha512_256.h"
#include "sha3.h"
#include "shake128.h"
#include "shake256.h"

const CSlhDsaBase::SlhDsaParams CSlhDsaBase::m_paramTable[3][2] = {
    { //   h   d   h'  a   k   m
        { 63,  7,  9, 12, 14, 30 },
        { 66, 22,  3,  6, 33, 34 }
    },                
    { //   h   d   h'  a   k   m
        { 63,  7,  9, 14, 17, 39 },
        { 66, 22,  3,  8, 33, 42 }
    },                
    { //   h   d   h'  a   k   m
        { 64,  8,  8, 14, 22, 47 },
        { 68, 17,  4,  9, 35, 49 }
    }
};

SIZE_T CSlhDsaBase::MakePrehash(UINT8 out[], UINT8 oid[11], const UINT8 * msg, SIZE_T msglen, PreHash hash)
{
    static const UINT8 oidcommon[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };
    UINT8 id;
    SIZE_T len;

    switch ( hash )
    {
        case SHA224:
            {
                CSha224 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 28;
                id = 0x04;
            }
            break;

        case SHA256:
            {
                CSha256 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 32;
                id = 0x01;
            }
            break;

        case SHA384:
            {
                CSha384 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 48;
                id = 0x02;
            }
            break;

        case SHA512:
            {
                CSha512 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 64;
                id = 0x03;
            }
            break;

        case SHA512_224:
            {
                CSha512_224 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 28;
                id = 0x05;
            }
            break;

        case SHA512_256:
            {
                CSha512_256 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 32;
                id = 0x06;
            }
            break;

        case SHA3_224:
            {
                CSha3_224 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 28;
                id = 0x07;
            }
            break;

        case SHA3_256:
            {
                CSha3_256 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 32;
                id = 0x08;
            }
            break;

        case SHA3_384:
            {
                CSha3_384 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 48;
                id = 0x09;
            }
            break;

        case SHA3_512:
            {
                CSha3_512 sha;
                sha.Update(msg, msglen);
                sha.Finish(out);
                len = 64;
                id = 0x0a;
            }
            break;

        case SHAKE128:
            {
                CShake128 shake128;
                shake128.Shake128(out, 32, msg, msglen);
                len = 32;
                id = 0x0b;
            }
            break;

        case SHAKE256:
            {
                CShake256 shake256;
                shake256.Shake256(out, 64, msg, msglen);
                len = 64;
                id = 0x0c;
            }
            break;

        case Pure:
        default:
            return 0;
    }

    memcpy(oid, oidcommon, sizeof(oidcommon));
    oid[sizeof(oidcommon)] = id;

    return len;
}

