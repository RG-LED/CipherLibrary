/* ========================================================================== */
/**
 * @file    RandomGenerator.cpp
 * @brief   Random generation routine (for Windows)
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if defined(_WIN32)
    #include <windows.h>
#elif defined(__linux__)
    #include <unistd.h>
    #include <uuid/uuid.h>
#else
    #error Unsupported platform
#endif

#include "mutex"
#include "time.h"
#include "RandomGenerator.h"
#include "chacha20.h"
#include "sha256.h"
#include "secure.h"

static CChacha20 randomizer;
static std::mutex * random_mutex = NULL;

#if defined(__linux__)
UINT32 GetTickCount()
{
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);

    return (UINT32)((UINT64)ts.tv_sec * 1000 + (UINT64)ts.tv_nsec / 1000000);
}
#endif

CRandomGenerator::CRandomGenerator()
{
#if defined(_WIN32)
    GUID guid;
    CoCreateGuid(&guid);
#elif defined(__linux__)
    uuid_t guid;
    uuid_generate_random(guid);
#endif

    UINT32 seed[3];
    seed[0] = (UINT32)time(NULL);
#if defined(_WIN32)
    DWORD pid = GetCurrentProcessId();
#elif defined(__linux__)
    pid_t pid = getpid();
#endif
    seed[1] = ((pid >> 16) | (pid << 16)) ^ GetTickCount();
    seed[2] = (UINT32)(UINT64)this;

    UINT8 seed32[32];
    UINT8 nonce12[12];

    CSha256 sha;
    sha.Initialize();
    sha.Update((UINT8 *)&guid, sizeof(guid));
    sha.Update((UINT8 *)&seed, sizeof(seed));
    sha.Finish(seed32);

    memcpy(nonce12, seed, sizeof(nonce12));

    if ( random_mutex == NULL )
    {
        random_mutex = new std::mutex;
    }

    std::lock_guard<std::mutex> lock(*random_mutex);
    randomizer.Initialize(seed32, nonce12);
    secure_zero(&guid, sizeof(guid));
    secure_zero(seed32, sizeof(seed32));
    secure_zero(nonce12, sizeof(nonce12));
}

VOID CRandomGenerator::Fill(UINT8 * p, SIZE_T len)
{
    std::lock_guard<std::mutex> lock(*random_mutex);
    randomizer.Read(p, len);
}

UINT8 CRandomGenerator::GetByte()
{
    std::lock_guard<std::mutex> lock(*random_mutex);
    return randomizer.Read8();
}

UINT16 CRandomGenerator::GetWord()
{
    std::lock_guard<std::mutex> lock(*random_mutex);
    return randomizer.Read16();
}

UINT32 CRandomGenerator::GetDword()
{
    std::lock_guard<std::mutex> lock(*random_mutex);
    return randomizer.Read32();
}

