// marshal.cpp - validated copies across the host/enclave boundary.
//
// The host can change its own memory at any time, so inputs are copied into
// enclave memory exactly once and only the private copy is used afterwards
// (no time-of-check/time-of-use double reads).
#include <winenclave.h>
#include "marshal.h"

static ULONG_PTR g_enclaveBase = 0;
static ULONG_PTR g_enclaveEnd = 0;
static bool g_initialized = false;

static bool EnsureInit()
{
    if (g_initialized) return true;
    ENCLAVE_INFORMATION info = {};
    if (FAILED(EnclaveGetEnclaveInformation(sizeof(info), &info))) return false;
    g_enclaveBase = (ULONG_PTR)info.BaseAddress;
    g_enclaveEnd = g_enclaveBase + info.Size;
    g_initialized = true;
    return true;
}

static bool IsHostRange(const void* p, size_t size)
{
    if (!p || size == 0 || !EnsureInit()) return false;
    ULONG_PTR start = (ULONG_PTR)p;
    ULONG_PTR end = start + size;
    if (end < start) return false;                       // overflow
    return end <= g_enclaveBase || start >= g_enclaveEnd; // no overlap
}

bool CopyFromHost(void* enclaveDst, const void* hostSrc, size_t size)
{
    if (!IsHostRange(hostSrc, size)) return false;
    return SUCCEEDED(EnclaveCopyIntoEnclave(enclaveDst, hostSrc, size));
}

bool CopyToHost(void* hostDst, const void* enclaveSrc, size_t size)
{
    if (!IsHostRange(hostDst, size)) return false;
    return SUCCEEDED(EnclaveCopyOutOfEnclave(hostDst, enclaveSrc, size));
}
