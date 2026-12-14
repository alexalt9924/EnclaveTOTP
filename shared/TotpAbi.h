// TotpAbi.h - call contract between TotpHost.exe and TotpEnclave.dll.
//
// Every enclave export has the CallEnclave signature  void* Fn(void* param)
// and returns a TeStatus cast to a pointer. `param` points at one of the
// fixed-size structs below, which lives in HOST memory. The enclave copies the
// whole struct in once, works on its private copy, and copies it back out
// once. All buffers are inline so there are no nested host pointers to chase.
#pragma once

#include <stdint.h>

#define TE_ABI_VERSION 1

#define TE_MAX_BASE32   192   // base32 chars incl. NUL (enough for a 64-byte key + separators)
#define TE_MAX_SECRET    64   // decoded key bytes (SHA-512 block-sized key)
#define TE_MIN_SECRET    10   // 80 bits; anything shorter is almost certainly a typo
#define TE_MAX_LABEL    128   // UTF-8 bytes incl. NUL
#define TE_MAX_BLOB    4096   // sealed blob capacity

#define TE_PING_MAGIC  0x544F5450u  // 'TOTP'

typedef enum TeStatus : uint32_t {
    TE_OK = 0,
    TE_E_INVALID_ARG,
    TE_E_BAD_POINTER,
    TE_E_NOT_LOADED,
    TE_E_BASE32,
    TE_E_PARAMS,
    TE_E_BUFFER_TOO_SMALL,
    TE_E_SEAL,
    TE_E_UNSEAL,
    TE_E_FORMAT,
    TE_E_CRYPTO,
    TE_E_CALL_FAILED,   // host-side only: CallEnclave/GetProcAddress failed
} TeStatus;

typedef enum TeAlg : uint32_t {
    TE_ALG_SHA1   = 1,
    TE_ALG_SHA256 = 2,
    TE_ALG_SHA512 = 3,
} TeAlg;

// TE_Provision: base32 secret in, sealed blob out. The enclave zeroes `base32`
// in the host's copy of the struct when it writes the result back.
typedef struct TE_PROVISION_ARGS {
    uint32_t size;                    // in: sizeof(TE_PROVISION_ARGS)
    uint32_t alg;                     // in: TeAlg
    uint32_t digits;                  // in: 6..8
    uint32_t period;                  // in: seconds, 1..300
    char     base32[TE_MAX_BASE32];   // in: NUL-terminated
    char     label[TE_MAX_LABEL];     // in: UTF-8, display only
    uint32_t status;                  // out: TeStatus
    int32_t  hresult;                 // out: underlying HRESULT/NTSTATUS on failure
    uint32_t blobSize;                // out: sealed size (or required size)
    uint8_t  blob[TE_MAX_BLOB];       // out
} TE_PROVISION_ARGS;

// TE_LoadSealed: sealed blob in.
typedef struct TE_LOAD_ARGS {
    uint32_t size;
    uint32_t blobSize;                // in
    uint8_t  blob[TE_MAX_BLOB];       // in
    uint32_t status;                  // out
    int32_t  hresult;                 // out
} TE_LOAD_ARGS;

// TE_GetCode: current time in, code out. The secret never leaves the enclave.
typedef struct TE_CODE_ARGS {
    uint32_t size;
    uint32_t reserved;
    uint64_t unixTime;                // in: seconds since 1970-01-01 UTC
    uint32_t status;                  // out
    int32_t  hresult;                 // out
    uint32_t code;                    // out
    uint32_t digits;                  // out
    uint32_t period;                  // out
    uint32_t secondsRemaining;        // out
    char     label[TE_MAX_LABEL];     // out
} TE_CODE_ARGS;
