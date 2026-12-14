// enclave.cpp - TotpEnclave.dll: VBS enclave that holds the TOTP secret.
//
// The decrypted secret exists only in this enclave's memory. The host
// gets sealed blobs (to store on disk) and the computed codes, never the key.
#include <winenclave.h>
#include <string.h>
#include "TotpAbi.h"
#include "totp.h"
#include "marshal.h"

// ---------------------------------------------------------------------------
// Enclave image configuration. The loader reads this through the image's load
// config directory. FamilyID/ImageID are part of the sealing identity: do not
// change them, or every existing vault becomes unreadable.
// ---------------------------------------------------------------------------
#ifdef TE_DEBUG_ENCLAVE
#define TE_POLICY_FLAGS     IMAGE_ENCLAVE_POLICY_DEBUGGABLE
#define TE_SEAL_RUNTIME     ENCLAVE_RUNTIME_POLICY_ALLOW_FULL_DEBUG
#else
#define TE_POLICY_FLAGS     0
#define TE_SEAL_RUNTIME     0
#endif

extern "C" const IMAGE_ENCLAVE_CONFIG __enclave_config = {
    sizeof(IMAGE_ENCLAVE_CONFIG),
    IMAGE_ENCLAVE_MINIMUM_CONFIG_SIZE,
    TE_POLICY_FLAGS,
    0,      // NumberOfImports
    0,      // ImportList
    0,      // ImportEntrySize
    { 0x45, 0x54, 0x4F, 0x54, 0x50, 0x2D, 0x46, 0x41, 0x4D, 0x49, 0x4C, 0x59, 0x2D, 0x30, 0x30, 0x31 }, // FamilyID "ETOTP-FAMILY-001"
    { 0x45, 0x54, 0x4F, 0x54, 0x50, 0x2D, 0x49, 0x4D, 0x41, 0x47, 0x45, 0x2D, 0x2D, 0x30, 0x30, 0x31 }, // ImageID  "ETOTP-IMAGE--001"
    1,      // ImageVersion
    1,      // SecurityVersion
    0x10000000, // EnclaveSize (256 MB of address space reserved by the host)
    16,     // NumberOfThreads
    IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE
};

// ---------------------------------------------------------------------------
// Sealed record: the plaintext that EnclaveSealData encrypts.
// ---------------------------------------------------------------------------
#define TE_RECORD_MAGIC    0x43525445u  // 'ETRC'
#define TE_RECORD_VERSION  1u

#pragma pack(push, 1)
struct TeRecord {
    uint32_t magic;
    uint32_t version;
    uint32_t alg;
    uint32_t digits;
    uint32_t period;
    uint32_t secretLen;
    uint8_t  secret[TE_MAX_SECRET];
    char     label[TE_MAX_LABEL];
};
#pragma pack(pop)

// Static state. The host creates the enclave with ThreadCount = 1, so calls
// never run at the same time. Large buffers live here rather than on the
// enclave's small thread stack.
static TeRecord          g_record;
static bool              g_loaded = false;
static TeRecord          g_scratch;
static TE_PROVISION_ARGS g_prov;
static TE_LOAD_ARGS      g_load;
static TE_CODE_ARGS      g_code;

static inline void* StatusPtr(TeStatus s) { return (void*)(ULONG_PTR)s; }

static bool ValidParams(uint32_t alg, uint32_t digits, uint32_t period)
{
    if (alg != TE_ALG_SHA1 && alg != TE_ALG_SHA256 && alg != TE_ALG_SHA512) return false;
    if (digits < 6 || digits > 8) return false;
    if (period < 1 || period > 300) return false;
    return true;
}

static bool ValidRecord(const TeRecord& r)
{
    return r.magic == TE_RECORD_MAGIC && r.version == TE_RECORD_VERSION &&
           ValidParams(r.alg, r.digits, r.period) &&
           r.secretLen >= TE_MIN_SECRET && r.secretLen <= TE_MAX_SECRET;
}

static void WipeState()
{
    SecureZeroMemory(&g_record, sizeof(g_record));
    SecureZeroMemory(&g_scratch, sizeof(g_scratch));
    SecureZeroMemory(&g_prov, sizeof(g_prov));
    SecureZeroMemory(&g_load, sizeof(g_load));
    SecureZeroMemory(&g_code, sizeof(g_code));
    g_loaded = false;
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

extern "C" __declspec(dllexport) void* CALLBACK TE_Ping(void*)
{
    return (void*)(ULONG_PTR)TE_PING_MAGIC;
}

extern "C" __declspec(dllexport) void* CALLBACK TE_Provision(void* hostArgs)
{
    if (!CopyFromHost(&g_prov, hostArgs, sizeof(g_prov))) return StatusPtr(TE_E_BAD_POINTER);

    TeStatus st = TE_OK;
    g_prov.hresult = 0;
    g_prov.blobSize = 0;
    g_prov.base32[TE_MAX_BASE32 - 1] = '\0';
    g_prov.label[TE_MAX_LABEL - 1] = '\0';

    SecureZeroMemory(&g_scratch, sizeof(g_scratch));
    if (g_prov.size != sizeof(g_prov)) {
        st = TE_E_INVALID_ARG;
    } else if (!ValidParams(g_prov.alg, g_prov.digits, g_prov.period)) {
        st = TE_E_PARAMS;
    } else {
        int n = Base32Decode(g_prov.base32, g_scratch.secret, sizeof(g_scratch.secret));
        if (n < TE_MIN_SECRET) st = TE_E_BASE32;
        else g_scratch.secretLen = (uint32_t)n;
    }

    if (st == TE_OK) {
        g_scratch.magic = TE_RECORD_MAGIC;
        g_scratch.version = TE_RECORD_VERSION;
        g_scratch.alg = g_prov.alg;
        g_scratch.digits = g_prov.digits;
        g_scratch.period = g_prov.period;
        memcpy(g_scratch.label, g_prov.label, TE_MAX_LABEL);

        UINT32 sealedSize = 0;
        HRESULT hr = EnclaveSealData(&g_scratch, sizeof(g_scratch),
                                     ENCLAVE_IDENTITY_POLICY_SEAL_SAME_PRIMARY_CODE,
                                     TE_SEAL_RUNTIME,
                                     g_prov.blob, sizeof(g_prov.blob), &sealedSize);
        if (SUCCEEDED(hr)) {
            g_prov.blobSize = sealedSize;
            g_record = g_scratch;          // usable immediately, no reload needed
            g_loaded = true;
        } else {
            g_prov.hresult = hr;
            g_prov.blobSize = sealedSize;
            st = (hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)) ? TE_E_BUFFER_TOO_SMALL : TE_E_SEAL;
        }
    }

    // Write the result back. Zeroing base32 first also wipes the host's copy
    // of the secret text.
    SecureZeroMemory(g_prov.base32, sizeof(g_prov.base32));
    SecureZeroMemory(&g_scratch, sizeof(g_scratch));
    g_prov.status = st;
    if (!CopyToHost(hostArgs, &g_prov, sizeof(g_prov))) st = TE_E_BAD_POINTER;
    SecureZeroMemory(&g_prov, sizeof(g_prov));
    return StatusPtr(st);
}

extern "C" __declspec(dllexport) void* CALLBACK TE_LoadSealed(void* hostArgs)
{
    if (!CopyFromHost(&g_load, hostArgs, sizeof(g_load))) return StatusPtr(TE_E_BAD_POINTER);

    TeStatus st = TE_OK;
    g_load.hresult = 0;
    if (g_load.size != sizeof(g_load) || g_load.blobSize == 0 || g_load.blobSize > TE_MAX_BLOB) {
        st = TE_E_INVALID_ARG;
    } else {
        UINT32 outSize = 0;
        UINT32 flags = 0;
        SecureZeroMemory(&g_scratch, sizeof(g_scratch));
        HRESULT hr = EnclaveUnsealData(g_load.blob, g_load.blobSize,
                                       &g_scratch, sizeof(g_scratch), &outSize,
                                       nullptr, &flags);
        if (FAILED(hr)) {
            g_load.hresult = hr;
            st = TE_E_UNSEAL;
        } else if (outSize != sizeof(g_scratch) || !ValidRecord(g_scratch)) {
            st = TE_E_FORMAT;
        } else {
            g_scratch.label[TE_MAX_LABEL - 1] = '\0';
            g_record = g_scratch;
            g_loaded = true;
        }
        SecureZeroMemory(&g_scratch, sizeof(g_scratch));
    }

    // Send back only the status fields. The blob already belongs to the host.
    TE_LOAD_ARGS* host = (TE_LOAD_ARGS*)hostArgs;
    uint32_t status = st;
    int32_t hresult = g_load.hresult;
    SecureZeroMemory(&g_load, sizeof(g_load));
    if (!CopyToHost(&host->status, &status, sizeof(status)) ||
        !CopyToHost(&host->hresult, &hresult, sizeof(hresult))) {
        return StatusPtr(TE_E_BAD_POINTER);
    }
    return StatusPtr(st);
}

extern "C" __declspec(dllexport) void* CALLBACK TE_GetCode(void* hostArgs)
{
    if (!CopyFromHost(&g_code, hostArgs, sizeof(g_code))) return StatusPtr(TE_E_BAD_POINTER);

    TeStatus st = TE_OK;
    uint64_t now = g_code.unixTime;
    SecureZeroMemory(&g_code, sizeof(g_code));
    g_code.size = sizeof(g_code);
    g_code.unixTime = now;

    if (!g_loaded) {
        st = TE_E_NOT_LOADED;
    } else {
        uint32_t code = 0;
        int32_t ntStatus = 0;
        st = ComputeTotp(g_record.alg, g_record.secret, g_record.secretLen,
                         now, g_record.period, g_record.digits, &code, &ntStatus);
        if (st == TE_OK) {
            g_code.code = code;
            g_code.digits = g_record.digits;
            g_code.period = g_record.period;
            g_code.secondsRemaining = g_record.period - (uint32_t)(now % g_record.period);
            memcpy(g_code.label, g_record.label, TE_MAX_LABEL);
        } else {
            g_code.hresult = ntStatus;
        }
    }

    g_code.status = st;
    if (!CopyToHost(hostArgs, &g_code, sizeof(g_code))) st = TE_E_BAD_POINTER;
    SecureZeroMemory(&g_code, sizeof(g_code));
    return StatusPtr(st);
}

extern "C" __declspec(dllexport) void* CALLBACK TE_Wipe(void*)
{
    WipeState();
    return StatusPtr(TE_OK);
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_DETACH) WipeState();
    return TRUE;
}
