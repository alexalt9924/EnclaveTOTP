// totp.cpp - base32 decoding and RFC 6238 TOTP using CNG (bcrypt) HMAC.
// Built into the enclave; also compiles in normal user mode for unit tests.
#include <windows.h>
#include <bcrypt.h>
#include "totp.h"

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

static int Base32Value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

int Base32Decode(const char* in, uint8_t* out, size_t outCap)
{
    uint32_t buffer = 0;
    int bits = 0;
    size_t n = 0;
    bool sawPad = false;

    for (const char* p = in; *p; ++p) {
        char c = *p;
        if (c == ' ' || c == '-' || c == '\t') continue;
        if (c == '=') { sawPad = true; continue; }
        if (sawPad) return -1;               // data after padding
        int v = Base32Value(c);
        if (v < 0) return -1;
        buffer = (buffer << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (n >= outCap) return -1;
            out[n++] = (uint8_t)(buffer >> bits);
        }
    }
    buffer = 0;
    return (int)n;
}

TeStatus ComputeTotp(uint32_t alg, const uint8_t* key, size_t keyLen,
                     uint64_t unixTime, uint32_t period, uint32_t digits,
                     uint32_t* code, int32_t* ntStatus)
{
    static const uint32_t kPow10[] = { 1, 10, 100, 1000, 10000, 100000,
                                       1000000, 10000000, 100000000 };
    LPCWSTR algId;
    ULONG macLen;
    switch (alg) {
    case TE_ALG_SHA1:   algId = BCRYPT_SHA1_ALGORITHM;   macLen = 20; break;
    case TE_ALG_SHA256: algId = BCRYPT_SHA256_ALGORITHM; macLen = 32; break;
    case TE_ALG_SHA512: algId = BCRYPT_SHA512_ALGORITHM; macLen = 64; break;
    default: return TE_E_PARAMS;
    }
    if (period == 0 || digits < 6 || digits > 8 || keyLen == 0) return TE_E_PARAMS;

    uint64_t counter = unixTime / period;
    uint8_t msg[8];
    for (int i = 7; i >= 0; --i) { msg[i] = (uint8_t)counter; counter >>= 8; }

    uint8_t mac[64] = {};
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    TeStatus result = TE_E_CRYPTO;

    NTSTATUS s = BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (NT_SUCCESS(s))
        s = BCryptCreateHash(hAlg, &hHash, nullptr, 0, (PUCHAR)key, (ULONG)keyLen, 0);
    if (NT_SUCCESS(s))
        s = BCryptHashData(hHash, msg, sizeof(msg), 0);
    if (NT_SUCCESS(s))
        s = BCryptFinishHash(hHash, mac, macLen, 0);

    if (NT_SUCCESS(s)) {
        uint32_t offset = mac[macLen - 1] & 0x0F;
        uint32_t bin = ((uint32_t)(mac[offset] & 0x7F) << 24) |
                       ((uint32_t)mac[offset + 1] << 16) |
                       ((uint32_t)mac[offset + 2] << 8) |
                       (uint32_t)mac[offset + 3];
        *code = bin % kPow10[digits];
        result = TE_OK;
    } else if (ntStatus) {
        *ntStatus = (int32_t)s;
    }

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    SecureZeroMemory(mac, sizeof(mac));
    return result;
}
