#pragma once

#include <stddef.h>
#include <stdint.h>
#include "TotpAbi.h"

// Decodes RFC 4648 base32 (case-insensitive; spaces, hyphens and trailing '='
// ignored). Returns the number of bytes written, or -1 on bad input/overflow.
int Base32Decode(const char* in, uint8_t* out, size_t outCap);

// RFC 6238 TOTP. Returns TE_OK and sets *code on success; *ntStatus receives
// the failing BCrypt status on TE_E_CRYPTO.
TeStatus ComputeTotp(uint32_t alg, const uint8_t* key, size_t keyLen,
                     uint64_t unixTime, uint32_t period, uint32_t digits,
                     uint32_t* code, int32_t* ntStatus);
