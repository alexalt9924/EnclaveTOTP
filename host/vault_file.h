#pragma once

#include <stdint.h>
#include <string>
#include <vector>

// On-disk format of %LOCALAPPDATA%\EnclaveTOTP\totp.sealed:
//   "ETOTP\0" (6 bytes) | u32 version | u32 blobLen | sealed blob
// The blob is EnclaveSealData output. Only this enclave, signed by the same
// certificate, on this PC can unseal it.

std::wstring VaultPath();
bool VaultExists();
bool ReadVault(std::vector<uint8_t>& blob, std::wstring& error);
bool WriteVault(const uint8_t* blob, uint32_t size, std::wstring& error);
