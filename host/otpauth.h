#pragma once

#include <string>
#include "TotpAbi.h"

// Parses what the user pasted into `args` (alg, digits, period, base32 and label):
//   - otpauth://totp/Issuer:account?secret=BASE32&issuer=..&digits=..&period=..&algorithm=..
//   - or a bare base32 secret
// The secret text is written straight into args.base32 and no other copy is
// kept. Every temporary buffer that held it is zeroed before return.
bool ParseOtpInput(const wchar_t* input, TE_PROVISION_ARGS& args, std::wstring& error);
