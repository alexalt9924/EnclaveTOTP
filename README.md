# EnclaveTOTP

A TOTP authenticator (the 6-digit, 30-second codes used for two-factor sign-in) whose secret lives only inside a **VBS (Virtualization-Based Security) enclave**.

- **`TotpEnclave.dll`** is the enclave. It decrypts the stored secret, holds it, and computes codes. The secret never leaves the enclave.
- **`TotpHost.exe`** is a small Win32 window that shows the current code and a countdown.

**There is no background service.** The enclave starts when the window opens. When the window closes, the enclave wipes the secret and shuts down.

```
 TotpHost.exe (normal user mode)          TotpEnclave.dll (VTL1, isolated)
 ───────────────────────────────          ─────────────────────────────────
 read totp.sealed ──── blob ────────────▶ EnclaveUnsealData → secret (enclave memory only)
 timer: unix time ──────────────────────▶ HMAC(secret, time/period) → truncate
 show code       ◀──── 6 digits ───────── 
 on close ──────────── TE_Wipe ─────────▶ SecureZeroMemory, TerminateEnclave
```

> **Status:** builds and signs (Debug and Release). The TOTP algorithm passes all RFC 6238 test vectors in user mode. Running inside a real enclave is **not yet tested**: that needs test signing turned on (see Quick start). See [LOG.md](LOG.md) for the full history.

---

## Requirements
- Windows 11 24H2 (build 26100.2314) or later, or Windows Server 2025
- VBS running: Windows Security → Device security → Core isolation
- Visual Studio 2022 or Build Tools 2022 with the C++ workload, and Windows SDK 10.0.26100
- For development: **test signing turned on**

## Quick start
```powershell
# 1. Build. On first run this also creates a dev signing certificate and signs the enclave.
.\build.ps1

# 2. One-time, in an elevated prompt, then reboot:
bcdedit /set testsigning on

# 3. Check the enclave works (doesn't touch your vault):
bin\Release\TotpHost.exe --selftest | Out-Host

# 4. Run the app:
bin\Release\TotpHost.exe
```

## Using the app
1. **First launch:** an Import dialog opens. Paste either:
   - the `otpauth://totp/...` link (the text inside the service's QR code), or
   - the "setup key" / "can't scan the code?" text, which is base32, like `JBSW Y3DP EHPK 3PXP`.
2. The enclave seals the secret to `%LOCALAPPDATA%\EnclaveTOTP\totp.sealed`. Later launches load it with no prompt.
3. **Copy code** (or **Ctrl+C**) copies the digits. The code is kept out of Win+V history and cloud clipboard, and the clipboard is cleared when the code expires.
4. **Replace secret…** overwrites the stored secret after you confirm.

Supported `otpauth` parameters: `secret`, `issuer`, `algorithm` (SHA1/SHA256/SHA512), `digits` (6–8), `period` (1–300 s). HOTP (counter-based) links are rejected.

## Build details
```powershell
.\build.ps1                        # Release (default)
.\build.ps1 -Configuration Debug   # debuggable enclave, for development only
.\build.ps1 -SkipSign              # compile only
```
- Output goes to `bin\<Configuration>\` (both `TotpHost.exe` and `TotpEnclave.dll`; keep them together).
- `scripts\make-dev-cert.ps1` creates a self-signed certificate in `Cert:\CurrentUser\My` with the code-signing, VBS enclave and author EKUs, and saves its thumbprint to `scripts\devcert.thumbprint`. It runs only once; pass `-Force` to make a new certificate.
- `scripts\sign-enclave.ps1` runs `veiid` and then `signtool sign /ph /fd SHA256` (enclaves must be page-hash signed).
- Enclave link flags: `/ENCLAVE /INTEGRITYCHECK /GUARD:MIXED /INCREMENTAL:NO /NODEFAULTLIB`, linking only the enclave CRT (`libcmt`, `libvcruntime`, `ucrt_enclave\ucrt`) plus `vertdll.lib` and `bcrypt.lib`.
- `signtool` prints "VBS enclave support is changing…" on every signing. This is expected; see LOG.md (2026-12-13).

## Security model
**What's protected: the TOTP secret.** After import it exists in plaintext only in enclave memory. Normal user-mode code can't read that memory, and in a Release build neither can an admin or a kernel debugger. On disk it's sealed with `EnclaveSealData` under `ENCLAVE_IDENTITY_POLICY_SEAL_SAME_PRIMARY_CODE`. Only this enclave (same signer, family ID and image ID) on this PC can unseal it, so a copied file is useless anywhere else.

**What's not protected:**
| Gap | Why |
|---|---|
| Any program running as you can ask the enclave for **codes** | There's no passphrase or Windows Hello gate. This was a deliberate choice for convenience. The secret still can't be extracted. |
| **Time** comes from the host | The enclave has no trusted clock, so a malicious host could ask for future codes. That's no worse than the row above. |
| The secret passes through the host **once, at import** | The host zeroes its buffers and wipes the edit control (best effort). The enclave also zeroes the host's copy of the base32 text when it returns. |
| The displayed code is visible to the host | Unavoidable: you have to see it to type it. |

**Things that make a vault unreadable:**
- Signing with a **different certificate**. Keep the dev cert, or import the secret again afterwards.
- Switching between **Debug and Release**. They seal differently, because Debug enclaves are debuggable and use `ALLOW_FULL_DEBUG`. Never keep real secrets in a Debug build.
- Changing `FamilyID` / `ImageID` in `enclave/enclave.cpp`.

## Troubleshooting
| Symptom | Fix |
|---|---|
| "Could not load the enclave image … (577)" | The enclave isn't signed, or test signing is off. Run `.\build.ps1`, then `bcdedit /set testsigning on` and reboot. |
| "VBS enclaves are not available on this PC" | Turn on Core isolation / VBS. Needs Windows 11 24H2 or later. |
| "Couldn't unseal …" at startup | The vault was modified, copied from another PC, or sealed by a differently signed or Debug/Release enclave. Use **Import secret…** to replace it. |
| "did not answer TE_Ping" | `TotpHost.exe` and `TotpEnclave.dll` come from different builds. Rebuild both. |

## Project layout
| Path | Purpose |
|---|---|
| `shared/TotpAbi.h` | Host↔enclave call structs and status codes (fixed-size, inline buffers) |
| `enclave/enclave.cpp` | `__enclave_config`, exports `TE_Ping / TE_Provision / TE_LoadSealed / TE_GetCode / TE_Wipe` |
| `enclave/totp.cpp` | Base32 decoding, RFC 6238 via CNG HMAC (SHA1/256/512) |
| `enclave/marshal.cpp` | Range-checked single copy in and out of host memory |
| `host/enclave_host.cpp` | `CreateEnclave` → `LoadEnclaveImageW` → `InitializeEnclave` → `CallEnclave` → teardown |
| `host/otpauth.cpp` | `otpauth://` link parsing |
| `host/vault_file.cpp` | Atomic read/write of `totp.sealed` (`"ETOTP\0"` \| version \| length \| blob) |
| `host/main.cpp` | Window, timer, clipboard, import dialog, `--selftest` |
| `scripts/` | Dev certificate and signing |
| `LOG.md` | Development log |

## Roadmap
- Run the in-enclave self-test and end-to-end check (needs test signing)
- Import by scanning a QR code from an image or screenshot
- Optional unlock gate (passphrase mixed into the seal, or Windows Hello)
- Multiple accounts
- Production signing via Azure Trusted Signing's VBS enclave profile
