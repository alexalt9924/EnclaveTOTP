# EnclaveTOTP: Conversation Log

A record of the planning and build conversation between the developer and Claude Code (Claude Opus 5.5), in order.

Both user and assistant turns are summarized. Raw tool output is left out; [LOG.md](LOG.md) has the technical details (errors, fixes, verification).

**Session date:** 2026-12-13

---

## 1. Project request (plan mode)

**User** (`/plan`): Described a two-part project:
- **A VBS enclave** that decrypts an encrypted TOTP "master code" from disk when it starts, then keeps the decrypted key protected while it generates the 30-second codes.
- **A user-mode host app** that loads the enclave and asks it for codes.

The user wanted no daemon, for privacy reasons: the app should run only when it's needed. The intended flow: the host starts, the enclave starts and decrypts the file, the enclave loads the master key, and the host then uses the enclave to get codes without ever seeing the key.

**Assistant:** Checked the project folder (empty, not a git repo) and the machine, using read-only checks only:
- VBS was running.
- Windows SDK 10.0.26100 was installed, with the enclave sealing APIs.
- MSVC 14.44 Build Tools were installed (no Visual Studio IDE).
- The enclave CRT libraries, `veiid.exe` and `signtool.exe` were present.
- Test signing was off.

Then asked four design questions.

## 2. Design questions and answers

| Question | User's answer |
|---|---|
| How should the encrypted TOTP file be protected? | **Enclave sealing only (Recommended).** Other programs running as the same user can ask for codes, but they can't extract the secret. |
| How will the master secret first get onto disk? | **CLI import command (Recommended).** The user also asked which option matches the usual "scan the QR code" setup: import, or having the enclave generate the secret. |
| How many TOTP accounts per encrypted file? | **Single secret** |
| What kind of host app? | **Small Win32 GUI** |

**Assistant:** Answered the QR question. The standard flow is *import*: the service generates the secret, and the QR code holds an `otpauth://` link that contains it. Because the user chose a GUI, import became a dialog in the app instead of a command-line command. Reading a QR code straight from an image was listed as a later follow-up.

## 3. Plan approved

**Assistant:** Wrote the implementation plan and submitted it for approval. It covered:
- the project layout
- the enclave exports
- sealing with `SEAL_SAME_PRIMARY_CODE`
- the host lifecycle (create, then load, then initialize the enclave; tear it down when the window closes)
- the dev-signing steps
- the order of work and how to verify it

**User:** Approved the plan.

## 4. Implementation

**Assistant** built the project in this order:
1. **Shared header:** `shared/TotpAbi.h`, the fixed-size call structs and status codes.
2. **Enclave code:** `enclave.cpp`, `totp.cpp` and `marshal.cpp`, plus the project file with the enclave linker flags.
3. **Enclave build.** First hit `windows.h`/`winenclave.h` being included together, then fixed it. Checked that the DLL imports only enclave-safe libraries.
4. **Unit test of the TOTP code** as a normal program: passed all 18 official test vectors (RFC 6238) and the base32 edge cases.
5. **Host code:** enclave loader, vault file, `otpauth://` parser, Win32 GUI and dialog resource, and `--selftest`.
6. **Scripts:** dev certificate, signing, and the build script. Ran them. This created the certificate "CN=EnclaveTOTP Dev Enclave Signing" in the user's certificate store and signed the enclave. Fixed the build script treating `signtool` exit code 2 (success with warnings) as a failure.
7. **Self-test:** failed with error 577 as expected (test signing off), and the error message pointed to the fix.
8. **Checked the `signtool` warning** ("VBS enclave support is changing") against Microsoft's docs. Nothing in it blocks development on build 26300. Added `/INCREMENTAL:NO` and `/Zi` as the dev guide recommends.
9. **Fixed the Debug build** (`/ZI` doesn't work together with `/guard:cf`). Debug and Release now both build and sign.
10. **Docs and housekeeping:** wrote `README.md` and `.gitignore`, and saved the user's design decisions to Claude's project memory.

**Result reported:** everything is built and signed. Running inside a real enclave is waiting on the user running `bcdedit /set testsigning on` and rebooting, then the self-test.

## 5. Documentation request

**User:** Asked for a README and a development log for the project.

**Assistant:** Rewrote `README.md` with a status banner, quick start, usage, build details, security model, troubleshooting, layout and roadmap. Created `LOG.md`, the technical development log: decisions, problems and fixes, the `signtool` warning, verification status, changes made to the machine, and next steps.

## 6. Blocked message

The user sent a message requesting for a log to be completed. The user later said the check flagged it as an attempt to extract Claude's internal reasoning.

## 7. Conversation log request

**User:** Asked for the conversation to be recorded in a log.

**Assistant:** Created this file, `CONVERSATION_LOG.md`, and linked it from `LOG.md`. The first version quoted user messages word for word.

## 8. Log revision

**User:** Asked for user messages to be summarized rather than quoted, and explained why the earlier message was blocked.

**Assistant:** Replaced the quotes with summaries and updated section 6.

---


