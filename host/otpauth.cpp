#include <windows.h>
#include <string.h>
#include <stdlib.h>
#include "otpauth.h"

static int HexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Percent-decodes in[0..len) into out (NUL-terminated). Returns false on a
// bad escape or if the result doesn't fit.
static bool PercentDecode(const char* in, size_t len, char* out, size_t outCap)
{
    size_t o = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = in[i];
        if (c == '%') {
            if (i + 2 >= len) return false;   // need in[i+1] and in[i+2]
            int hi = HexVal(in[i + 1]), lo = HexVal(in[i + 2]);
            if (hi < 0 || lo < 0) return false;
            c = (char)((hi << 4) | lo);
            i += 2;
        }
        if (o + 1 >= outCap) return false;
        out[o++] = c;
    }
    out[o] = '\0';
    return true;
}

// Copies UTF-8 text into a fixed buffer, truncating on a code-point boundary.
static void CopyUtf8Truncated(char* dst, size_t cap, const std::string& src)
{
    size_t n = src.size();
    if (n >= cap) {
        n = cap - 1;
        while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80) --n;  // don't split a code point
    }
    memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

static bool StartsWithI(const char* s, const char* prefix)
{
    return _strnicmp(s, prefix, strlen(prefix)) == 0;
}

static bool ParseUintInRange(const char* s, uint32_t lo, uint32_t hi, uint32_t* out)
{
    if (!*s) return false;
    char* end = nullptr;
    unsigned long v = strtoul(s, &end, 10);
    if (*end || v < lo || v > hi) return false;
    *out = (uint32_t)v;
    return true;
}

static bool ParseUtf8(char* s, TE_PROVISION_ARGS& a, std::wstring& error)
{
    // Trim surrounding whitespace in place.
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
    size_t len = strlen(s);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) s[--len] = '\0';
    if (!len) { error = L"Nothing was entered."; return false; }

    a.alg = TE_ALG_SHA1;
    a.digits = 6;
    a.period = 30;
    a.base32[0] = '\0';
    std::string label, issuer;

    if (StartsWithI(s, "otpauth://")) {
        char* p = s + 10;
        if (!StartsWithI(p, "totp/")) {
            error = L"Only time-based links (otpauth://totp/...) are supported. Counter-based HOTP links aren't.";
            return false;
        }
        p += 5;
        char* query = strchr(p, '?');
        if (!query) { error = L"The link has no secret= parameter."; return false; }
        *query++ = '\0';

        char tmp[512];
        if (!PercentDecode(p, strlen(p), tmp, sizeof(tmp))) { error = L"The link's label is malformed."; return false; }
        label = tmp;

        bool haveSecret = false;
        for (char* param = query; param && *param; ) {
            char* next = strchr(param, '&');
            if (next) *next++ = '\0';
            char* eq = strchr(param, '=');
            const char* value = eq ? eq + 1 : "";
            if (eq) *eq = '\0';

            if (_stricmp(param, "secret") == 0) {
                if (!PercentDecode(value, strlen(value), a.base32, sizeof(a.base32))) {
                    SecureZeroMemory(a.base32, sizeof(a.base32));
                    error = L"The secret is too long or malformed.";
                    return false;
                }
                haveSecret = true;
            } else if (_stricmp(param, "issuer") == 0) {
                if (PercentDecode(value, strlen(value), tmp, sizeof(tmp))) issuer = tmp;
            } else if (_stricmp(param, "algorithm") == 0) {
                if (_stricmp(value, "SHA1") == 0) a.alg = TE_ALG_SHA1;
                else if (_stricmp(value, "SHA256") == 0) a.alg = TE_ALG_SHA256;
                else if (_stricmp(value, "SHA512") == 0) a.alg = TE_ALG_SHA512;
                else { error = L"Unsupported algorithm (expected SHA1, SHA256 or SHA512)."; return false; }
            } else if (_stricmp(param, "digits") == 0) {
                if (!ParseUintInRange(value, 6, 8, &a.digits)) { error = L"digits must be 6, 7 or 8."; return false; }
            } else if (_stricmp(param, "period") == 0) {
                if (!ParseUintInRange(value, 1, 300, &a.period)) { error = L"period must be between 1 and 300 seconds."; return false; }
            }
            param = next;
        }
        SecureZeroMemory(tmp, sizeof(tmp));
        if (!haveSecret || !a.base32[0]) { error = L"The link has no secret= parameter."; return false; }

        if (!issuer.empty()) {
            if (label.empty()) label = issuer;
            else if (label.find(':') == std::string::npos) label = issuer + ":" + label;
        }
    } else {
        if (len >= sizeof(a.base32)) { error = L"The secret is too long."; return false; }
        memcpy(a.base32, s, len + 1);
        label = "TOTP";
    }

    if (label.empty()) label = "TOTP";
    CopyUtf8Truncated(a.label, sizeof(a.label), label);
    return true;
}

bool ParseOtpInput(const wchar_t* input, TE_PROVISION_ARGS& args, std::wstring& error)
{
    char buf[4096];
    int n = WideCharToMultiByte(CP_UTF8, 0, input, -1, buf, sizeof(buf), nullptr, nullptr);
    bool ok = false;
    if (n <= 0) error = L"The input is too long.";
    else ok = ParseUtf8(buf, args, error);
    SecureZeroMemory(buf, sizeof(buf));
    if (!ok) SecureZeroMemory(args.base32, sizeof(args.base32));
    return ok;
}
