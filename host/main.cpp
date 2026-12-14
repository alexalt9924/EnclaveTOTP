// main.cpp - TotpHost.exe: a small Win32 window that shows the current TOTP code.
//
// Lifetime: the enclave is created when the window opens and torn down when it
// closes, so nothing stays resident. The host never sees the secret after
// import, only the sealed blob (on disk) and the codes.
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>
#include "resource.h"
#include "enclave_host.h"
#include "vault_file.h"
#include "otpauth.h"

#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

static const UINT_PTR kTimerId = 1;
static const UINT WM_APP_STARTUP = WM_APP + 1;
static const wchar_t kWindowClass[] = L"EnclaveTOTP.Main";

static HINSTANCE g_hInst;
static EnclaveHost g_enclave;
static HWND g_hwnd, g_hLabel, g_hCode, g_hProgress, g_hStatus, g_hCopy, g_hImport;
static HFONT g_fontUi, g_fontLabel, g_fontCode;
static HBRUSH g_bgBrush;
static UINT g_dpi = 96;

static bool g_haveSecret = false;
static uint64_t g_shownCounter = UINT64_MAX;
static uint32_t g_period = 30;
static wchar_t g_codeRaw[12];          // digits only, used for the clipboard
static WCHAR g_passwordChar = L'\x25CF';

static bool g_clipOwned = false;
static DWORD g_clipSeq = 0;
static uint64_t g_clipCounter = 0;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static int Scale(int v) { return MulDiv(v, (int)g_dpi, 96); }

static uint64_t UnixNow()
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER t;
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    return (t.QuadPart - 116444736000000000ull) / 10000000ull;
}

static std::wstring Utf8ToWide(const char* s)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (n <= 1) return L"";
    std::wstring w((size_t)n - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s, -1, &w[0], n);
    return w;
}

static std::string WideToUtf8(const std::wstring& w)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    if (n) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring Hex32(int32_t v)
{
    wchar_t buf[16];
    swprintf_s(buf, L"0x%08X", (uint32_t)v);
    return buf;
}

static std::wstring StatusText(TeStatus st, int32_t hr)
{
    std::wstring s;
    switch (st) {
    case TE_OK:                 return L"OK";
    case TE_E_INVALID_ARG:      s = L"invalid argument"; break;
    case TE_E_BAD_POINTER:      s = L"the enclave rejected a buffer address"; break;
    case TE_E_NOT_LOADED:       s = L"no secret is loaded"; break;
    case TE_E_BASE32:           s = L"the secret isn't valid base32 (or is shorter than 80 bits)"; break;
    case TE_E_PARAMS:           s = L"unsupported digits, period or algorithm"; break;
    case TE_E_BUFFER_TOO_SMALL: s = L"the sealed blob is too large"; break;
    case TE_E_SEAL:             s = L"EnclaveSealData failed"; break;
    case TE_E_UNSEAL:           s = L"EnclaveUnsealData failed"; break;
    case TE_E_FORMAT:           s = L"the decrypted record is malformed"; break;
    case TE_E_CRYPTO:           s = L"HMAC computation failed"; break;
    case TE_E_CALL_FAILED:      s = L"the call into the enclave failed"; break;
    default:                    s = L"unknown error " + std::to_wstring((uint32_t)st); break;
    }
    if (hr) s += L" (" + Hex32(hr) + L")";
    return s;
}

// Best effort to overwrite an edit control's text before clearing it, so the
// control's internal buffer doesn't keep the secret around.
static void WipeEdit(HWND hEdit)
{
    int len = GetWindowTextLengthW(hEdit);
    if (len > 0) {
        std::wstring filler((size_t)len, L'x');
        SetWindowTextW(hEdit, filler.c_str());
    }
    SetWindowTextW(hEdit, L"");
}

// ---------------------------------------------------------------------------
// Clipboard
// ---------------------------------------------------------------------------

static void SetClipboardFlag(const wchar_t* formatName, DWORD value)
{
    UINT fmt = RegisterClipboardFormatW(formatName);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (!fmt || !h) { if (h) GlobalFree(h); return; }
    *(DWORD*)GlobalLock(h) = value;
    GlobalUnlock(h);
    if (!SetClipboardData(fmt, h)) GlobalFree(h);
}

static void ClearClipboardIfOurs()
{
    if (!g_clipOwned) return;
    g_clipOwned = false;
    if (GetClipboardSequenceNumber() != g_clipSeq) return;   // the user copied something else since
    if (OpenClipboard(g_hwnd)) {
        EmptyClipboard();
        CloseClipboard();
    }
}

static void CopyCode()
{
    if (!g_haveSecret || !g_codeRaw[0]) return;
    size_t bytes = (wcslen(g_codeRaw) + 1) * sizeof(wchar_t);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!h) return;
    memcpy(GlobalLock(h), g_codeRaw, bytes);
    GlobalUnlock(h);

    if (!OpenClipboard(g_hwnd)) { GlobalFree(h); return; }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
    // Keep the code out of Win+V history, cloud clipboard and clipboard monitors.
    SetClipboardFlag(L"CanIncludeInClipboardHistory", 0);
    SetClipboardFlag(L"CanUploadToCloudClipboard", 0);
    SetClipboardFlag(L"ExcludeClipboardContentFromMonitorProcessing", 0);
    CloseClipboard();

    g_clipOwned = true;
    g_clipSeq = GetClipboardSequenceNumber();
    g_clipCounter = g_shownCounter;
    SetWindowTextW(g_hStatus, L"Copied. The clipboard is cleared when this code expires.");
}

// ---------------------------------------------------------------------------
// Code display
// ---------------------------------------------------------------------------

static void UpdateUiState()
{
    EnableWindow(g_hCopy, g_haveSecret);
    SetWindowTextW(g_hImport, g_haveSecret ? L"Replace secret\x2026" : L"Import secret\x2026");
    if (!g_haveSecret) {
        SetWindowTextW(g_hLabel, L"No secret loaded");
        SetWindowTextW(g_hCode, L"\x2013\x2013\x2013 \x2013\x2013\x2013");
        SetWindowTextW(g_hStatus, L"Use Import to add a TOTP secret.");
        SendMessageW(g_hProgress, PBM_SETPOS, 0, 0);
        g_codeRaw[0] = L'\0';
    }
}

static void Tick(bool force)
{
    if (!g_haveSecret) return;
    uint64_t now = UnixNow();

    if (force || now / g_period != g_shownCounter) {
        TE_CODE_ARGS a = {};
        a.size = sizeof(a);
        a.unixTime = now;
        TeStatus st = g_enclave.Call("TE_GetCode", &a);
        if (st != TE_OK) {
            g_haveSecret = false;
            UpdateUiState();
            SetWindowTextW(g_hStatus, (L"Error: " + StatusText(st, a.hresult)).c_str());
            return;
        }
        g_period = a.period;
        g_shownCounter = now / g_period;
        swprintf_s(g_codeRaw, L"%0*u", (int)a.digits, a.code);

        // Display with a space in the middle: "123 456", "1234 5678".
        wchar_t shown[16];
        size_t half = a.digits / 2;
        wcsncpy_s(shown, g_codeRaw, half);
        wcscat_s(shown, L" ");
        wcscat_s(shown, g_codeRaw + half);
        SetWindowTextW(g_hCode, shown);
        SetWindowTextW(g_hLabel, Utf8ToWide(a.label).c_str());
        SecureZeroMemory(&a, sizeof(a));
    }

    if (g_clipOwned && g_shownCounter != g_clipCounter) ClearClipboardIfOurs();

    uint32_t remaining = g_period - (uint32_t)(now % g_period);
    SendMessageW(g_hProgress, PBM_SETRANGE32, 0, g_period);
    SendMessageW(g_hProgress, PBM_SETPOS, remaining, 0);
    if (!g_clipOwned) {
        wchar_t status[64];
        swprintf_s(status, L"New code in %u s", remaining);
        SetWindowTextW(g_hStatus, status);
    }
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

static TE_PROVISION_ARGS g_provArgs;   // static so it can be wiped deterministically

static bool ImportSecret(HWND hDlg)
{
    HWND hEdit = GetDlgItem(hDlg, IDC_SECRET);
    wchar_t input[2049] = {};
    GetWindowTextW(hEdit, input, ARRAYSIZE(input));

    SecureZeroMemory(&g_provArgs, sizeof(g_provArgs));
    g_provArgs.size = sizeof(g_provArgs);
    std::wstring error;
    bool parsed = ParseOtpInput(input, g_provArgs, error);
    SecureZeroMemory(input, sizeof(input));
    if (!parsed) {
        SecureZeroMemory(&g_provArgs, sizeof(g_provArgs));
        MessageBoxW(hDlg, error.c_str(), L"Import", MB_ICONWARNING);
        return false;
    }

    TeStatus st = g_enclave.Call("TE_Provision", &g_provArgs);
    SecureZeroMemory(g_provArgs.base32, sizeof(g_provArgs.base32));  // the enclave zeroes this too
    if (st != TE_OK) {
        std::wstring msg = L"The enclave couldn't import the secret: " + StatusText(st, g_provArgs.hresult);
        SecureZeroMemory(&g_provArgs, sizeof(g_provArgs));
        MessageBoxW(hDlg, msg.c_str(), L"Import", MB_ICONWARNING);
        return false;
    }
    WipeEdit(hEdit);

    if (!WriteVault(g_provArgs.blob, g_provArgs.blobSize, error)) {
        MessageBoxW(hDlg, (L"The secret is loaded for this session, but it couldn't be saved:\n" + error).c_str(),
                    L"Import", MB_ICONWARNING);
    }
    SecureZeroMemory(&g_provArgs, sizeof(g_provArgs));
    return true;
}

static INT_PTR CALLBACK ImportDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM)
{
    switch (msg) {
    case WM_INITDIALOG: {
        HWND hEdit = GetDlgItem(hDlg, IDC_SECRET);
        SendMessageW(hEdit, EM_LIMITTEXT, 2048, 0);
        WCHAR pc = (WCHAR)SendMessageW(hEdit, EM_GETPASSWORDCHAR, 0, 0);
        if (pc) g_passwordChar = pc;
        SetFocus(hEdit);
        return FALSE;
    }
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_SHOW: {
            HWND hEdit = GetDlgItem(hDlg, IDC_SECRET);
            bool show = IsDlgButtonChecked(hDlg, IDC_SHOW) == BST_CHECKED;
            SendMessageW(hEdit, EM_SETPASSWORDCHAR, show ? 0 : g_passwordChar, 0);
            InvalidateRect(hEdit, nullptr, TRUE);
            return TRUE;
        }
        case IDOK:
            if (ImportSecret(hDlg)) EndDialog(hDlg, IDOK);
            return TRUE;
        case IDCANCEL:
            WipeEdit(GetDlgItem(hDlg, IDC_SECRET));
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

static void RunImport(HWND hwnd)
{
    if (g_haveSecret && VaultExists()) {
        int r = MessageBoxW(hwnd,
            L"Replace the stored secret?\n\nThe current secret will be overwritten and can't be recovered from this app.",
            L"Replace secret", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
        if (r != IDYES) return;
    }
    if (DialogBoxW(g_hInst, MAKEINTRESOURCEW(IDD_IMPORT), hwnd, ImportDlgProc) == IDOK) {
        g_haveSecret = true;
        g_shownCounter = UINT64_MAX;
        UpdateUiState();
        Tick(true);
    }
}

static void LoadVaultOrPrompt(HWND hwnd)
{
    if (!VaultExists()) {
        RunImport(hwnd);
        return;
    }
    std::vector<uint8_t> blob;
    std::wstring error;
    if (!ReadVault(blob, error)) {
        MessageBoxW(hwnd, (error + L"\n\nYou can import the secret again to replace the file.").c_str(),
                    L"EnclaveTOTP", MB_ICONWARNING);
        return;
    }
    static TE_LOAD_ARGS load;
    SecureZeroMemory(&load, sizeof(load));
    load.size = sizeof(load);
    load.blobSize = (uint32_t)blob.size();
    memcpy(load.blob, blob.data(), blob.size());
    TeStatus st = g_enclave.Call("TE_LoadSealed", &load);
    if (st == TE_OK) {
        g_haveSecret = true;
    } else {
        std::wstring msg = L"Couldn't unseal " + VaultPath() + L":\n" + StatusText(st, load.hresult) +
            L"\n\nThis happens when the file was modified or copied from another PC, or was sealed by an enclave "
            L"signed with a different certificate (Debug and Release builds also can't open each other's files). "
            L"Import the secret again to replace it.";
        MessageBoxW(hwnd, msg.c_str(), L"EnclaveTOTP", MB_ICONWARNING);
    }
    SecureZeroMemory(&load, sizeof(load));
}

// ---------------------------------------------------------------------------
// Main window
// ---------------------------------------------------------------------------

static HWND MakeChild(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style,
                      int x, int y, int w, int h, int id, HFONT font)
{
    HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style,
                             Scale(x), Scale(y), Scale(w), Scale(h),
                             parent, (HMENU)(INT_PTR)id, g_hInst, nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)font, FALSE);
    return c;
}

static void CreateFonts()
{
    NONCLIENTMETRICSW ncm = { sizeof(ncm) };
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0, g_dpi);
    g_fontUi = CreateFontIndirectW(&ncm.lfMessageFont);

    LOGFONTW lf = ncm.lfMessageFont;
    lf.lfHeight = -MulDiv(11, (int)g_dpi, 72);
    lf.lfWeight = FW_SEMIBOLD;
    g_fontLabel = CreateFontIndirectW(&lf);

    LOGFONTW code = {};
    code.lfHeight = -MulDiv(30, (int)g_dpi, 72);
    code.lfWeight = FW_SEMIBOLD;
    code.lfQuality = CLEARTYPE_QUALITY;
    wcscpy_s(code.lfFaceName, L"Consolas");
    g_fontCode = CreateFontIndirectW(&code);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE:
        g_hwnd = hwnd;
        g_hLabel    = MakeChild(hwnd, L"STATIC", L"", SS_CENTER | SS_ENDELLIPSIS | SS_NOPREFIX, 16, 14, 308, 24, IDC_LABEL, g_fontLabel);
        g_hCode     = MakeChild(hwnd, L"STATIC", L"", SS_CENTER | SS_CENTERIMAGE, 16, 40, 308, 56, IDC_CODE, g_fontCode);
        g_hProgress = MakeChild(hwnd, PROGRESS_CLASSW, L"", 0, 16, 104, 308, 8, IDC_PROGRESS, g_fontUi);
        g_hStatus   = MakeChild(hwnd, L"STATIC", L"", SS_CENTER | SS_NOPREFIX, 16, 118, 308, 20, IDC_STATUS, g_fontUi);
        g_hCopy     = MakeChild(hwnd, L"BUTTON", L"Copy code", BS_DEFPUSHBUTTON | WS_TABSTOP, 16, 148, 150, 32, IDC_COPY, g_fontUi);
        g_hImport   = MakeChild(hwnd, L"BUTTON", L"Import secret\x2026", BS_PUSHBUTTON | WS_TABSTOP, 174, 148, 150, 32, IDC_IMPORT, g_fontUi);
        UpdateUiState();
        PostMessageW(hwnd, WM_APP_STARTUP, 0, 0);
        return 0;

    case WM_APP_STARTUP:
        LoadVaultOrPrompt(hwnd);
        UpdateUiState();
        Tick(true);
        SetTimer(hwnd, kTimerId, 1000, nullptr);
        return 0;

    case WM_TIMER:
        if (wParam == kTimerId) Tick(false);
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_COPY:   CopyCode(); return 0;
        case IDC_IMPORT: RunImport(hwnd); return 0;
        }
        break;

    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wParam;
        SetBkColor(dc, GetSysColor(COLOR_WINDOW));
        SetTextColor(dc, (HWND)lParam == g_hStatus ? GetSysColor(COLOR_GRAYTEXT) : GetSysColor(COLOR_WINDOWTEXT));
        return (LRESULT)g_bgBrush;
    }

    case WM_DESTROY:
        KillTimer(hwnd, kTimerId);
        ClearClipboardIfOurs();
        SecureZeroMemory(g_codeRaw, sizeof(g_codeRaw));
        g_enclave.Unload();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------------------------------------------------------------
// --selftest: RFC 6238 vectors plus seal/unseal round trip, run in the enclave.
// Doesn't touch the vault file.
// ---------------------------------------------------------------------------

static void Out(const std::wstring& line)
{
    static HANDLE h = nullptr;
    static bool init = false;
    if (!init) {
        init = true;
        h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!h || h == INVALID_HANDLE_VALUE) {
            if (AttachConsole(ATTACH_PARENT_PROCESS))
                h = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        }
    }
    if (!h || h == INVALID_HANDLE_VALUE) return;
    std::string s = WideToUtf8(line + L"\r\n");
    DWORD written;
    WriteFile(h, s.data(), (DWORD)s.size(), &written, nullptr);
}

static std::string Base32Encode(const char* data, size_t len)
{
    static const char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string out;
    uint32_t buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | (uint8_t)data[i];
        bits += 8;
        while (bits >= 5) { bits -= 5; out += kAlpha[(buffer >> bits) & 31]; }
    }
    if (bits > 0) out += kAlpha[(buffer << (5 - bits)) & 31];
    return out;
}

static int RunSelfTest()
{
    std::wstring error;
    if (!g_enclave.Load(error)) {
        Out(L"FAIL enclave load: " + error);
        return 100;
    }
    Out(L"PASS enclave loaded, TE_Ping answered");

    struct Case { TeAlg alg; const wchar_t* name; const char* key; uint32_t expect[6]; };
    static const uint64_t times[6] = { 59ull, 1111111109ull, 1111111111ull, 1234567890ull, 2000000000ull, 20000000000ull };
    static const Case cases[] = {
        { TE_ALG_SHA1,   L"SHA1",   "12345678901234567890",
          { 94287082, 7081804, 14050471, 89005924, 69279037, 65353130 } },
        { TE_ALG_SHA256, L"SHA256", "12345678901234567890123456789012",
          { 46119246, 68084774, 67062674, 91819424, 90698825, 77737706 } },
        { TE_ALG_SHA512, L"SHA512", "1234567890123456789012345678901234567890123456789012345678901234",
          { 90693936, 25091201, 99943326, 93441116, 38618901, 47863826 } },
    };

    int fails = 0;
    std::vector<uint8_t> lastBlob;
    for (const Case& c : cases) {
        SecureZeroMemory(&g_provArgs, sizeof(g_provArgs));
        g_provArgs.size = sizeof(g_provArgs);
        g_provArgs.alg = c.alg;
        g_provArgs.digits = 8;
        g_provArgs.period = 30;
        std::string b32 = Base32Encode(c.key, strlen(c.key));
        strcpy_s(g_provArgs.base32, b32.c_str());
        strcpy_s(g_provArgs.label, "selftest");
        TeStatus st = g_enclave.Call("TE_Provision", &g_provArgs);
        bool wiped = g_provArgs.base32[0] == '\0';
        if (st != TE_OK || !wiped) {
            Out(std::wstring(L"FAIL provision ") + c.name + L": " + StatusText(st, g_provArgs.hresult) +
                (wiped ? L"" : L" (host copy of base32 not wiped)"));
            ++fails;
            continue;
        }
        Out(std::wstring(L"PASS provision ") + c.name + L" (sealed blob " + std::to_wstring(g_provArgs.blobSize) + L" bytes)");
        lastBlob.assign(g_provArgs.blob, g_provArgs.blob + g_provArgs.blobSize);

        for (int i = 0; i < 6; ++i) {
            TE_CODE_ARGS a = {};
            a.size = sizeof(a);
            a.unixTime = times[i];
            st = g_enclave.Call("TE_GetCode", &a);
            bool ok = st == TE_OK && a.code == c.expect[i];
            wchar_t line[160];
            swprintf_s(line, L"%s %-6s t=%-11llu got=%08u want=%08u", ok ? L"PASS" : L"FAIL",
                       c.name, times[i], a.code, c.expect[i]);
            Out(line);
            fails += !ok;
        }
    }

    // Round trip: wipe, confirm no secret is loaded, reload from the sealed blob, check a vector.
    g_enclave.Call("TE_Wipe", nullptr);
    TE_CODE_ARGS a = {};
    a.size = sizeof(a);
    a.unixTime = 59;
    TeStatus st = g_enclave.Call("TE_GetCode", &a);
    bool ok = st == TE_E_NOT_LOADED;
    Out(std::wstring(ok ? L"PASS" : L"FAIL") + L" wipe -> GetCode reports not loaded");
    fails += !ok;

    static TE_LOAD_ARGS load;
    if (!lastBlob.empty()) {
        SecureZeroMemory(&load, sizeof(load));
        load.size = sizeof(load);
        load.blobSize = (uint32_t)lastBlob.size();
        memcpy(load.blob, lastBlob.data(), lastBlob.size());
        st = g_enclave.Call("TE_LoadSealed", &load);
        a = {};
        a.size = sizeof(a);
        a.unixTime = 59;
        TeStatus st2 = g_enclave.Call("TE_GetCode", &a);
        ok = st == TE_OK && st2 == TE_OK && a.code == 90693936;
        Out(std::wstring(ok ? L"PASS" : L"FAIL") + L" unseal round trip (" + StatusText(st, load.hresult) + L")");
        fails += !ok;

        // Tamper: flip one byte in the middle of the blob, so unsealing must fail.
        load.blob[load.blobSize / 2] ^= 0x01;
        load.status = 0;
        st = g_enclave.Call("TE_LoadSealed", &load);
        ok = st == TE_E_UNSEAL || st == TE_E_FORMAT;
        Out(std::wstring(ok ? L"PASS" : L"FAIL") + L" tampered blob rejected (" + StatusText(st, load.hresult) + L")");
        fails += !ok;
    }

    g_enclave.Unload();
    Out(fails ? L"SELFTEST FAILED: " + std::to_wstring(fails) + L" failure(s)" : L"SELFTEST PASSED");
    return fails;
}

// ---------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow)
{
    g_hInst = hInst;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
    g_dpi = GetDpiForSystem();

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool selftest = argv && argc > 1 && _wcsicmp(argv[1], L"--selftest") == 0;
    LocalFree(argv);
    if (selftest) return RunSelfTest();

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    std::wstring error;
    if (!g_enclave.Load(error)) {
        MessageBoxW(nullptr, error.c_str(), L"EnclaveTOTP - can't start the enclave", MB_ICONERROR);
        return 1;
    }

    CreateFonts();
    g_bgBrush = GetSysColorBrush(COLOR_WINDOW);

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    wc.hbrBackground = g_bgBrush;
    wc.lpszClassName = kWindowClass;
    RegisterClassExW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    DWORD exStyle = WS_EX_CONTROLPARENT;
    RECT rc = { 0, 0, Scale(340), Scale(196) };
    AdjustWindowRectExForDpi(&rc, style, FALSE, exStyle, g_dpi);
    HWND hwnd = CreateWindowExW(exStyle, kWindowClass, L"EnclaveTOTP", style,
                                CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                                nullptr, nullptr, hInst, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    ACCEL accel[] = { { FVIRTKEY | FCONTROL, 'C', IDC_COPY } };
    HACCEL hAccel = CreateAcceleratorTableW(accel, ARRAYSIZE(accel));

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (TranslateAcceleratorW(hwnd, hAccel, &msg)) continue;
        if (IsDialogMessageW(hwnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyAcceleratorTable(hAccel);
    DeleteObject(g_fontUi);
    DeleteObject(g_fontLabel);
    DeleteObject(g_fontCode);
    return (int)msg.wParam;
}
