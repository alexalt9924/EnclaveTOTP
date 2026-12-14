#include "enclave_host.h"
#include <enclaveapi.h>

static std::wstring ExeDirectory()
{
    wchar_t path[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    if (n == 0 || n >= ARRAYSIZE(path)) return L"";
    std::wstring s(path, n);
    size_t slash = s.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"" : s.substr(0, slash + 1);
}

static std::wstring Win32Message(DWORD code)
{
    wchar_t* buf = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, code, 0, (LPWSTR)&buf, 0, nullptr);
    std::wstring msg = buf ? buf : L"";
    if (buf) LocalFree(buf);
    while (!msg.empty() && (msg.back() == L'\n' || msg.back() == L'\r')) msg.pop_back();
    return msg + L" (" + std::to_wstring(code) + L")";
}

bool EnclaveHost::Load(std::wstring& error)
{
    if (m_base) return true;

    if (!IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)) {
        error = L"VBS enclaves are not available on this PC.\n\n"
                L"Virtualization-Based Security must be turned on (Windows Security > Device security > Core isolation), "
                L"and you need Windows 11 24H2 or later.";
        return false;
    }

    ENCLAVE_CREATE_INFO_VBS createInfo = {};
#ifdef _DEBUG
    createInfo.Flags = ENCLAVE_VBS_FLAG_DEBUG;
#endif
    DWORD enclaveError = 0;
    void* base = CreateEnclave(GetCurrentProcess(), nullptr, 0x10000000, 0, ENCLAVE_TYPE_VBS,
                               &createInfo, sizeof(createInfo), &enclaveError);
    if (!base) {
        error = L"CreateEnclave failed: " + Win32Message(GetLastError());
        return false;
    }

    std::wstring dllPath = ExeDirectory() + L"TotpEnclave.dll";
    if (!LoadEnclaveImageW(base, dllPath.c_str())) {
        DWORD e = GetLastError();
        error = L"Could not load the enclave image:\n" + dllPath + L"\n\n" + Win32Message(e);
        if (e == ERROR_INVALID_IMAGE_HASH || e == ERROR_BAD_EXE_FORMAT || e == ERROR_INVALID_PARAMETER) {
            error += L"\n\nThe enclave DLL has to be signed with a VBS enclave certificate. For development, run "
                     L"scripts\\sign-enclave.ps1 and turn on test signing (bcdedit /set testsigning on, then reboot).";
        }
        DeleteEnclave(base);
        return false;
    }

    ENCLAVE_INIT_INFO_VBS initInfo = {};
    initInfo.Length = sizeof(initInfo);
    initInfo.ThreadCount = 1;
    if (!InitializeEnclave(GetCurrentProcess(), base, &initInfo, sizeof(initInfo), &enclaveError)) {
        error = L"InitializeEnclave failed: " + Win32Message(GetLastError());
        DeleteEnclave(base);
        return false;
    }

    m_base = base;

    void* ret = nullptr;
    auto ping = (LPENCLAVE_ROUTINE)GetProcAddress((HMODULE)m_base, "TE_Ping");
    if (!ping || !CallEnclave(ping, nullptr, TRUE, &ret) || (ULONG_PTR)ret != TE_PING_MAGIC) {
        error = L"The enclave loaded but did not answer TE_Ping. Is TotpEnclave.dll from the same build as TotpHost.exe?";
        Unload();
        return false;
    }
    return true;
}

TeStatus EnclaveHost::Call(const char* exportName, void* args)
{
    if (!m_base) return TE_E_CALL_FAILED;
    auto routine = (LPENCLAVE_ROUTINE)GetProcAddress((HMODULE)m_base, exportName);
    if (!routine) return TE_E_CALL_FAILED;
    void* ret = nullptr;
    if (!CallEnclave(routine, args, TRUE, &ret)) return TE_E_CALL_FAILED;
    return (TeStatus)(ULONG_PTR)ret;
}

void EnclaveHost::Unload()
{
    if (!m_base) return;
    Call("TE_Wipe", nullptr);
    TerminateEnclave(m_base, TRUE);
    DeleteEnclave(m_base);
    m_base = nullptr;
}
