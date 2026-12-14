#include <windows.h>
#include <shlobj.h>
#include <string.h>
#include "vault_file.h"
#include "TotpAbi.h"

static const char kMagic[6] = { 'E', 'T', 'O', 'T', 'P', '\0' };
static const uint32_t kFileVersion = 1;
static const size_t kHeaderSize = sizeof(kMagic) + 4 + 4;

static std::wstring VaultDir()
{
    PWSTR base = nullptr;
    std::wstring dir;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &base))) {
        dir = std::wstring(base) + L"\\EnclaveTOTP";
    }
    CoTaskMemFree(base);
    return dir;
}

std::wstring VaultPath()
{
    std::wstring dir = VaultDir();
    return dir.empty() ? L"" : dir + L"\\totp.sealed";
}

bool VaultExists()
{
    std::wstring p = VaultPath();
    DWORD attrs = p.empty() ? INVALID_FILE_ATTRIBUTES : GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

static void PutU32(uint8_t* p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t GetU32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }

bool ReadVault(std::vector<uint8_t>& blob, std::wstring& error)
{
    std::wstring path = VaultPath();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = L"Could not open " + path;
        return false;
    }
    LARGE_INTEGER size = {};
    GetFileSizeEx(h, &size);
    bool ok = false;
    if (size.QuadPart < (LONGLONG)kHeaderSize || size.QuadPart > (LONGLONG)(kHeaderSize + TE_MAX_BLOB)) {
        error = L"The vault file is the wrong size.";
    } else {
        std::vector<uint8_t> data((size_t)size.QuadPart);
        DWORD read = 0;
        if (!ReadFile(h, data.data(), (DWORD)data.size(), &read, nullptr) || read != data.size()) {
            error = L"Could not read the vault file.";
        } else if (memcmp(data.data(), kMagic, sizeof(kMagic)) != 0 ||
                   GetU32(&data[6]) != kFileVersion) {
            error = L"The vault file isn't an EnclaveTOTP vault, or it was written by an unsupported version.";
        } else {
            uint32_t len = GetU32(&data[10]);
            if (len == 0 || len != data.size() - kHeaderSize) {
                error = L"The vault file is corrupt (its length field doesn't match).";
            } else {
                blob.assign(data.begin() + kHeaderSize, data.end());
                ok = true;
            }
        }
    }
    CloseHandle(h);
    return ok;
}

bool WriteVault(const uint8_t* blob, uint32_t size, std::wstring& error)
{
    std::wstring dir = VaultDir();
    if (dir.empty()) { error = L"Could not find %LOCALAPPDATA%."; return false; }
    if (!CreateDirectoryW(dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        error = L"Could not create " + dir;
        return false;
    }

    std::vector<uint8_t> data(kHeaderSize + size);
    memcpy(data.data(), kMagic, sizeof(kMagic));
    PutU32(&data[6], kFileVersion);
    PutU32(&data[10], size);
    memcpy(&data[kHeaderSize], blob, size);

    std::wstring finalPath = VaultPath();
    std::wstring tmpPath = finalPath + L".tmp";
    HANDLE h = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { error = L"Could not create " + tmpPath; return false; }
    DWORD written = 0;
    bool ok = WriteFile(h, data.data(), (DWORD)data.size(), &written, nullptr) &&
              written == data.size() && FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(tmpPath.c_str());
        error = L"Could not write the vault file.";
        return false;
    }
    if (!MoveFileExW(tmpPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmpPath.c_str());
        error = L"Could not replace " + finalPath;
        return false;
    }
    return true;
}
