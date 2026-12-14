#pragma once

#include <windows.h>
#include <string>
#include "TotpAbi.h"

// Owns the lifetime of the VBS enclave: create, load, initialize, call, and
// terminate. There is one instance per process, and it is only used from the UI thread.
class EnclaveHost {
public:
    EnclaveHost() = default;
    ~EnclaveHost() { Unload(); }
    EnclaveHost(const EnclaveHost&) = delete;
    EnclaveHost& operator=(const EnclaveHost&) = delete;

    // Loads TotpEnclave.dll from the folder that holds the executable. On failure, `error`
    // describes what went wrong and how to fix it.
    bool Load(std::wstring& error);

    // Calls an enclave export by name. Returns the TeStatus the enclave
    // returned, or TE_E_CALL_FAILED if the call could not be made.
    TeStatus Call(const char* exportName, void* args);

    // Wipes enclave state, then terminates and deletes the enclave.
    void Unload();

    bool IsLoaded() const { return m_base != nullptr; }

private:
    void* m_base = nullptr;
};
