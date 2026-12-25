#include "integrity_scanner.h"

#include <cstring>

namespace hwid::detect {

namespace {

constexpr int score_per_iat_hook = 15;
constexpr int score_per_inline_hook = 20;

struct ApiTarget {
    const char* dll;
    const char* func;
};

constexpr ApiTarget critical_apis[] = {
    {"kernel32.dll",  "DeviceIoControl"},
    {"kernel32.dll",  "GetSystemFirmwareTable"},
    {"iphlpapi.dll",  "GetAdaptersAddresses"},
    {"setupapi.dll",  "SetupDiGetDeviceRegistryPropertyW"},
    {"advapi32.dll",  "RegQueryValueExW"},
    {"advapi32.dll",  "RegEnumKeyExW"},
    {"ntdll.dll",     "NtDeviceIoControlFile"},
    {"ntdll.dll",     "NtQuerySystemInformation"},
    {"kernel32.dll",  "ReadFile"},
    {"kernel32.dll",  "WriteFile"},
};

bool check_iat_entry(HMODULE exe, const char* target_dll, const char* func_name,
                     uintptr_t& found_address) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(exe);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(exe) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    auto& import_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (import_dir.VirtualAddress == 0) return false;

    auto* base = reinterpret_cast<uint8_t*>(exe);
    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + import_dir.VirtualAddress);

    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, target_dll) != 0) continue;

        auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->OriginalFirstThunk);
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++thunk) {
            if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) continue;

            auto* import = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                base + orig_thunk->u1.AddressOfData);

            if (std::strcmp(import->Name, func_name) != 0) continue;

            found_address = thunk->u1.Function;

            // Verify the IAT entry points into the expected DLL's address range
            HMODULE expected_dll = GetModuleHandleA(target_dll);
            if (!expected_dll) return false;

            MODULEINFO mi{};
            if (GetModuleInformation(GetCurrentProcess(), expected_dll, &mi, sizeof(mi))) {
                auto dll_start = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
                auto dll_end = dll_start + mi.SizeOfImage;
                return found_address < dll_start || found_address >= dll_end;
            }
            return false;
        }
    }
    return false;
}

bool check_prologue_patched(void* func_addr, uint8_t* out_bytes) {
    if (!func_addr) return false;

    auto* bytes = static_cast<uint8_t*>(func_addr);
    std::memcpy(out_bytes, bytes, 16);

    // Detect common hook patterns:
    // x64: 48 B8 xx xx xx xx xx xx xx xx FF E0  (mov rax, addr; jmp rax)
    // x64: FF 25 00 00 00 00 xx xx xx xx xx xx  (jmp [rip+0])
    // x86: E9 xx xx xx xx                        (jmp rel32)
    // x86: 68 xx xx xx xx C3                     (push addr; ret)

#ifdef _M_X64
    if (bytes[0] == 0x48 && bytes[1] == 0xB8 && bytes[10] == 0xFF && bytes[11] == 0xE0) {
        return true;
    }
    if (bytes[0] == 0xFF && bytes[1] == 0x25) {
        return true;
    }
    if (bytes[0] == 0xE9) {
        return true;
    }
#else
    if (bytes[0] == 0xE9) return true;
    if (bytes[0] == 0x68 && bytes[5] == 0xC3) return true;
    if (bytes[0] == 0xB8 && bytes[5] == 0xFF && bytes[6] == 0xE0) return true;
#endif

    return false;
}

} // anonymous namespace

IntegrityReport scan_code_integrity() {
    IntegrityReport report{};
    report.iat_hooks_found = 0;
    report.inline_hooks_found = 0;
    report.total_score = 0;

    HMODULE exe = GetModuleHandleW(nullptr);
    if (!exe) return report;

    for (const auto& api : critical_apis) {
        HookFinding finding{};
        finding.dll_name = api.dll;
        finding.function_name = api.func;
        finding.iat_modified = false;
        finding.prologue_patched = false;

        uintptr_t iat_addr = 0;
        if (check_iat_entry(exe, api.dll, api.func, iat_addr)) {
            finding.iat_modified = true;
            finding.address = iat_addr;
            report.iat_hooks_found++;
        }

        void* real_addr = reinterpret_cast<void*>(
            GetProcAddress(GetModuleHandleA(api.dll), api.func));
        if (real_addr && check_prologue_patched(real_addr, finding.patched_bytes)) {
            finding.prologue_patched = true;
            finding.address = reinterpret_cast<uintptr_t>(real_addr);
            report.inline_hooks_found++;
        }

        if (finding.iat_modified || finding.prologue_patched) {
            report.findings.push_back(std::move(finding));
        }
    }

    report.total_score = report.iat_hooks_found * score_per_iat_hook +
                         report.inline_hooks_found * score_per_inline_hook;

    return report;
}

} // namespace hwid::detect
