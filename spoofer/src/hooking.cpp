#include "hooking.h"

#include <optional>
#include <cstring>
#include <winternl.h>
#include <intrin.h>

namespace hwid::spoof {

// --- Inline/detour hooking ---

void* resolve_api(const char* dll_name, const char* func_name) {
    HMODULE mod = GetModuleHandleA(dll_name);
    if (!mod) mod = LoadLibraryA(dll_name);
    if (!mod) return nullptr;
    return reinterpret_cast<void*>(GetProcAddress(mod, func_name));
}

bool install_inline_hook(InlineHookEntry& entry) {
    if (!entry.target_address || !entry.hook_function) return false;
    if (entry.installed) return false;

    entry.trampoline = VirtualAlloc(nullptr, trampoline_alloc_size,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!entry.trampoline) return false;

    std::memcpy(entry.saved_bytes, entry.target_address, inline_patch_size);

    auto* tramp = static_cast<uint8_t*>(entry.trampoline);
    std::memcpy(tramp, entry.saved_bytes, inline_patch_size);

#ifdef _M_X64
    auto jump_back = reinterpret_cast<uintptr_t>(entry.target_address) + inline_patch_size;
    tramp[inline_patch_size]     = 0x48;
    tramp[inline_patch_size + 1] = 0xB8;
    std::memcpy(&tramp[inline_patch_size + 2], &jump_back, 8);
    tramp[inline_patch_size + 10] = 0xFF;
    tramp[inline_patch_size + 11] = 0xE0;
#else
    tramp[inline_patch_size] = 0xE9;
    auto rel = reinterpret_cast<uintptr_t>(entry.target_address) + inline_patch_size -
               (reinterpret_cast<uintptr_t>(&tramp[inline_patch_size]) + 5);
    std::memcpy(&tramp[inline_patch_size + 1], &rel, 4);
#endif

    DWORD old_protect = 0;
    if (!VirtualProtect(entry.target_address, inline_patch_size,
            PAGE_EXECUTE_READWRITE, &old_protect)) {
        VirtualFree(entry.trampoline, 0, MEM_RELEASE);
        entry.trampoline = nullptr;
        return false;
    }

    auto* target = static_cast<uint8_t*>(entry.target_address);
#ifdef _M_X64
    target[0] = 0x48;
    target[1] = 0xB8;
    auto hook_addr = reinterpret_cast<uintptr_t>(entry.hook_function);
    std::memcpy(&target[2], &hook_addr, 8);
    target[10] = 0xFF;
    target[11] = 0xE0;
#else
    target[0] = 0xE9;
    auto rel_hook = reinterpret_cast<uintptr_t>(entry.hook_function) -
                    (reinterpret_cast<uintptr_t>(target) + 5);
    std::memcpy(&target[1], &rel_hook, 4);
#endif

    VirtualProtect(entry.target_address, inline_patch_size, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), entry.target_address, inline_patch_size);
    entry.installed = true;
    return true;
}

bool remove_inline_hook(InlineHookEntry& entry) {
    if (!entry.installed || !entry.target_address) return false;

    DWORD old_protect = 0;
    if (!VirtualProtect(entry.target_address, inline_patch_size,
            PAGE_EXECUTE_READWRITE, &old_protect)) {
        return false;
    }

    std::memcpy(entry.target_address, entry.saved_bytes, inline_patch_size);
    VirtualProtect(entry.target_address, inline_patch_size, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), entry.target_address, inline_patch_size);

    if (entry.trampoline) {
        VirtualFree(entry.trampoline, 0, MEM_RELEASE);
        entry.trampoline = nullptr;
    }

    entry.installed = false;
    return true;
}

// --- PEB module hiding ---

void hide_module(HMODULE mod) {
#ifdef _M_X64
    auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#else
    auto* peb = reinterpret_cast<PEB*>(__readfsdword(0x30));
#endif

    auto* ldr = peb->Ldr;
    auto* head = &ldr->InMemoryOrderModuleList;

    for (auto* entry = head->Flink; entry != head; entry = entry->Flink) {
        auto* table_entry = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY,
                                               InMemoryOrderLinks);

        if (table_entry->DllBase == mod) {
            // Unlink from InMemoryOrderModuleList
            entry->Blink->Flink = entry->Flink;
            entry->Flink->Blink = entry->Blink;

            // Unlink from InLoadOrderModuleList (first LIST_ENTRY in struct)
            auto* load_links = reinterpret_cast<LIST_ENTRY*>(table_entry);
            load_links->Blink->Flink = load_links->Flink;
            load_links->Flink->Blink = load_links->Blink;

            // Unlink from InInitializationOrderModuleList (third LIST_ENTRY)
            auto* init_links = reinterpret_cast<LIST_ENTRY*>(
                reinterpret_cast<uint8_t*>(table_entry) + 2 * sizeof(LIST_ENTRY));
            init_links->Blink->Flink = init_links->Flink;
            init_links->Flink->Blink = init_links->Blink;

            // Wipe identifying strings
            table_entry->FullDllName.Length = 0;
            table_entry->FullDllName.Buffer = nullptr;
            table_entry->BaseDllName.Length = 0;
            table_entry->BaseDllName.Buffer = nullptr;
            break;
        }
    }
}

// --- IAT hooking (legacy) ---

bool patch_iat(HMODULE module, IatHookEntry& entry) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    auto& import_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (import_dir.VirtualAddress == 0) return false;

    auto* base = reinterpret_cast<uint8_t*>(module);
    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + import_dir.VirtualAddress);

    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, entry.target_dll) != 0) continue;

        auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->OriginalFirstThunk);
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++thunk) {
            if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) continue;

            auto* import = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                base + orig_thunk->u1.AddressOfData);

            if (std::strcmp(import->Name, entry.function_name) != 0) continue;

            DWORD old_protect = 0;
            if (!VirtualProtect(&thunk->u1.Function, sizeof(void*),
                    PAGE_READWRITE, &old_protect)) {
                return false;
            }

            entry.original_function = reinterpret_cast<void*>(thunk->u1.Function);
            thunk->u1.Function = reinterpret_cast<ULONG_PTR>(entry.hook_function);

            VirtualProtect(&thunk->u1.Function, sizeof(void*), old_protect, &old_protect);
            return true;
        }
    }

    return false;
}

bool unpatch_iat(HMODULE module, IatHookEntry& entry) {
    if (entry.original_function == nullptr) return false;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(module) + dos->e_lfanew);
    auto& import_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    auto* base = reinterpret_cast<uint8_t*>(module);
    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + import_dir.VirtualAddress);

    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, entry.target_dll) != 0) continue;

        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);
        for (; thunk->u1.Function != 0; ++thunk) {
            if (thunk->u1.Function != reinterpret_cast<ULONG_PTR>(entry.hook_function)) continue;

            DWORD old_protect = 0;
            VirtualProtect(&thunk->u1.Function, sizeof(void*), PAGE_READWRITE, &old_protect);
            thunk->u1.Function = reinterpret_cast<ULONG_PTR>(entry.original_function);
            VirtualProtect(&thunk->u1.Function, sizeof(void*), old_protect, &old_protect);

            entry.original_function = nullptr;
            return true;
        }
    }

    return false;
}

// --- DLL injection ---

bool inject_dll(DWORD pid, const wchar_t* dll_path) {
    HANDLE proc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
        PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
        FALSE, pid);
    if (!proc) return false;

    size_t path_bytes = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    void* remote_buf = VirtualAllocEx(proc, nullptr, path_bytes, MEM_COMMIT, PAGE_READWRITE);
    if (!remote_buf) {
        CloseHandle(proc);
        return false;
    }

    if (!WriteProcessMemory(proc, remote_buf, dll_path, path_bytes, nullptr)) {
        VirtualFreeEx(proc, remote_buf, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    auto* load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));

    HANDLE thread = CreateRemoteThread(proc, nullptr, 0, load_lib, remote_buf, 0, nullptr);
    if (!thread) {
        VirtualFreeEx(proc, remote_buf, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    VirtualFreeEx(proc, remote_buf, 0, MEM_RELEASE);
    CloseHandle(proc);
    return true;
}

bool eject_dll(DWORD pid, const wchar_t* dll_path) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    HMODULE target_mod = nullptr;

    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, dll_path) == 0 ||
                _wcsicmp(me.szExePath, dll_path) == 0) {
                target_mod = me.hModule;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);

    if (!target_mod) return false;

    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
        PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) return false;

    auto* free_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary"));

    HANDLE thread = CreateRemoteThread(proc, nullptr, 0, free_lib,
        reinterpret_cast<void*>(target_mod), 0, nullptr);
    if (!thread) {
        CloseHandle(proc);
        return false;
    }

    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    CloseHandle(proc);
    return true;
}

// --- Process creation ---

std::optional<ProcessInfo> create_suspended(const wchar_t* exe_path, const wchar_t* args) {
    std::wstring cmd_line = L"\"";
    cmd_line += exe_path;
    cmd_line += L"\"";
    if (args) {
        cmd_line += L' ';
        cmd_line += args;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(nullptr, cmd_line.data(), nullptr, nullptr, FALSE,
            CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        return std::nullopt;
    }

    return ProcessInfo{pi.dwProcessId, pi.hProcess, pi.hThread};
}

bool wait_for_exit(const ProcessInfo& pi, DWORD timeout_ms) {
    return WaitForSingleObject(pi.process, timeout_ms) == WAIT_OBJECT_0;
}

void resume_and_close(ProcessInfo& pi) {
    ResumeThread(pi.thread);
    CloseHandle(pi.thread);
    CloseHandle(pi.process);
    pi.thread = nullptr;
    pi.process = nullptr;
}

} // namespace hwid::spoof
