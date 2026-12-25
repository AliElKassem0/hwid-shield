#pragma once

#include <Windows.h>
#include <string>
#include <cstdint>

namespace hwid::spoof {

// --- IAT hooking (legacy, detectable by IAT integrity checks) ---

struct IatHookEntry {
    const char* target_dll;
    const char* function_name;
    void* hook_function;
    void* original_function;
};

[[nodiscard]] bool patch_iat(HMODULE module, IatHookEntry& entry);
[[nodiscard]] bool unpatch_iat(HMODULE module, IatHookEntry& entry);

// --- Inline/detour hooking (stealth — patches function prologue bytes) ---

#ifdef _M_X64
constexpr size_t inline_patch_size = 12;  // mov rax, addr (10) + jmp rax (2)
#else
constexpr size_t inline_patch_size = 5;   // jmp rel32
#endif

constexpr size_t trampoline_alloc_size = 64;

struct InlineHookEntry {
    void* target_address;
    void* hook_function;
    void* trampoline;
    uint8_t saved_bytes[16];
    bool installed;
};

[[nodiscard]] void* resolve_api(const char* dll_name, const char* func_name);
[[nodiscard]] bool install_inline_hook(InlineHookEntry& entry);
bool remove_inline_hook(InlineHookEntry& entry);

// --- PEB module hiding (unlinks DLL from all three PEB loader lists) ---

void hide_module(HMODULE mod);

// --- DLL injection (used by CLI) ---

[[nodiscard]] bool inject_dll(DWORD pid, const wchar_t* dll_path);
[[nodiscard]] bool eject_dll(DWORD pid, const wchar_t* dll_path);

// --- Process creation ---

struct ProcessInfo {
    DWORD pid;
    HANDLE process;
    HANDLE thread;
};

[[nodiscard]] std::optional<ProcessInfo> create_suspended(const wchar_t* exe_path,
                                                          const wchar_t* args = nullptr);
void resume_and_close(ProcessInfo& pi);
[[nodiscard]] bool wait_for_exit(const ProcessInfo& pi, DWORD timeout_ms = 30000);

} // namespace hwid::spoof
