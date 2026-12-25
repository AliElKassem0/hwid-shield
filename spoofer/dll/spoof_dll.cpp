#include "spoof_dll.h"
#include "hooks/disk_hook.h"
#include "hooks/bios_hook.h"
#include "hooks/network_hook.h"
#include "hooks/gpu_hook.h"
#include "hooks/registry_hook.h"

#include <Windows.h>
#include <optional>

namespace hwid::spoof::dll {

static SpoofConfig s_config{};
static bool s_initialized = false;

const SpoofProfile& active_profile() {
    return get_profile(s_config.profile_index);
}

const SpoofConfig& active_config() {
    return s_config;
}

void install_all_hooks() {
    HMODULE exe = GetModuleHandleW(nullptr);
    if (!exe) return;

    if (s_config.spoof_disk || s_config.spoof_ntfs) hooks::install_disk_hook(exe);
    if (s_config.spoof_bios || s_config.spoof_ram)  hooks::install_bios_hook(exe);
    if (s_config.spoof_mac)  hooks::install_network_hook(exe);
    if (s_config.spoof_gpu)  hooks::install_gpu_hook(exe);
    if (s_config.spoof_monitor || s_config.spoof_install) hooks::install_registry_hook(exe);
    if (s_config.spoof_registry) hooks::install_enum_hook(exe);
}

void remove_all_hooks() {
    HMODULE exe = GetModuleHandleW(nullptr);
    if (!exe) return;

    hooks::remove_disk_hook(exe);
    hooks::remove_bios_hook(exe);
    hooks::remove_network_hook(exe);
    hooks::remove_gpu_hook(exe);
    hooks::remove_registry_hook(exe);
    hooks::remove_enum_hook(exe);
}

} // namespace hwid::spoof::dll

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    switch (reason) {
        case DLL_PROCESS_ATTACH: {
            auto config = hwid::spoof::read_config();
            if (!config) return FALSE;

            hwid::spoof::dll::s_config = *config;
            hwid::spoof::dll::s_initialized = true;
            hwid::spoof::dll::install_all_hooks();

            // Hide this DLL from module enumeration (PEB unlinking)
            HMODULE self = nullptr;
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&DllMain), &self);
            if (self) hwid::spoof::hide_module(self);
            break;
        }
        case DLL_PROCESS_DETACH:
            if (hwid::spoof::dll::s_initialized) {
                hwid::spoof::dll::remove_all_hooks();
            }
            break;
    }
    return TRUE;
}
