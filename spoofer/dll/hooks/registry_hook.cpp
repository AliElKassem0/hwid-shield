#include "registry_hook.h"
#include "../spoof_dll.h"
#include "../../src/hooking.h"

#include <Windows.h>
#include <cstring>
#include <cstdint>

namespace hwid::spoof::hooks {

// --- RegQueryValueExW hook: spoofs Monitor EDID + Install Date ---

using RegQueryValueExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);

static InlineHookEntry s_reg_query_entry{};

namespace {

void patch_edid_serial(BYTE* edid, DWORD edid_size, const SpoofProfile& profile) {
    if (edid_size < 128) return;

    uint32_t fake32 = profile.monitor_serial_32;
    std::memcpy(edid + 12, &fake32, sizeof(fake32));

    constexpr int desc_offsets[] = {54, 72, 90, 108};
    for (int off : desc_offsets) {
        if (off + 18 > static_cast<int>(edid_size)) break;
        if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 3] == 0xFF) {
            char serial_buf[13];
            std::memset(serial_buf, ' ', sizeof(serial_buf));
            size_t copy_len = (std::min)(profile.monitor_serial.size(), size_t{13});
            std::memcpy(serial_buf, profile.monitor_serial.data(), copy_len);
            if (copy_len < 13) serial_buf[copy_len] = '\n';
            std::memcpy(edid + off + 5, serial_buf, 13);
            break;
        }
    }

    uint8_t sum = 0;
    for (int i = 0; i < 127; ++i) sum += edid[i];
    edid[127] = static_cast<uint8_t>(0 - sum);
}

} // anonymous namespace

static LSTATUS WINAPI hooked_RegQueryValueExW(
    HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    auto original = reinterpret_cast<RegQueryValueExWFn>(s_reg_query_entry.trampoline);
    LSTATUS result = original(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);

    if (result != ERROR_SUCCESS || !lpValueName || !lpData || !lpcbData) return result;

    const auto& config = dll::active_config();
    const auto& profile = dll::active_profile();

    if (config.spoof_monitor && wcscmp(lpValueName, L"EDID") == 0) {
        patch_edid_serial(lpData, *lpcbData, profile);
    }
    else if (config.spoof_install && wcscmp(lpValueName, L"InstallDate") == 0 &&
             *lpcbData == sizeof(DWORD)) {
        DWORD fake_date = profile.install_date;
        std::memcpy(lpData, &fake_date, sizeof(DWORD));
    }

    return result;
}

void install_registry_hook(HMODULE) {
    s_reg_query_entry.target_address = resolve_api("advapi32.dll", "RegQueryValueExW");
    s_reg_query_entry.hook_function = reinterpret_cast<void*>(&hooked_RegQueryValueExW);
    install_inline_hook(s_reg_query_entry);
}

void remove_registry_hook(HMODULE) {
    remove_inline_hook(s_reg_query_entry);
}

// --- RegEnumKeyExW hook: spoofs Registry History hash ---

using RegEnumKeyExWFn = LSTATUS(WINAPI*)(HKEY, DWORD, LPWSTR, LPDWORD,
                                          LPDWORD, LPWSTR, LPDWORD, PFILETIME);

static InlineHookEntry s_enum_entry{};
static bool s_first_enum_patched = false;

static LSTATUS WINAPI hooked_RegEnumKeyExW(
    HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName,
    LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime)
{
    auto original = reinterpret_cast<RegEnumKeyExWFn>(s_enum_entry.trampoline);
    LSTATUS result = original(hKey, dwIndex, lpName, lpcchName,
        lpReserved, lpClass, lpcchClass, lpftLastWriteTime);

    if (result != ERROR_SUCCESS || !dll::active_config().spoof_registry) return result;

    if (!s_first_enum_patched && lpName && lpcchName && *lpcchName > 0) {
        const auto& profile = dll::active_profile();
        size_t salt_len = profile.registry_salt.size();
        size_t name_len = wcslen(lpName);
        size_t new_len = salt_len + 1 + name_len;

        DWORD buf_size = *lpcchName;
        if (new_len < name_len + 32) {
            wmemmove(lpName + salt_len + 1, lpName, name_len + 1);
            for (size_t i = 0; i < salt_len; ++i) {
                lpName[i] = static_cast<wchar_t>(profile.registry_salt[i]);
            }
            lpName[salt_len] = L'_';
            *lpcchName = static_cast<DWORD>(new_len);
        }
        s_first_enum_patched = true;
    }

    return result;
}

void install_enum_hook(HMODULE) {
    s_first_enum_patched = false;
    s_enum_entry.target_address = resolve_api("advapi32.dll", "RegEnumKeyExW");
    s_enum_entry.hook_function = reinterpret_cast<void*>(&hooked_RegEnumKeyExW);
    install_inline_hook(s_enum_entry);
}

void remove_enum_hook(HMODULE) {
    remove_inline_hook(s_enum_entry);
}

} // namespace hwid::spoof::hooks
