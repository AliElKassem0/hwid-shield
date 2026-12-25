#include "gpu_hook.h"
#include "../spoof_dll.h"
#include "../../src/hooking.h"

#include <Windows.h>
#include <setupapi.h>
#include <cstring>

namespace hwid::spoof::hooks {

using SetupDiGetDeviceRegistryPropertyWFn = BOOL(WINAPI*)(
    HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);

static InlineHookEntry s_entry{};

static BOOL WINAPI hooked_SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData,
    DWORD Property, PDWORD PropertyRegDataType,
    PBYTE PropertyBuffer, DWORD PropertyBufferSize, PDWORD RequiredSize)
{
    auto original = reinterpret_cast<SetupDiGetDeviceRegistryPropertyWFn>(s_entry.trampoline);
    BOOL result = original(DeviceInfoSet, DeviceInfoData, Property,
        PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);

    if (!result || Property != SPDRP_HARDWAREID || !PropertyBuffer) return result;

    auto* hwid_str = reinterpret_cast<wchar_t*>(PropertyBuffer);
    bool is_display = (wcsstr(hwid_str, L"VEN_10DE") != nullptr ||
                       wcsstr(hwid_str, L"VEN_1002") != nullptr ||
                       wcsstr(hwid_str, L"VEN_8086") != nullptr);

    if (!is_display) return result;

    const auto& profile = dll::active_profile();
    size_t fake_len = profile.gpu_device_id.size();
    size_t buf_chars = PropertyBufferSize / sizeof(wchar_t);

    if (fake_len + 2 > buf_chars) return result;

    for (size_t i = 0; i < fake_len; ++i) {
        hwid_str[i] = static_cast<wchar_t>(profile.gpu_device_id[i]);
    }
    hwid_str[fake_len] = L'\0';
    hwid_str[fake_len + 1] = L'\0';

    if (RequiredSize) {
        *RequiredSize = static_cast<DWORD>((fake_len + 2) * sizeof(wchar_t));
    }

    return result;
}

void install_gpu_hook(HMODULE) {
    s_entry.target_address = resolve_api("setupapi.dll", "SetupDiGetDeviceRegistryPropertyW");
    s_entry.hook_function = reinterpret_cast<void*>(&hooked_SetupDiGetDeviceRegistryPropertyW);
    install_inline_hook(s_entry);
}

void remove_gpu_hook(HMODULE) {
    remove_inline_hook(s_entry);
}

} // namespace hwid::spoof::hooks
