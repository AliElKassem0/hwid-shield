#include "disk_hook.h"
#include "../spoof_dll.h"
#include "../../src/hooking.h"

#include <Windows.h>
#include <winioctl.h>
#include <cstring>

namespace hwid::spoof::hooks {

using DeviceIoControlFn = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);

static InlineHookEntry s_entry{};

static BOOL WINAPI hooked_DeviceIoControl(
    HANDLE hDevice, DWORD dwIoControlCode,
    LPVOID lpInBuffer, DWORD nInBufferSize,
    LPVOID lpOutBuffer, DWORD nOutBufferSize,
    LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped)
{
    auto original = reinterpret_cast<DeviceIoControlFn>(s_entry.trampoline);
    BOOL result = original(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
        lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);

    if (!result) return result;

    const auto& config = dll::active_config();
    const auto& profile = dll::active_profile();

    if (dwIoControlCode == IOCTL_STORAGE_QUERY_PROPERTY && config.spoof_disk) {
        if (lpInBuffer) {
            auto* query = static_cast<STORAGE_PROPERTY_QUERY*>(lpInBuffer);
            if (query->PropertyId != StorageDeviceProperty) return result;
        }

        auto* desc = static_cast<STORAGE_DEVICE_DESCRIPTOR*>(lpOutBuffer);
        if (desc->SerialNumberOffset == 0 || !lpBytesReturned ||
            desc->SerialNumberOffset >= *lpBytesReturned) {
            return result;
        }

        char* serial_dst = static_cast<char*>(lpOutBuffer) + desc->SerialNumberOffset;
        size_t available = *lpBytesReturned - desc->SerialNumberOffset;
        size_t copy_len = (std::min)(profile.disk_serial.size(), available - 1);

        std::memcpy(serial_dst, profile.disk_serial.data(), copy_len);
        serial_dst[copy_len] = '\0';
    }
    else if (dwIoControlCode == FSCTL_GET_NTFS_VOLUME_DATA && config.spoof_ntfs) {
        if (lpBytesReturned && *lpBytesReturned >= sizeof(NTFS_VOLUME_DATA_BUFFER)) {
            auto* vol = static_cast<NTFS_VOLUME_DATA_BUFFER*>(lpOutBuffer);
            vol->VolumeSerialNumber.QuadPart = profile.ntfs_volume_serial;
        }
    }

    return result;
}

void install_disk_hook(HMODULE) {
    s_entry.target_address = resolve_api("kernel32.dll", "DeviceIoControl");
    s_entry.hook_function = reinterpret_cast<void*>(&hooked_DeviceIoControl);
    install_inline_hook(s_entry);
}

void remove_disk_hook(HMODULE) {
    remove_inline_hook(s_entry);
}

} // namespace hwid::spoof::hooks
