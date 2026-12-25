#include "bios_hook.h"
#include "../spoof_dll.h"
#include "../../src/hooking.h"

#include <Windows.h>
#include <cstring>
#include <cstdint>

namespace hwid::spoof::hooks {

using GetSystemFirmwareTableFn = UINT(WINAPI*)(DWORD, DWORD, PVOID, DWORD);

static InlineHookEntry s_entry{};

namespace {

constexpr uint8_t smbios_type_system_info = 1;
constexpr uint8_t smbios_type_memory_device = 17;
constexpr size_t uuid_offset = 0x08;
constexpr size_t mem_serial_string_index = 0x18;

struct SmbiosHeader {
    BYTE type;
    BYTE length;
    WORD handle;
};

void uuid_string_to_bytes(std::string_view uuid_str, uint8_t* out) {
    auto hex_val = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        return 0;
    };

    uint8_t raw[16]{};
    size_t ri = 0;
    for (size_t i = 0; i < uuid_str.size() && ri < 16; ++i) {
        if (uuid_str[i] == '-') continue;
        if (i + 1 >= uuid_str.size()) break;
        raw[ri++] = static_cast<uint8_t>((hex_val(uuid_str[i]) << 4) | hex_val(uuid_str[i + 1]));
        ++i;
    }

    out[0] = raw[3]; out[1] = raw[2]; out[2] = raw[1]; out[3] = raw[0];
    out[4] = raw[5]; out[5] = raw[4];
    out[6] = raw[7]; out[7] = raw[6];
    std::memcpy(out + 8, raw + 8, 8);
}

void replace_smbios_string(uint8_t* struct_start, uint8_t struct_length,
                           uint8_t string_index, std::string_view replacement,
                           uint8_t* table_end) {
    if (string_index == 0) return;

    uint8_t* str = struct_start + struct_length;
    for (uint8_t i = 1; i < string_index && str < table_end; ++i) {
        while (str < table_end && *str != 0) ++str;
        if (str < table_end) ++str;
    }

    if (str >= table_end) return;

    uint8_t* str_end = str;
    while (str_end < table_end && *str_end != 0) ++str_end;
    size_t original_len = static_cast<size_t>(str_end - str);
    size_t copy_len = (std::min)(replacement.size(), original_len);

    std::memcpy(str, replacement.data(), copy_len);
    for (size_t i = copy_len; i < original_len; ++i) {
        str[i] = ' ';
    }
}

} // anonymous namespace

static UINT WINAPI hooked_GetSystemFirmwareTable(
    DWORD FirmwareTableProviderSignature, DWORD FirmwareTableID,
    PVOID pFirmwareTableBuffer, DWORD BufferSize)
{
    auto original = reinterpret_cast<GetSystemFirmwareTableFn>(s_entry.trampoline);
    UINT result = original(FirmwareTableProviderSignature, FirmwareTableID,
        pFirmwareTableBuffer, BufferSize);

    if (FirmwareTableProviderSignature != 'RSMB' || !pFirmwareTableBuffer || result == 0) {
        return result;
    }

    auto* raw = static_cast<uint8_t*>(pFirmwareTableBuffer);
    uint8_t* data = raw + 8;
    uint8_t* end = raw + result;

    const auto& config = dll::active_config();
    const auto& profile = dll::active_profile();

    while (data + 4 <= end) {
        auto* header = reinterpret_cast<SmbiosHeader*>(data);
        if (header->length < 4) break;
        if (data + header->length > end) break;

        if (config.spoof_bios &&
            header->type == smbios_type_system_info && header->length >= 0x19) {
            uuid_string_to_bytes(profile.bios_uuid, data + uuid_offset);
        }

        if (config.spoof_ram &&
            header->type == smbios_type_memory_device && header->length >= 0x19) {
            uint8_t serial_idx = data[mem_serial_string_index];
            if (serial_idx != 0) {
                replace_smbios_string(data, header->length, serial_idx,
                                      profile.ram_serial, end);
            }
        }

        uint8_t* str = data + header->length;
        while (str + 1 < end && !(str[0] == 0 && str[1] == 0)) ++str;
        data = str + 2;
    }

    return result;
}

void install_bios_hook(HMODULE) {
    s_entry.target_address = resolve_api("kernel32.dll", "GetSystemFirmwareTable");
    s_entry.hook_function = reinterpret_cast<void*>(&hooked_GetSystemFirmwareTable);
    install_inline_hook(s_entry);
}

void remove_bios_hook(HMODULE) {
    remove_inline_hook(s_entry);
}

} // namespace hwid::spoof::hooks
