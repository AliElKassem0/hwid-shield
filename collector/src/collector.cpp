#include "collector.h"
#include "crypto.h"

#include <Windows.h>
#include <setupapi.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <intrin.h>

#include <array>
#include <vector>
#include <string>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace hwid {

// --- SMBIOS helpers (shared by bios_uuid and ram_serials) ---

namespace {

struct RawSmbiosData {
    BYTE used_20_calling_method;
    BYTE smbios_major_version;
    BYTE smbios_minor_version;
    BYTE dmi_revision;
    DWORD length;
    BYTE smbios_table_data[];
};

struct SmbiosHeader {
    BYTE type;
    BYTE length;
    WORD handle;
};

constexpr uint8_t smbios_type_system_info = 1;
constexpr uint8_t smbios_type_memory_device = 17;
constexpr uint8_t system_info_min_length = 0x19;
constexpr uint8_t memory_device_min_length = 0x19;
constexpr size_t uuid_offset = 0x08;
constexpr size_t uuid_byte_count = 16;
constexpr size_t mem_serial_offset = 0x18;

[[nodiscard]] std::vector<uint8_t> get_smbios_data() {
    DWORD size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (size == 0) return {};

    std::vector<uint8_t> buf(size);
    if (GetSystemFirmwareTable('RSMB', 0, buf.data(), size) != size) {
        return {};
    }
    return buf;
}

[[nodiscard]] std::string read_smbios_string(const uint8_t* struct_start,
                                              uint8_t struct_length,
                                              uint8_t string_index,
                                              const uint8_t* table_end) {
    if (string_index == 0) return {};

    const uint8_t* str = struct_start + struct_length;
    for (uint8_t i = 1; i < string_index && str < table_end; ++i) {
        while (str < table_end && *str != 0) ++str;
        if (str < table_end) ++str;
    }

    if (str >= table_end) return {};

    const uint8_t* end = str;
    while (end < table_end && *end != 0) ++end;
    return std::string(reinterpret_cast<const char*>(str), end - str);
}

// Skip past a structure's string table to find the next structure
[[nodiscard]] const uint8_t* skip_to_next(const uint8_t* data, const SmbiosHeader* header,
                                           const uint8_t* end) {
    const uint8_t* str_section = data + header->length;
    while (str_section + 1 < end && !(str_section[0] == 0 && str_section[1] == 0)) {
        ++str_section;
    }
    return str_section + 2;
}

// SetupAPI device class GUIDs
const GUID guid_display = {0x4d36e968, 0xe325, 0x11ce,
    {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
const GUID guid_monitor = {0x4d36e96e, 0xe325, 0x11ce,
    {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};

struct OuiPrefix { std::array<uint8_t, 3> bytes; };

constexpr std::array<OuiPrefix, 4> virtual_ouis = {{
    {{0x00, 0x0C, 0x29}},
    {{0x00, 0x50, 0x56}},
    {{0x08, 0x00, 0x27}},
    {{0x00, 0x15, 0x5D}},
}};

[[nodiscard]] bool is_virtual_mac(const uint8_t* addr) {
    for (const auto& oui : virtual_ouis) {
        if (std::memcmp(addr, oui.bytes.data(), 3) == 0) return true;
    }
    return false;
}

[[nodiscard]] std::string wstring_to_utf8(const wchar_t* ws) {
    if (!ws || !ws[0]) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string result(static_cast<size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, result.data(), len, nullptr, nullptr);
    return result;
}

class ScopedDevInfo {
public:
    explicit ScopedDevInfo(HDEVINFO h) noexcept : handle_(h) {}
    ~ScopedDevInfo() {
        if (handle_ != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(handle_);
    }
    ScopedDevInfo(const ScopedDevInfo&) = delete;
    ScopedDevInfo& operator=(const ScopedDevInfo&) = delete;
    [[nodiscard]] HDEVINFO get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept { return handle_ != INVALID_HANDLE_VALUE; }
private:
    HDEVINFO handle_;
};

} // anonymous namespace

// --- 1. Disk serial ---

std::string collect_disk_serial() {
    ScopedHandle drive(CreateFileW(
        L"\\\\.\\PhysicalDrive0", 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr));

    if (!drive) return {};

    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    std::array<uint8_t, 1024> buffer{};
    DWORD bytes_returned = 0;

    if (!DeviceIoControl(drive.get(), IOCTL_STORAGE_QUERY_PROPERTY,
            &query, sizeof(query),
            buffer.data(), static_cast<DWORD>(buffer.size()),
            &bytes_returned, nullptr)) {
        return {};
    }

    auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buffer.data());
    if (desc->SerialNumberOffset == 0 || desc->SerialNumberOffset >= bytes_returned) {
        return {};
    }

    std::string serial(reinterpret_cast<const char*>(buffer.data() + desc->SerialNumberOffset));
    std::erase_if(serial, [](char c) { return c == ' '; });
    return serial;
}

// --- 2. BIOS UUID ---

std::string collect_bios_uuid() {
    auto buf = get_smbios_data();
    if (buf.empty()) return {};

    auto* smbios = reinterpret_cast<RawSmbiosData*>(buf.data());
    const uint8_t* data = smbios->smbios_table_data;
    const uint8_t* end = data + smbios->length;

    while (data + sizeof(SmbiosHeader) <= end) {
        auto* header = reinterpret_cast<const SmbiosHeader*>(data);
        if (header->length < sizeof(SmbiosHeader)) break;
        if (data + header->length > end) break;

        if (header->type == smbios_type_system_info && header->length >= system_info_min_length) {
            const uint8_t* uuid = data + uuid_offset;

            bool all_zero = true, all_ff = true;
            for (size_t i = 0; i < uuid_byte_count; ++i) {
                if (uuid[i] != 0x00) all_zero = false;
                if (uuid[i] != 0xFF) all_ff = false;
            }
            if (all_zero || all_ff) return {};

            // SMBIOS 2.6+ mixed-endian encoding
            std::array<char, 37> fmt{};
            std::snprintf(fmt.data(), fmt.size(),
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                uuid[3], uuid[2], uuid[1], uuid[0],
                uuid[5], uuid[4], uuid[7], uuid[6],
                uuid[8], uuid[9], uuid[10], uuid[11],
                uuid[12], uuid[13], uuid[14], uuid[15]);

            return std::string(fmt.data());
        }

        data = skip_to_next(data, header, end);
    }

    return {};
}

// --- 3. CPU ID ---

std::string collect_cpu_id() {
    std::array<int, 4> regs{};

    __cpuid(regs.data(), 0);
    std::array<char, 13> vendor{};
    std::memcpy(vendor.data(), &regs[1], 4);
    std::memcpy(vendor.data() + 4, &regs[3], 4);
    std::memcpy(vendor.data() + 8, &regs[2], 4);
    vendor[12] = '\0';

    __cpuid(regs.data(), 1);
    uint32_t signature = static_cast<uint32_t>(regs[0]);

    std::array<char, 64> result{};
    std::snprintf(result.data(), result.size(), "%s-%08X", vendor.data(), signature);
    return std::string(result.data());
}

// --- 4. MAC addresses ---

std::string collect_mac_addresses() {
    ULONG buf_size = 0;
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &buf_size) != ERROR_BUFFER_OVERFLOW) {
        return {};
    }

    std::vector<uint8_t> buf(buf_size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, adapters, &buf_size) != NO_ERROR) {
        return {};
    }

    constexpr DWORD mac_length = 6;
    std::string result;

    for (auto* a = adapters; a != nullptr; a = a->Next) {
        if (a->PhysicalAddressLength != mac_length) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->IfType == IF_TYPE_TUNNEL) continue;
        if (is_virtual_mac(a->PhysicalAddress)) continue;

        if (!result.empty()) result += ',';

        std::array<char, 18> mac{};
        std::snprintf(mac.data(), mac.size(), "%02X:%02X:%02X:%02X:%02X:%02X",
            a->PhysicalAddress[0], a->PhysicalAddress[1],
            a->PhysicalAddress[2], a->PhysicalAddress[3],
            a->PhysicalAddress[4], a->PhysicalAddress[5]);
        result += mac.data();
    }

    return result;
}

// --- 5. GPU info ---

std::string collect_gpu_info() {
    ScopedDevInfo devs(SetupDiGetClassDevsW(&guid_display, nullptr, nullptr, DIGCF_PRESENT));
    if (!devs.valid()) return {};

    std::string result;
    SP_DEVINFO_DATA info{};
    info.cbSize = sizeof(info);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(devs.get(), i, &info); ++i) {
        std::array<wchar_t, 512> hwid_buf{};
        if (!SetupDiGetDeviceRegistryPropertyW(devs.get(), &info, SPDRP_HARDWAREID,
                nullptr, reinterpret_cast<BYTE*>(hwid_buf.data()),
                static_cast<DWORD>(hwid_buf.size() * sizeof(wchar_t)), nullptr)) {
            continue;
        }

        std::string device_id = wstring_to_utf8(hwid_buf.data());

        std::string driver_ver;
        HKEY drv_key = SetupDiOpenDevRegKey(devs.get(), &info, DICS_FLAG_GLOBAL,
            0, DIREG_DRV, KEY_READ);
        if (drv_key != INVALID_HANDLE_VALUE) {
            ScopedRegKey scoped_key(drv_key);
            std::array<wchar_t, 128> ver_buf{};
            DWORD ver_size = static_cast<DWORD>(ver_buf.size() * sizeof(wchar_t));
            if (RegQueryValueExW(scoped_key.get(), L"DriverVersion", nullptr, nullptr,
                    reinterpret_cast<BYTE*>(ver_buf.data()), &ver_size) == ERROR_SUCCESS) {
                driver_ver = wstring_to_utf8(ver_buf.data());
            }
        }

        if (!result.empty()) result += ';';
        result += device_id;
        if (!driver_ver.empty()) {
            result += '[';
            result += driver_ver;
            result += ']';
        }
    }

    return result;
}

// --- 6. Monitor EDID ---

std::string collect_monitor_edid() {
    ScopedDevInfo devs(SetupDiGetClassDevsW(&guid_monitor, nullptr, nullptr, DIGCF_PRESENT));
    if (!devs.valid()) return {};

    std::string result;
    SP_DEVINFO_DATA info{};
    info.cbSize = sizeof(info);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(devs.get(), i, &info); ++i) {
        HKEY dev_key = SetupDiOpenDevRegKey(devs.get(), &info, DICS_FLAG_GLOBAL,
            0, DIREG_DEV, KEY_READ);
        if (dev_key == INVALID_HANDLE_VALUE) continue;
        ScopedRegKey scoped_key(dev_key);

        std::array<uint8_t, 256> edid{};
        DWORD edid_size = static_cast<DWORD>(edid.size());

        if (RegQueryValueExW(scoped_key.get(), L"EDID", nullptr, nullptr,
                edid.data(), &edid_size) != ERROR_SUCCESS || edid_size < 128) {
            continue;
        }

        // Check descriptor blocks for serial string (tag 0xFF)
        std::string serial;
        constexpr std::array<int, 4> desc_offsets = {54, 72, 90, 108};
        for (int off : desc_offsets) {
            if (off + 18 > static_cast<int>(edid_size)) break;
            if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 3] == 0xFF) {
                char buf[14]{};
                std::memcpy(buf, &edid[off + 5], 13);
                serial = buf;
                // Trim trailing whitespace and newlines
                while (!serial.empty() && (serial.back() == ' ' || serial.back() == '\n' ||
                       serial.back() == '\r' || serial.back() == '\x0A')) {
                    serial.pop_back();
                }
                break;
            }
        }

        // Fall back to 32-bit serial at bytes 12-15
        if (serial.empty()) {
            uint32_t serial32 = 0;
            std::memcpy(&serial32, &edid[12], sizeof(serial32));
            if (serial32 != 0) {
                std::array<char, 16> hex{};
                std::snprintf(hex.data(), hex.size(), "%08X", serial32);
                serial = hex.data();
            }
        }

        if (serial.empty()) continue;

        if (!result.empty()) result += ',';
        result += serial;
    }

    return result;
}

// --- 7. RAM DIMM serials ---

std::string collect_ram_serials() {
    auto buf = get_smbios_data();
    if (buf.empty()) return {};

    auto* smbios = reinterpret_cast<RawSmbiosData*>(buf.data());
    const uint8_t* data = smbios->smbios_table_data;
    const uint8_t* end = data + smbios->length;

    std::string result;

    while (data + sizeof(SmbiosHeader) <= end) {
        auto* header = reinterpret_cast<const SmbiosHeader*>(data);
        if (header->length < sizeof(SmbiosHeader)) break;
        if (data + header->length > end) break;

        if (header->type == smbios_type_memory_device && header->length >= memory_device_min_length) {
            uint8_t serial_index = data[mem_serial_offset];
            std::string serial = read_smbios_string(data, header->length, serial_index, end);

            if (!serial.empty() && serial != "Unknown" && serial != "Not Specified") {
                if (!result.empty()) result += ',';
                result += serial;
            }
        }

        data = skip_to_next(data, header, end);
    }

    return result;
}

// --- 8. NTFS volume creation timestamp ---

std::string collect_ntfs_timestamp() {
    ScopedHandle vol(CreateFileW(
        L"\\\\.\\C:", 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr));

    if (!vol) return {};

    NTFS_VOLUME_DATA_BUFFER vol_data{};
    DWORD bytes_returned = 0;

    if (!DeviceIoControl(vol.get(), FSCTL_GET_NTFS_VOLUME_DATA,
            nullptr, 0, &vol_data, sizeof(vol_data),
            &bytes_returned, nullptr)) {
        return {};
    }

    // Volume serial from NTFS metadata
    std::array<char, 32> serial_str{};
    std::snprintf(serial_str.data(), serial_str.size(), "%016llX",
        static_cast<unsigned long long>(vol_data.VolumeSerialNumber.QuadPart));

    // Root directory creation time as volume creation proxy
    ScopedHandle root(CreateFileW(
        L"C:\\", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));

    std::string timestamp;
    if (root) {
        FILETIME creation{};
        if (GetFileTime(root.get(), &creation, nullptr, nullptr)) {
            SYSTEMTIME st{};
            FileTimeToSystemTime(&creation, &st);
            std::array<char, 32> time_buf{};
            std::snprintf(time_buf.data(), time_buf.size(),
                "%04d-%02d-%02dT%02d:%02d:%02d",
                st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond);
            timestamp = time_buf.data();
        }
    }

    std::string result = serial_str.data();
    if (!timestamp.empty()) {
        result += '|';
        result += timestamp;
    }
    return result;
}

// --- 9. Windows install date ---

std::string collect_install_date() {
    HKEY raw_key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            0, KEY_READ, &raw_key) != ERROR_SUCCESS) {
        return {};
    }
    ScopedRegKey key(raw_key);

    DWORD install_date = 0;
    DWORD size = sizeof(install_date);
    if (RegQueryValueExW(key.get(), L"InstallDate", nullptr, nullptr,
            reinterpret_cast<BYTE*>(&install_date), &size) != ERROR_SUCCESS) {
        return {};
    }

    auto time_val = static_cast<time_t>(install_date);
    std::tm tm{};
    gmtime_s(&tm, &time_val);

    std::array<char, 32> buf{};
    std::snprintf(buf.data(), buf.size(), "%04d-%02d-%02dT%02d:%02d:%02d",
        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
        tm.tm_hour, tm.tm_min, tm.tm_sec);
    return std::string(buf.data());
}

// --- 10. Registry hardware history ---

std::string collect_registry_history() {
    HKEY raw_key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Enum",
            0, KEY_READ, &raw_key) != ERROR_SUCCESS) {
        return {};
    }
    ScopedRegKey enum_key(raw_key);

    std::string combined;
    std::array<wchar_t, 256> bus_name{};

    for (DWORD i = 0; ; ++i) {
        DWORD name_len = static_cast<DWORD>(bus_name.size());
        if (RegEnumKeyExW(enum_key.get(), i, bus_name.data(), &name_len,
                nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }

        HKEY bus_raw = nullptr;
        if (RegOpenKeyExW(enum_key.get(), bus_name.data(), 0, KEY_READ, &bus_raw) != ERROR_SUCCESS) {
            continue;
        }
        ScopedRegKey bus_key(bus_raw);

        std::array<wchar_t, 256> dev_name{};
        for (DWORD j = 0; ; ++j) {
            DWORD dev_len = static_cast<DWORD>(dev_name.size());
            if (RegEnumKeyExW(bus_key.get(), j, dev_name.data(), &dev_len,
                    nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                break;
            }

            if (!combined.empty()) combined += ',';
            combined += wstring_to_utf8(bus_name.data());
            combined += '\\';
            combined += wstring_to_utf8(dev_name.data());
        }
    }

    if (combined.empty()) return {};
    return crypto::sha256(combined);
}

// --- Collect all + composite hash ---

HwidData collect_all() {
    return {
        .disk_serial    = timed(collect_disk_serial),
        .bios_uuid      = timed(collect_bios_uuid),
        .cpu_id         = timed(collect_cpu_id),
        .mac_addresses  = timed(collect_mac_addresses),
        .gpu_info       = timed(collect_gpu_info),
        .monitor_edid   = timed(collect_monitor_edid),
        .ram_serials    = timed(collect_ram_serials),
        .ntfs_timestamp = timed(collect_ntfs_timestamp),
        .install_date   = timed(collect_install_date),
        .registry_history = timed(collect_registry_history),
    };
}

std::string composite_hash(const HwidData& data) {
    std::string combined;
    combined += data.disk_serial.value;    combined += '|';
    combined += data.bios_uuid.value;      combined += '|';
    combined += data.cpu_id.value;         combined += '|';
    combined += data.mac_addresses.value;  combined += '|';
    combined += data.gpu_info.value;       combined += '|';
    combined += data.monitor_edid.value;   combined += '|';
    combined += data.ram_serials.value;    combined += '|';
    combined += data.ntfs_timestamp.value; combined += '|';
    combined += data.install_date.value;   combined += '|';
    combined += data.registry_history.value;

    return crypto::sha256(combined);
}

namespace {

[[nodiscard]] std::string escape_json(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out += c;
        }
    }
    return out;
}

void append_field(std::string& json, const char* name, const TimedValue& tv, bool last) {
    json += "    \"";
    json += name;
    json += "\": {\n      \"value\": \"";
    json += escape_json(tv.value);
    json += "\",\n      \"timing_us\": ";
    json += std::to_string(tv.microseconds);
    json += "\n    }";
    json += last ? "\n" : ",\n";
}

} // anonymous namespace

std::string serialize_json(const HwidData& data, const std::string& hash) {
    std::string json = "{\n  \"identifiers\": {\n";
    append_field(json, "disk_serial",      data.disk_serial, false);
    append_field(json, "bios_uuid",        data.bios_uuid, false);
    append_field(json, "cpu_id",           data.cpu_id, false);
    append_field(json, "mac_addresses",    data.mac_addresses, false);
    append_field(json, "gpu_info",         data.gpu_info, false);
    append_field(json, "monitor_edid",     data.monitor_edid, false);
    append_field(json, "ram_serials",      data.ram_serials, false);
    append_field(json, "ntfs_timestamp",   data.ntfs_timestamp, false);
    append_field(json, "install_date",     data.install_date, false);
    append_field(json, "registry_history", data.registry_history, true);
    json += "  },\n  \"composite_hash\": \"";
    json += escape_json(hash);
    json += "\"\n}\n";
    return json;
}

bool write_json_file(const std::string& json, const std::string& path) {
    FILE* f = nullptr;
    if (fopen_s(&f, path.c_str(), "w") != 0 || !f) return false;
    std::fwrite(json.data(), 1, json.size(), f);
    std::fclose(f);
    return true;
}

} // namespace hwid
