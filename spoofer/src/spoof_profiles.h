#pragma once

#include <Windows.h>
#include <array>
#include <cstdint>
#include <string_view>

namespace hwid::spoof {

constexpr wchar_t shared_mem_name[] = L"HwidShieldSpoofConfig";

struct SpoofConfig {
    uint32_t magic;
    bool spoof_disk;
    bool spoof_bios;
    bool spoof_mac;
    bool spoof_gpu;
    bool spoof_monitor;
    bool spoof_ram;
    bool spoof_ntfs;
    bool spoof_install;
    bool spoof_registry;
    uint32_t profile_index;
};

constexpr uint32_t config_magic = 0x48574944; // "HWID"

struct SpoofProfile {
    std::string_view name;
    std::string_view disk_serial;
    std::string_view bios_uuid;
    std::array<uint8_t, 6> mac_address;
    std::string_view gpu_device_id;
    std::string_view monitor_serial;
    uint32_t monitor_serial_32;
    std::string_view ram_serial;
    int64_t ntfs_volume_serial;
    uint32_t install_date;
    std::string_view registry_salt;
};

constexpr std::array<SpoofProfile, 3> profiles = {{
    {
        "gaming_rig_alpha",
        "WD-WMC4N0K1J2E3",
        "A1B2C3D4-E5F6-7890-ABCD-EF1234567890",
        {{0x2C, 0x56, 0xDC, 0xA1, 0xB2, 0xC3}},
        "PCI\\VEN_10DE&DEV_2684&SUBSYS_38811043",
        "CNK8Y2LQ7R",
        0x4A3B2C1D,
        "93A42F18",
        0x1A2B3C4D5E6F7A8B,
        1704067200, // 2024-01-01
        "SPOOF_A",
    },
    {
        "office_workstation",
        "SAMSUNG_MZ7LH480HAHQ",
        "F0E1D2C3-B4A5-9687-7654-321FEDCBA098",
        {{0x48, 0x2A, 0xE3, 0x7F, 0x91, 0x0D}},
        "PCI\\VEN_8086&DEV_5917&SUBSYS_22511043",
        "H8XF32NK01",
        0x7E6D5C4B,
        "7B5E91D2",
        0x2B3C4D5E6F7A8B9C,
        1693526400, // 2023-09-01
        "SPOOF_B",
    },
    {
        "laptop_bravo",
        "KINGSTON_SA400S37240G",
        "11223344-5566-7788-99AA-BBCCDDEEFF00",
        {{0xDC, 0xA6, 0x32, 0x14, 0x85, 0xE7}},
        "PCI\\VEN_1002&DEV_1636&SUBSYS_380D103C",
        "LMFQ04829T",
        0x3C4D5E6F,
        "E1D2C3B4",
        0x3C4D5E6F7A8B9C0D,
        1714521600, // 2024-05-01
        "SPOOF_C",
    },
}};

[[nodiscard]] const SpoofProfile& get_profile(uint32_t index);

[[nodiscard]] bool write_config(const SpoofConfig& config);
[[nodiscard]] std::optional<SpoofConfig> read_config();

} // namespace hwid::spoof
