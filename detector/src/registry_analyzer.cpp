#include "registry_analyzer.h"

#include <Windows.h>
#include <array>
#include <string>
#include <cstdio>

namespace hwid::detect {

namespace {

[[nodiscard]] std::string wstring_to_utf8(const wchar_t* ws) {
    if (!ws || !ws[0]) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string result(static_cast<size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, result.data(), len, nullptr, nullptr);
    return result;
}

struct SuspiciousKey {
    const wchar_t* path;
    const wchar_t* value_name;
    const char* description;
    int score;
};

constexpr int max_suspicious_keys = 4;

} // anonymous namespace

RegistryReport analyze_registry() {
    RegistryReport report;
    report.total_score = 0;

    // Check for signs of hardware spoofing tools
    struct ToolSignature {
        const wchar_t* key_path;
        const char* tool_name;
        int score;
    };

    std::array<ToolSignature, 3> tool_sigs = {{
        {L"SOFTWARE\\HWID Changer", "HWID Changer tool detected in registry", 30},
        {L"SOFTWARE\\VolumeID",     "VolumeID tool (Sysinternals) detected", 20},
        {L"SOFTWARE\\SMBIOS Editor", "SMBIOS editor tool detected", 30},
    }};

    for (const auto& sig : tool_sigs) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sig.key_path, 0, KEY_READ, &key) == ERROR_SUCCESS) {
            RegCloseKey(key);
            report.findings.push_back({
                wstring_to_utf8(sig.key_path),
                sig.tool_name,
                sig.score,
                true
            });
            report.total_score += sig.score;
        }
    }

    // Check disk enumeration for signs of recent hardware changes
    {
        HKEY enum_key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Enum\\IDE",
                0, KEY_READ, &enum_key) == ERROR_SUCCESS) {

            DWORD subkey_count = 0;
            RegQueryInfoKeyW(enum_key, nullptr, nullptr, nullptr,
                &subkey_count, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);

            if (subkey_count == 0) {
                report.findings.push_back({
                    "SYSTEM\\CurrentControlSet\\Enum\\IDE",
                    "No IDE devices in enumeration (unusual for physical hardware)",
                    10, true
                });
                report.total_score += 10;
            }

            RegCloseKey(enum_key);
        }
    }

    // Check MountedDevices for volume signature consistency
    {
        HKEY mount_key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SYSTEM\\MountedDevices",
                0, KEY_READ, &mount_key) == ERROR_SUCCESS) {

            DWORD value_count = 0;
            RegQueryInfoKeyW(mount_key, nullptr, nullptr, nullptr,
                nullptr, nullptr, nullptr, &value_count, nullptr, nullptr, nullptr, nullptr);

            if (value_count < 2) {
                report.findings.push_back({
                    "SYSTEM\\MountedDevices",
                    "Very few mounted devices (may indicate volume ID spoofing)",
                    15, true
                });
                report.total_score += 15;
            }

            RegCloseKey(mount_key);
        }
    }

    return report;
}

} // namespace hwid::detect
