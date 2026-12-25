#include "cross_reference.h"

#include <Windows.h>
#include <fstream>
#include <sstream>
#include <cstdlib>
#include <ctime>
#include <cmath>

namespace hwid::detect {

namespace {

[[nodiscard]] std::string extract_value(const std::string& json, const char* field) {
    std::string key = "\"";
    key += field;
    key += "\"";
    auto pos = json.find(key);
    if (pos == std::string::npos) return {};

    auto val_key = json.find("\"value\"", pos);
    if (val_key == std::string::npos) return {};

    auto colon = json.find(':', val_key + 7);
    if (colon == std::string::npos) return {};

    auto quote_start = json.find('"', colon + 1);
    if (quote_start == std::string::npos) return {};

    auto quote_end = json.find('"', quote_start + 1);
    if (quote_end == std::string::npos) return {};

    return json.substr(quote_start + 1, quote_end - quote_start - 1);
}

[[nodiscard]] int parse_year(const std::string& iso_date) {
    if (iso_date.size() < 4) return 0;
    return std::atoi(iso_date.c_str());
}

} // anonymous namespace

CrossRefReport analyze_cross_references(const std::string& json_path) {
    std::ifstream file(json_path);
    if (!file.is_open()) return {{}, 0};

    std::ostringstream ss;
    ss << file.rdbuf();
    std::string json = ss.str();

    CrossRefReport report;
    report.total_score = 0;

    // 1. Disk serial vs NTFS timestamp
    // A new disk serial with an old volume timestamp suggests spoofing
    {
        std::string ntfs = extract_value(json, "ntfs_timestamp");
        std::string disk = extract_value(json, "disk_serial");

        if (!ntfs.empty() && !disk.empty()) {
            // If NTFS volume is old but disk serial looks new/generic, flag it
            int vol_year = 0;
            auto pipe = ntfs.find('|');
            if (pipe != std::string::npos && ntfs.size() > pipe + 1) {
                vol_year = parse_year(ntfs.substr(pipe + 1));
            }

            bool flagged = false;
            std::string detail = "Disk serial vs NTFS volume timestamp";

            if (vol_year > 0 && vol_year < 2020 && disk.find("SAMSUNG") == std::string::npos &&
                disk.find("WD") == std::string::npos && disk.find("KINGSTON") == std::string::npos) {
                flagged = true;
                detail += " - serial lacks known manufacturer prefix with old volume";
            }

            int score = flagged ? 15 : 0;
            report.total_score += score;
            report.results.push_back({"disk_vs_ntfs", detail, score, flagged});
        }
    }

    // 2. Registry hardware history vs current identifiers
    // If registry history hash changed but install date is old, flag
    {
        std::string install = extract_value(json, "install_date");
        std::string reg_hash = extract_value(json, "registry_history");

        if (!install.empty() && !reg_hash.empty()) {
            int install_year = parse_year(install);
            bool flagged = false;
            std::string detail = "Install date vs registry history consistency";

            // Cannot cross-reference hash with current values in collector output alone,
            // but flag if install date is very recent (< 30 days feels like a fresh install to dodge)
            time_t now = std::time(nullptr);
            std::tm tm{};
            gmtime_s(&tm, &now);
            int current_year = tm.tm_year + 1900;

            if (install_year == current_year) {
                // Recent install — could be legitimate or evasion
                detail += " - Windows install is from current year";
            }

            report.results.push_back({"install_vs_registry", detail, 0, flagged});
        }
    }

    // 3. GPU device ID vs driver version plausibility
    {
        std::string gpu = extract_value(json, "gpu_info");
        if (!gpu.empty()) {
            bool flagged = false;
            std::string detail = "GPU device ID format check";

            // Check that hardware ID follows PCI naming convention
            if (gpu.find("VEN_") == std::string::npos) {
                flagged = true;
                detail += " - hardware ID missing VEN_ prefix";
                report.total_score += 20;
            }

            report.results.push_back({"gpu_format", detail, flagged ? 20 : 0, flagged});
        }
    }

    // 4. MAC address count vs adapter count
    {
        std::string macs = extract_value(json, "mac_addresses");
        if (!macs.empty()) {
            int mac_count = 1;
            for (char c : macs) if (c == ',') ++mac_count;

            bool flagged = mac_count == 0;
            std::string detail = "MAC address availability - found " + std::to_string(mac_count);

            if (flagged) {
                detail += " adapters (expected at least 1)";
                report.total_score += 10;
            }

            report.results.push_back({"mac_count", detail, flagged ? 10 : 0, flagged});
        }
    }

    // 5. BIOS UUID format validation
    {
        std::string uuid = extract_value(json, "bios_uuid");
        if (!uuid.empty()) {
            bool valid_format = uuid.size() == 36 &&
                uuid[8] == '-' && uuid[13] == '-' &&
                uuid[18] == '-' && uuid[23] == '-';

            bool flagged = !valid_format;
            std::string detail = "BIOS UUID format " +
                std::string(valid_format ? "valid" : "INVALID");

            if (flagged) report.total_score += 25;

            report.results.push_back({"uuid_format", detail, flagged ? 25 : 0, flagged});
        }
    }

    return report;
}

} // namespace hwid::detect
