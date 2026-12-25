#include "timing_checks.h"

#include <fstream>
#include <sstream>
#include <array>
#include <cstdlib>
#include <cstring>

namespace hwid::detect {

namespace {

constexpr double timing_threshold = 3.0;

struct BaselineEntry {
    const char* name;
    double baseline_us;
};

constexpr std::array<BaselineEntry, 10> baselines = {{
    {"disk_serial",      500.0},
    {"bios_uuid",        200.0},
    {"cpu_id",            10.0},
    {"mac_addresses",    800.0},
    {"gpu_info",        1500.0},
    {"monitor_edid",    1200.0},
    {"ram_serials",      200.0},
    {"ntfs_timestamp",   600.0},
    {"install_date",     300.0},
    {"registry_history", 5000.0},
}};

[[nodiscard]] double extract_timing(const std::string& json, const char* field_name) {
    std::string key = "\"";
    key += field_name;
    key += "\"";

    auto pos = json.find(key);
    if (pos == std::string::npos) return -1.0;

    auto timing_key = json.find("\"timing_us\"", pos);
    if (timing_key == std::string::npos) return -1.0;

    auto colon = json.find(':', timing_key + 11);
    if (colon == std::string::npos) return -1.0;

    return std::atof(json.c_str() + colon + 1);
}

} // anonymous namespace

TimingReport analyze_timings(const std::string& json_path) {
    std::ifstream file(json_path);
    if (!file.is_open()) return {{}, 0};

    std::ostringstream ss;
    ss << file.rdbuf();
    std::string json = ss.str();

    TimingReport report;
    report.flags_raised = 0;

    for (const auto& entry : baselines) {
        double measured = extract_timing(json, entry.name);
        if (measured < 0.0) continue;

        double ratio = measured / entry.baseline_us;
        bool flagged = ratio > timing_threshold;

        if (flagged) ++report.flags_raised;

        report.results.push_back({
            entry.name, measured, entry.baseline_us, ratio, flagged
        });
    }

    return report;
}

} // namespace hwid::detect
