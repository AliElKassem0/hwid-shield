#pragma once

#include <string>
#include <cstdint>
#include <vector>

namespace hwid::cli {

struct TestConfig {
    bool spoof_disk = false;
    bool spoof_bios = false;
    bool spoof_mac = false;
    bool spoof_gpu = false;
    bool spoof_monitor = false;
    bool spoof_ram = false;
    bool spoof_ntfs = false;
    bool spoof_install = false;
    bool spoof_registry = false;
    uint32_t profile = 0;
};

struct TestResult {
    std::string baseline_json_path;
    std::string spoofed_json_path;
    bool spoof_succeeded;
};

[[nodiscard]] TestResult run_test(const TestConfig& config);

} // namespace hwid::cli
