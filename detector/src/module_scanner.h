#pragma once

#include <Windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace hwid::detect {

struct ModuleAnomaly {
    std::string description;
    uintptr_t address;
    size_t size;
    bool is_hidden_module;
    bool is_injected_code;
};

struct ModuleScanReport {
    std::vector<ModuleAnomaly> anomalies;
    int hidden_modules;
    int injected_regions;
    int suspicious_allocations;
    int total_score;
};

[[nodiscard]] ModuleScanReport scan_modules_and_memory();

} // namespace hwid::detect
