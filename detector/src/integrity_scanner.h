#pragma once

#include <Windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace hwid::detect {

struct HookFinding {
    std::string dll_name;
    std::string function_name;
    uintptr_t address;
    bool iat_modified;
    bool prologue_patched;
    uint8_t patched_bytes[16];
};

struct IntegrityReport {
    std::vector<HookFinding> findings;
    int iat_hooks_found;
    int inline_hooks_found;
    int total_score;
};

[[nodiscard]] IntegrityReport scan_code_integrity();

} // namespace hwid::detect
