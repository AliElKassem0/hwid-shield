#pragma once

#include <string>
#include <vector>

namespace hwid::detect {

struct RegistryFinding {
    std::string key_path;
    std::string detail;
    int score_contribution;
    bool flagged;
};

struct RegistryReport {
    std::vector<RegistryFinding> findings;
    int total_score;
};

[[nodiscard]] RegistryReport analyze_registry();

} // namespace hwid::detect
