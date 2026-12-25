#pragma once

#include <string>
#include <vector>

namespace hwid::detect {

struct CrossRefResult {
    std::string check_name;
    std::string detail;
    int score_contribution;
    bool flagged;
};

struct CrossRefReport {
    std::vector<CrossRefResult> results;
    int total_score;
};

[[nodiscard]] CrossRefReport analyze_cross_references(const std::string& json_path);

} // namespace hwid::detect
