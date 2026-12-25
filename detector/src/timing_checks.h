#pragma once

#include <string>
#include <vector>

namespace hwid::detect {

struct TimingResult {
    std::string identifier_name;
    double measured_us;
    double baseline_us;
    double ratio;
    bool flagged;
};

struct TimingReport {
    std::vector<TimingResult> results;
    int flags_raised;
};

[[nodiscard]] TimingReport analyze_timings(const std::string& json_path);

} // namespace hwid::detect
