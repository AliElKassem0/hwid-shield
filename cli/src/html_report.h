#pragma once

#include "types.h"
#include <string>
#include <vector>
#include <cstdint>

namespace hwid::cli {

struct IdentifierEntry {
    const char* name;
    const char* key;
    std::string clean_value;
    std::string spoofed_value;
    double clean_us;
    double spoofed_us;
    bool changed;
};

struct TimingEntry {
    std::string name;
    double measured;
    double baseline;
    double ratio;
    bool flagged;
};

struct CrossRefEntry {
    std::string name;
    std::string detail;
    bool flagged;
    int score;
};

struct IntegrityEntry {
    std::string dll_name;
    std::string function_name;
    uint64_t address;
    bool iat_modified;
    bool prologue_patched;
};

struct ModuleEntry {
    std::string description;
    uint64_t address;
    size_t size;
    bool is_hidden;
    bool is_injected;
};

struct ScoreSummary {
    int timing;
    int cross_ref;
    int registry;
    int integrity;
    int modules;
    int total;
    const char* verdict;
};

struct ReportData {
    std::string profile_name;
    std::vector<std::string> spoofed_targets;
    std::string timestamp;
    std::vector<IdentifierEntry> identifiers;
    ScoreSummary clean_score;
    ScoreSummary spoofed_score;
    std::vector<TimingEntry> timing_checks;
    std::vector<CrossRefEntry> cross_ref_checks;
    std::vector<IntegrityEntry> integrity_findings;
    std::vector<ModuleEntry> module_anomalies;
};

[[nodiscard]] std::string generate_html_report(const ReportData& data);

bool write_and_open_report(const std::string& html, const std::string& path);

} // namespace hwid::cli
