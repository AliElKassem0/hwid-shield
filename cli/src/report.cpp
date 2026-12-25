#include "report.h"

#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"
#include "integrity_scanner.h"
#include "module_scanner.h"
#include "scoring.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <array>

namespace hwid::cli {

namespace {

constexpr int col_label = 20;
constexpr int col_value = 28;

[[nodiscard]] std::string read_file(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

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
    auto q1 = json.find('"', colon + 1);
    if (q1 == std::string::npos) return {};
    auto q2 = json.find('"', q1 + 1);
    if (q2 == std::string::npos) return {};
    return json.substr(q1 + 1, q2 - q1 - 1);
}

[[nodiscard]] std::string truncate(const std::string& s, size_t max_len) {
    if (s.size() <= max_len) return s;
    return s.substr(0, max_len - 3) + "...";
}

void print_separator(int total_width) {
    for (int i = 0; i < total_width; ++i) std::putchar('-');
    std::putchar('\n');
}

struct FieldDef {
    const char* label;
    const char* json_key;
};

constexpr std::array<FieldDef, 10> fields = {{
    {"Disk Serial",    "disk_serial"},
    {"BIOS UUID",      "bios_uuid"},
    {"CPU ID",         "cpu_id"},
    {"MAC Addresses",  "mac_addresses"},
    {"GPU Info",       "gpu_info"},
    {"Monitor EDID",   "monitor_edid"},
    {"RAM Serials",    "ram_serials"},
    {"NTFS Timestamp", "ntfs_timestamp"},
    {"Install Date",   "install_date"},
    {"Reg History",    "registry_history"},
}};

} // anonymous namespace

void print_comparison(const std::string& baseline_path, const std::string& spoofed_path) {
    std::string clean_json = read_file(baseline_path);
    std::string spoof_json = read_file(spoofed_path);

    if (clean_json.empty() || spoof_json.empty()) {
        std::fprintf(stderr, "Failed to read JSON files for comparison\n");
        return;
    }

    constexpr int total_w = col_label + 2 + col_value + 3 + col_value + 3 + 6;

    // === Identifier comparison ===
    std::printf("  BEFORE / AFTER COMPARISON\n");
    print_separator(total_w);
    std::printf("  %-*s | %-*s | %-*s | Diff\n",
        col_label, "Identifier", col_value, "Clean", col_value, "Spoofed");
    print_separator(total_w);

    int spoofed_count = 0;
    int total_checked = 0;

    for (const auto& f : fields) {
        std::string clean_val = extract_value(clean_json, f.json_key);
        std::string spoof_val = extract_value(spoof_json, f.json_key);

        bool differs = (clean_val != spoof_val);
        if (differs) ++spoofed_count;
        ++total_checked;

        std::printf("  %-*s | %-*s | %-*s | %s\n",
            col_label, f.label,
            col_value, truncate(clean_val.empty() ? "(empty)" : clean_val, col_value).c_str(),
            col_value, truncate(spoof_val.empty() ? "(empty)" : spoof_val, col_value).c_str(),
            differs ? " !=" : " ==");
    }

    print_separator(total_w);
    std::printf("  %d / %d identifiers changed\n\n", spoofed_count, total_checked);

    // === Detection analysis ===
    auto timing_clean  = detect::analyze_timings(baseline_path);
    auto timing_spoof  = detect::analyze_timings(spoofed_path);
    auto xref_clean    = detect::analyze_cross_references(baseline_path);
    auto xref_spoof    = detect::analyze_cross_references(spoofed_path);
    auto reg_report    = detect::analyze_registry();
    auto integrity     = detect::scan_code_integrity();
    auto modules       = detect::scan_modules_and_memory();

    auto score_clean   = detect::compute_score(timing_clean, xref_clean, reg_report, integrity, modules);
    auto score_spoof   = detect::compute_score(timing_spoof, xref_spoof, reg_report, integrity, modules);

    std::printf("  DETECTION RESULTS\n");
    print_separator(50);
    std::printf("  %-20s | %-10s | %-10s\n", "Check", "Clean", "Spoofed");
    print_separator(50);
    std::printf("  %-20s | %6d     | %6d\n", "Timing Score",    score_clean.timing_score,    score_spoof.timing_score);
    std::printf("  %-20s | %6d     | %6d\n", "Cross-Ref Score",  score_clean.cross_ref_score, score_spoof.cross_ref_score);
    std::printf("  %-20s | %6d     | %6d\n", "Registry Score",   score_clean.registry_score,  score_spoof.registry_score);
    std::printf("  %-20s | %6d     | %6d\n", "Integrity Score",  score_clean.integrity_score, score_spoof.integrity_score);
    std::printf("  %-20s | %6d     | %6d\n", "Module Score",     score_clean.module_score,    score_spoof.module_score);
    print_separator(50);
    std::printf("  %-20s | %6d     | %6d\n", "TOTAL",            score_clean.total_score,     score_spoof.total_score);
    std::printf("  %-20s | %-10s | %-10s\n", "Verdict",
        detect::verdict_string(score_clean.verdict),
        detect::verdict_string(score_spoof.verdict));
    print_separator(50);

    // === Detection coverage summary ===
    if (spoofed_count > 0) {
        int detected = 0;
        // Count timing flags on the spoofed run
        for (const auto& t : timing_spoof.results) {
            if (t.flagged) ++detected;
        }
        for (const auto& x : xref_spoof.results) {
            if (x.flagged) ++detected;
        }

        std::printf("\n  SUMMARY\n");
        std::printf("  Identifiers spoofed: %d\n", spoofed_count);
        std::printf("  Detection flags:     %d\n", detected);
        std::printf("  Clean verdict:       %s (score %d)\n",
            detect::verdict_string(score_clean.verdict), score_clean.total_score);
        std::printf("  Spoofed verdict:     %s (score %d)\n",
            detect::verdict_string(score_spoof.verdict), score_spoof.total_score);

        if (score_spoof.verdict == detect::Verdict::CLEAN) {
            std::printf("\n  ** WARNING: Spoofing was NOT detected! **\n");
            std::printf("  Consider adding more cross-reference checks.\n");
        } else if (score_spoof.verdict == detect::Verdict::SUSPICIOUS) {
            std::printf("\n  Spoofing raised suspicion but did not reach SPOOFED threshold.\n");
            std::printf("  Review individual check weights.\n");
        } else {
            std::printf("\n  Spoofing successfully detected.\n");
        }
    }
}

} // namespace hwid::cli
