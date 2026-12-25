#include "detector.h"
#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"

#include <cstdio>

namespace hwid::detect {

FinalReport run_detection(const std::string& json_path) {
    auto timing = analyze_timings(json_path);
    auto xref = analyze_cross_references(json_path);
    auto registry = analyze_registry();
    return compute_score(timing, xref, registry);
}

void print_report(const std::string& json_path, const FinalReport& report,
                  const TimingReport& timing, const CrossRefReport& xref,
                  const RegistryReport& registry)
{
    std::printf("=== HWID Shield - Detection Report ===\n\n");

    // Timing analysis
    std::printf("[Timing Analysis]\n");
    for (const auto& r : timing.results) {
        std::printf("  %-20s %8.1f us  (baseline: %.1f, ratio: %.1fx) %s\n",
            r.identifier_name.c_str(), r.measured_us, r.baseline_us, r.ratio,
            r.flagged ? "** FLAGGED **" : "OK");
    }
    std::printf("  Timing flags: %d (score: %d)\n\n", timing.flags_raised, report.timing_score);

    // Cross-reference checks
    std::printf("[Cross-Reference Checks]\n");
    for (const auto& r : xref.results) {
        std::printf("  %-24s %s %s\n",
            r.check_name.c_str(), r.detail.c_str(),
            r.flagged ? "** FLAGGED **" : "");
    }
    std::printf("  Cross-ref score: %d\n\n", report.cross_ref_score);

    // Registry analysis
    std::printf("[Registry Analysis]\n");
    if (registry.findings.empty()) {
        std::printf("  No suspicious registry entries found.\n");
    } else {
        for (const auto& f : registry.findings) {
            std::printf("  [%s] %s (+%d)\n",
                f.key_path.c_str(), f.detail.c_str(), f.score_contribution);
        }
    }
    std::printf("  Registry score: %d\n\n", report.registry_score);

    // Final verdict
    std::printf("========================================\n");
    std::printf("  Timing:    %3d / 100\n", report.timing_score);
    std::printf("  Cross-ref: %3d / 100\n", report.cross_ref_score);
    std::printf("  Registry:  %3d / 100\n", report.registry_score);
    std::printf("  TOTAL:     %3d / 100\n", report.total_score);
    std::printf("\n  Verdict: %s\n", verdict_string(report.verdict));
    std::printf("========================================\n");
}

} // namespace hwid::detect
