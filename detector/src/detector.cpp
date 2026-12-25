#include "detector.h"
#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"
#include "integrity_scanner.h"
#include "module_scanner.h"

#include <cstdio>

namespace hwid::detect {

DetectionResults run_detection(const std::string& json_path) {
    DetectionResults results;
    results.timing = analyze_timings(json_path);
    results.xref = analyze_cross_references(json_path);
    results.registry = analyze_registry();
    results.integrity = scan_code_integrity();
    results.modules = scan_modules_and_memory();
    results.report = compute_score(results.timing, results.xref, results.registry,
                                   results.integrity, results.modules);
    return results;
}

void print_report(const DetectionResults& r)
{
    const auto& report = r.report;

    std::printf("=== HWID Shield - Detection Report ===\n\n");

    // Timing analysis
    std::printf("[Timing Analysis]\n");
    for (const auto& t : r.timing.results) {
        std::printf("  %-20s %8.1f us  (baseline: %.1f, ratio: %.1fx) %s\n",
            t.identifier_name.c_str(), t.measured_us, t.baseline_us, t.ratio,
            t.flagged ? "** FLAGGED **" : "OK");
    }
    std::printf("  Timing flags: %d (score: %d)\n\n", r.timing.flags_raised, report.timing_score);

    // Cross-reference checks
    std::printf("[Cross-Reference Checks]\n");
    for (const auto& x : r.xref.results) {
        std::printf("  %-24s %s %s\n",
            x.check_name.c_str(), x.detail.c_str(),
            x.flagged ? "** FLAGGED **" : "");
    }
    std::printf("  Cross-ref score: %d\n\n", report.cross_ref_score);

    // Registry analysis
    std::printf("[Registry Analysis]\n");
    if (r.registry.findings.empty()) {
        std::printf("  No suspicious registry entries found.\n");
    } else {
        for (const auto& f : r.registry.findings) {
            std::printf("  [%s] %s (+%d)\n",
                f.key_path.c_str(), f.detail.c_str(), f.score_contribution);
        }
    }
    std::printf("  Registry score: %d\n\n", report.registry_score);

    // Code integrity
    std::printf("[Code Integrity]\n");
    if (r.integrity.findings.empty()) {
        std::printf("  No IAT or inline hooks detected.\n");
    } else {
        for (const auto& h : r.integrity.findings) {
            std::printf("  %s!%s @ 0x%llX", h.dll_name.c_str(), h.function_name.c_str(),
                static_cast<unsigned long long>(h.address));
            if (h.iat_modified) std::printf(" [IAT HOOKED]");
            if (h.prologue_patched) std::printf(" [INLINE HOOKED]");
            std::printf("\n");
        }
    }
    std::printf("  IAT hooks: %d, Inline hooks: %d (score: %d)\n\n",
        r.integrity.iat_hooks_found, r.integrity.inline_hooks_found, report.integrity_score);

    // Module scan
    std::printf("[Module & Memory Scan]\n");
    if (r.modules.anomalies.empty()) {
        std::printf("  No suspicious modules or memory regions found.\n");
    } else {
        for (const auto& a : r.modules.anomalies) {
            std::printf("  0x%llX (%zu bytes) - %s\n",
                static_cast<unsigned long long>(a.address), a.size,
                a.description.c_str());
        }
    }
    std::printf("  Hidden modules: %d, Injected regions: %d, Suspicious allocs: %d (score: %d)\n\n",
        r.modules.hidden_modules, r.modules.injected_regions,
        r.modules.suspicious_allocations, report.module_score);

    // Final verdict
    std::printf("========================================\n");
    std::printf("  Timing:    %3d\n", report.timing_score);
    std::printf("  Cross-ref: %3d\n", report.cross_ref_score);
    std::printf("  Registry:  %3d\n", report.registry_score);
    std::printf("  Integrity: %3d\n", report.integrity_score);
    std::printf("  Modules:   %3d\n", report.module_score);
    std::printf("  TOTAL:     %3d / 100\n", report.total_score);
    std::printf("\n  Verdict: %s\n", verdict_string(report.verdict));
    std::printf("========================================\n");
}

} // namespace hwid::detect
