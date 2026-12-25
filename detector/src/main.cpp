#include "detector.h"
#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"
#include "scoring.h"

#include <cstdio>
#include <string>

int main(int argc, char* argv[]) {
    std::string json_path = "hwid_output.json";

    if (argc > 1) {
        json_path = argv[1];
    }

    std::printf("=== HWID Shield - Detector ===\n");
    std::printf("Analyzing: %s\n\n", json_path.c_str());

    auto timing = hwid::detect::analyze_timings(json_path);
    auto xref = hwid::detect::analyze_cross_references(json_path);
    auto registry = hwid::detect::analyze_registry();
    auto report = hwid::detect::compute_score(timing, xref, registry);

    hwid::detect::print_report(json_path, report, timing, xref, registry);

    std::printf("\nPress Enter to exit...");
    std::getchar();
    return report.verdict == hwid::detect::Verdict::CLEAN ? 0 : 1;
}
