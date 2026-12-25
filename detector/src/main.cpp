#include "detector.h"

#include <cstdio>
#include <string>

int main(int argc, char* argv[]) {
    std::string json_path = "hwid_output.json";

    if (argc > 1) {
        json_path = argv[1];
    }

    std::printf("=== HWID Shield - Detector ===\n");
    std::printf("Analyzing: %s\n\n", json_path.c_str());

    auto results = hwid::detect::run_detection(json_path);
    hwid::detect::print_report(results);

    std::printf("\nPress Enter to exit...");
    std::getchar();
    return results.report.verdict == hwid::detect::Verdict::CLEAN ? 0 : 1;
}
