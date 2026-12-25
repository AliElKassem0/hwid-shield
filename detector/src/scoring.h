#pragma once

#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"
#include "integrity_scanner.h"
#include "module_scanner.h"

#include <string>

namespace hwid::detect {

enum class Verdict { CLEAN, SUSPICIOUS, SPOOFED };

struct FinalReport {
    int timing_score;
    int cross_ref_score;
    int registry_score;
    int integrity_score;
    int module_score;
    int total_score;
    Verdict verdict;
};

constexpr int score_clean_max = 25;
constexpr int score_suspicious_max = 60;

[[nodiscard]] FinalReport compute_score(
    const TimingReport& timing,
    const CrossRefReport& cross_ref,
    const RegistryReport& registry,
    const IntegrityReport& integrity,
    const ModuleScanReport& modules);

[[nodiscard]] const char* verdict_string(Verdict v);

} // namespace hwid::detect
