#include "scoring.h"

#include <algorithm>

namespace hwid::detect {

namespace {

constexpr int timing_flag_score = 10;
constexpr int max_total_score = 100;

} // anonymous namespace

FinalReport compute_score(
    const TimingReport& timing,
    const CrossRefReport& cross_ref,
    const RegistryReport& registry,
    const IntegrityReport& integrity,
    const ModuleScanReport& modules)
{
    FinalReport report;

    report.timing_score = timing.flags_raised * timing_flag_score;
    report.cross_ref_score = cross_ref.total_score;
    report.registry_score = registry.total_score;
    report.integrity_score = integrity.total_score;
    report.module_score = modules.total_score;

    report.total_score = (std::min)(
        report.timing_score + report.cross_ref_score + report.registry_score +
        report.integrity_score + report.module_score,
        max_total_score);

    if (report.total_score <= score_clean_max) {
        report.verdict = Verdict::CLEAN;
    } else if (report.total_score <= score_suspicious_max) {
        report.verdict = Verdict::SUSPICIOUS;
    } else {
        report.verdict = Verdict::SPOOFED;
    }

    return report;
}

const char* verdict_string(Verdict v) {
    switch (v) {
        case Verdict::CLEAN:      return "CLEAN";
        case Verdict::SUSPICIOUS: return "SUSPICIOUS";
        case Verdict::SPOOFED:    return "SPOOFED";
    }
    return "UNKNOWN";
}

} // namespace hwid::detect
