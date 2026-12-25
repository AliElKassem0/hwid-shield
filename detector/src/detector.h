#pragma once

#include "scoring.h"
#include <string>

namespace hwid::detect {

struct DetectionResults {
    TimingReport timing;
    CrossRefReport xref;
    RegistryReport registry;
    IntegrityReport integrity;
    ModuleScanReport modules;
    FinalReport report;
};

[[nodiscard]] DetectionResults run_detection(const std::string& json_path);
void print_report(const DetectionResults& results);

} // namespace hwid::detect
