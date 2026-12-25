#pragma once

#include "scoring.h"
#include <string>

namespace hwid::detect {

[[nodiscard]] FinalReport run_detection(const std::string& json_path);
void print_report(const std::string& json_path, const FinalReport& report,
                  const TimingReport& timing, const CrossRefReport& xref,
                  const RegistryReport& registry);

} // namespace hwid::detect
