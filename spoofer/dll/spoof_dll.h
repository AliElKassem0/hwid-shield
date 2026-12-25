#pragma once

#include "../src/spoof_profiles.h"
#include <cstdint>

namespace hwid::spoof::dll {

[[nodiscard]] const SpoofProfile& active_profile();
[[nodiscard]] const SpoofConfig& active_config();

void install_all_hooks();
void remove_all_hooks();

} // namespace hwid::spoof::dll
