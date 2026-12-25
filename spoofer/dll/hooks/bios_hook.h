#pragma once

#include <Windows.h>

namespace hwid::spoof::hooks {

void install_bios_hook(HMODULE target);
void remove_bios_hook(HMODULE target);

} // namespace hwid::spoof::hooks
