#pragma once

#include <Windows.h>

namespace hwid::spoof::hooks {

void install_network_hook(HMODULE target);
void remove_network_hook(HMODULE target);

} // namespace hwid::spoof::hooks
