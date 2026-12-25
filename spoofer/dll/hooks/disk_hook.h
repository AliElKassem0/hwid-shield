#pragma once

#include <Windows.h>

namespace hwid::spoof::hooks {

void install_disk_hook(HMODULE target);
void remove_disk_hook(HMODULE target);

} // namespace hwid::spoof::hooks
