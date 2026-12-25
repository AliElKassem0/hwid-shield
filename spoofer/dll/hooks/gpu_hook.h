#pragma once

#include <Windows.h>

namespace hwid::spoof::hooks {

void install_gpu_hook(HMODULE target);
void remove_gpu_hook(HMODULE target);

} // namespace hwid::spoof::hooks
