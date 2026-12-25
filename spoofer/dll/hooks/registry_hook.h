#pragma once

#include <Windows.h>

namespace hwid::spoof::hooks {

void install_registry_hook(HMODULE target);
void remove_registry_hook(HMODULE target);

void install_enum_hook(HMODULE target);
void remove_enum_hook(HMODULE target);

} // namespace hwid::spoof::hooks
