#include "network_hook.h"
#include "../spoof_dll.h"
#include "../../src/hooking.h"

#include <Windows.h>
#include <iphlpapi.h>
#include <cstring>

namespace hwid::spoof::hooks {

using GetAdaptersAddressesFn = ULONG(WINAPI*)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);

static InlineHookEntry s_entry{};

static ULONG WINAPI hooked_GetAdaptersAddresses(
    ULONG Family, ULONG Flags, PVOID Reserved,
    PIP_ADAPTER_ADDRESSES AdapterAddresses, PULONG SizePointer)
{
    auto original = reinterpret_cast<GetAdaptersAddressesFn>(s_entry.trampoline);
    ULONG result = original(Family, Flags, Reserved, AdapterAddresses, SizePointer);

    if (result != NO_ERROR || !AdapterAddresses) return result;

    constexpr DWORD mac_length = 6;
    const auto& profile = dll::active_profile();

    for (auto* a = AdapterAddresses; a != nullptr; a = a->Next) {
        if (a->PhysicalAddressLength != mac_length) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->IfType == IF_TYPE_TUNNEL) continue;

        std::memcpy(a->PhysicalAddress, profile.mac_address.data(), mac_length);
    }

    return result;
}

void install_network_hook(HMODULE) {
    s_entry.target_address = resolve_api("iphlpapi.dll", "GetAdaptersAddresses");
    s_entry.hook_function = reinterpret_cast<void*>(&hooked_GetAdaptersAddresses);
    install_inline_hook(s_entry);
}

void remove_network_hook(HMODULE) {
    remove_inline_hook(s_entry);
}

} // namespace hwid::spoof::hooks
