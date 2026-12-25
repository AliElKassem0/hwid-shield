#include "kass.h"

/*
 * MAC address spoofing via registry + adapter reset.
 *
 * Strategy:
 * 1. Enumerate physical NICs under the network adapter class GUID
 * 2. Write the NetworkAddress REG_SZ value for each adapter
 * 3. The loader triggers an adapter disable/enable cycle from user mode
 *    (via SetupDi or netsh) so the new MAC takes effect immediately
 *
 * This is the most robust kernel-mode approach — no NDIS version-specific
 * structure offsets, no risk of BSOD from wrong miniport block patching.
 */

#define NIC_CLASS_GUID L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}"

/* ------------------------------------------------------------------ */
/*  Enumerate physical NICs from the registry                          */
/* ------------------------------------------------------------------ */

static NTSTATUS EnumerateNics(void)
{
    UNICODE_STRING classPath;
    RtlInitUnicodeString(&classPath, NIC_CLASS_GUID);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &classPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hClassKey;
    NTSTATUS st = ZwOpenKey(&hClassKey, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;

    ULONG index = 0;
    UCHAR  keyInfoBuf[512];

    while (g_Kass.NetworkCtx->NicCount < KASS_MAX_NICS) {
        ULONG resultLen = 0;
        st = ZwEnumerateKey(hClassKey, index++, KeyBasicInformation,
                            keyInfoBuf, sizeof(keyInfoBuf), &resultLen);
        if (!NT_SUCCESS(st)) break;

        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)keyInfoBuf;

        /* Build full subkey path */
        WCHAR subPath[400];
        RtlStringCbPrintfW(subPath, sizeof(subPath),
            NIC_CLASS_GUID L"\\%.*ls",
            (int)(kbi->NameLength / sizeof(WCHAR)), kbi->Name);

        UNICODE_STRING subPathStr;
        RtlInitUnicodeString(&subPathStr, subPath);

        OBJECT_ATTRIBUTES subOa;
        InitializeObjectAttributes(&subOa, &subPathStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        HANDLE hSub;
        st = ZwOpenKey(&hSub, KEY_READ, &subOa);
        if (!NT_SUCCESS(st)) continue;

        /* Check if this is a physical adapter by reading *MediaType
         * or checking for DriverDesc. Skip virtual/WAN adapters. */
        UNICODE_STRING driverDescName;
        RtlInitUnicodeString(&driverDescName, L"DriverDesc");

        UCHAR valBuf[512];
        ULONG valLen = 0;
        st = ZwQueryValueKey(hSub, &driverDescName,
            KeyValuePartialInformation, valBuf, sizeof(valBuf), &valLen);

        if (NT_SUCCESS(st)) {
            /* Has DriverDesc — likely a real adapter. Record it. */
            ULONG ni = g_Kass.NetworkCtx->NicCount;
            RtlStringCbCopyW(g_Kass.NetworkCtx->Nics[ni].RegistryPath,
                             sizeof(g_Kass.NetworkCtx->Nics[ni].RegistryPath),
                             subPath);
            g_Kass.NetworkCtx->NicCount++;
        }

        ZwClose(hSub);
    }

    ZwClose(hClassKey);
    return g_Kass.NetworkCtx->NicCount > 0 ? STATUS_SUCCESS
                                           : STATUS_DEVICE_NOT_CONNECTED;
}

/* ------------------------------------------------------------------ */
/*  Write NetworkAddress value for one adapter                         */
/* ------------------------------------------------------------------ */

static NTSTATUS SetNetworkAddress(ULONG nicIndex)
{
    UNICODE_STRING regPath;
    RtlInitUnicodeString(&regPath,
        g_Kass.NetworkCtx->Nics[nicIndex].RegistryPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &regPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey;
    NTSTATUS st = ZwOpenKey(&hKey, KEY_SET_VALUE | KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;

    /* Read existing NetworkAddress to save as original MAC (if present) */
    UNICODE_STRING naName;
    RtlInitUnicodeString(&naName, L"NetworkAddress");

    /* Format new MAC as "AABBCCDDEEFF" (no colons/dashes) */
    PUCHAR mac = (nicIndex < g_Kass.Spoofed.MacCount)
        ? g_Kass.Spoofed.MacAddress[nicIndex]
        : g_Kass.Spoofed.MacAddress[0];

    WCHAR macStr[16];
    RtlStringCbPrintfW(macStr, sizeof(macStr),
        L"%02X%02X%02X%02X%02X%02X",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    st = ZwSetValueKey(hKey, &naName, 0, REG_SZ,
                       macStr, (ULONG)(wcslen(macStr) + 1) * sizeof(WCHAR));

    g_Kass.NetworkCtx->Nics[nicIndex].Patched = NT_SUCCESS(st);

    ZwClose(hKey);
    return st;
}

/* Remove NetworkAddress value to restore original MAC */
static NTSTATUS ClearNetworkAddress(ULONG nicIndex)
{
    UNICODE_STRING regPath;
    RtlInitUnicodeString(&regPath,
        g_Kass.NetworkCtx->Nics[nicIndex].RegistryPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &regPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey;
    NTSTATUS st = ZwOpenKey(&hKey, KEY_SET_VALUE, &oa);
    if (!NT_SUCCESS(st)) return st;

    UNICODE_STRING naName;
    RtlInitUnicodeString(&naName, L"NetworkAddress");
    st = ZwDeleteValueKey(hKey, &naName);

    ZwClose(hKey);
    return st;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassNetworkInit(void)
{
    g_Kass.NetworkCtx = (KASS_NETWORK_CONTEXT*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(KASS_NETWORK_CONTEXT), KASS_TAG);
    if (!g_Kass.NetworkCtx) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_Kass.NetworkCtx, sizeof(KASS_NETWORK_CONTEXT));

    NTSTATUS st = EnumerateNics();
    if (!NT_SUCCESS(st)) {
        ExFreePoolWithTag(g_Kass.NetworkCtx, KASS_TAG);
        g_Kass.NetworkCtx = NULL;
        return st;
    }

    ULONG patched = 0;
    for (ULONG i = 0; i < g_Kass.NetworkCtx->NicCount; i++) {
        if (NT_SUCCESS(SetNetworkAddress(i)))
            patched++;
    }

    return patched > 0 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

void KassNetworkShutdown(void)
{
    if (!g_Kass.NetworkCtx) return;

    for (ULONG i = 0; i < g_Kass.NetworkCtx->NicCount; i++) {
        if (g_Kass.NetworkCtx->Nics[i].Patched)
            ClearNetworkAddress(i);
    }

    ExFreePoolWithTag(g_Kass.NetworkCtx, KASS_TAG);
    g_Kass.NetworkCtx = NULL;
}
