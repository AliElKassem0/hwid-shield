#include "kass.h"

KASS_GLOBALS g_Kass = {0};

DRIVER_UNLOAD KassDriverUnload;

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS       status;
    PDEVICE_OBJECT device  = NULL;
    UNICODE_STRING devName, symName;
    BOOLEAN        symCreated = FALSE;

    RtlZeroMemory(&g_Kass, sizeof(g_Kass));
    ExInitializeFastMutex(&g_Kass.ConfigLock);

    /* Control device — user-mode loader talks to this */
    RtlInitUnicodeString(&devName, KASS_DEVICE_NAME);
    status = IoCreateDevice(DriverObject, 0, &devName,
                            FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(status))
        return status;

    RtlInitUnicodeString(&symName, KASS_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }
    symCreated = TRUE;

    g_Kass.ControlDevice = device;
    g_Kass.SymlinkName   = symName;

    /* Default all major functions to passthrough (for filter devices) */
    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = KassDispatchPassthrough;

    /* Override the ones we actually handle */
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = KassDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = KassDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = KassDispatchIoctl;
    DriverObject->MajorFunction[IRP_MJ_PNP]            = KassDispatchPnp;
    DriverObject->MajorFunction[IRP_MJ_SYSTEM_CONTROL] = KassDispatchWmi;

    DriverObject->DriverUnload = KassDriverUnload;

    /* Stealth measures run immediately */
    KassStealthInit(DriverObject);

    return STATUS_SUCCESS;
}

VOID KassDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    /* Restore anti-detection first */
    KassAntiDetectShutdown(DriverObject);
    KassEfiShutdown();

    if (g_Kass.ActiveFlags & KASS_FLAG_GPU)       KassGpuShutdown();
    if (g_Kass.ActiveFlags & KASS_FLAG_REGISTRY)  KassRegistryShutdown();
    if (g_Kass.ActiveFlags & KASS_FLAG_NETWORK)   { KassNdisShutdown(); KassNetworkShutdown(); }
    if (g_Kass.ActiveFlags & KASS_FLAG_SMBIOS)    { KassFirmwareShutdown(); KassSmbiosShutdown(); }
    if (g_Kass.ActiveFlags & KASS_FLAG_STORAGE)   KassStorageShutdown();

    KassTimingShutdown();
    KassStealthShutdown();
    KassRandomShutdown();

    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, KASS_SYMLINK_NAME);
    IoDeleteSymbolicLink(&sym);

    if (g_Kass.ControlDevice)
        IoDeleteDevice(g_Kass.ControlDevice);
}
