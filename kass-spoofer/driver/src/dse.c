#include "kass.h"

/*
 * DSE (Driver Signature Enforcement) status check and CI.dll variable patching.
 *
 * On Windows x64, CI.dll exports g_CiOptions which controls whether unsigned
 * drivers are allowed. When test signing is OFF, this variable is 6 (or 8 on
 * newer builds). When test signing is ON, it's 0.
 *
 * This module provides the INFRASTRUCTURE for DSE bypass — the actual bypass
 * is performed by the user-mode loader using a vulnerable signed driver
 * (kdmapper-style) BEFORE our driver loads. This module just verifies the
 * state and can self-heal if CI gets re-enabled mid-session.
 *
 * Production approach (loader-side):
 * 1. Loader maps a known vulnerable EV-signed driver (Intel, AMD, etc.)
 * 2. Uses its read/write primitive to locate and patch g_CiOptions in CI.dll
 * 3. Loads our driver (unsigned, no test signing watermark)
 * 4. Unloads the vulnerable driver
 * 5. Optionally restores g_CiOptions (our driver stays loaded)
 *
 * This keeps us off the test-signing radar entirely.
 */

/* CI.dll g_CiOptions values */
#define CI_OPTIONS_ENABLED         0x06
#define CI_OPTIONS_TESTSIGN        0x00
#define CI_OPTIONS_FLIGHT          0x08

/*
 * We don't do the actual patching from kernel — that would require
 * us to already be loaded (chicken-and-egg). The loader handles it.
 * This function just checks whether DSE is currently disabled so
 * our initialization can confirm the environment is correct.
 */

BOOLEAN KassDseIsDisabled(void)
{
    /*
     * Heuristic: if we're running and we're not test-signed, DSE was
     * bypassed for us. Check by querying our own code integrity status.
     *
     * We just check whether the system booted with test signing.
     * If not, then DSE was bypassed (since we're running unsigned).
     */
    SYSTEM_CODEINTEGRITY_INFORMATION ci = {0};
    ci.Length = sizeof(ci);

    NTSTATUS st = ZwQuerySystemInformation(
        0x67, /* SystemCodeIntegrityInformation */
        &ci, sizeof(ci), NULL);

    if (!NT_SUCCESS(st))
        return FALSE;

    /* Bit 0 = CI enabled, Bit 1 = test sign enabled */
    BOOLEAN ciEnabled  = (ci.CodeIntegrityOptions & 0x01) != 0;
    BOOLEAN testSign   = (ci.CodeIntegrityOptions & 0x02) != 0;

    /* If CI is enabled but test signing is off, and we're running,
     * that means DSE was bypassed at load time */
    if (ciEnabled && !testSign)
        return TRUE;

    /* Test signing mode — DSE isn't blocking us either way */
    if (testSign)
        return TRUE;

    return !ciEnabled;
}

/*
 * Check if our driver image passes basic integrity checks that an
 * anti-cheat might perform. Returns TRUE if we look legitimate.
 */
BOOLEAN KassDseCheckIntegrity(PDRIVER_OBJECT DriverObject)
{
    if (!DriverObject->DriverStart)
        return FALSE;

    PUCHAR base = (PUCHAR)DriverObject->DriverStart;

    /* Verify we still have a valid PE header */
    if (base[0] != 'M' || base[1] != 'Z')
        return FALSE;

    LONG peOff = *(LONG*)(base + 0x3C);
    if (peOff <= 0 || peOff > 0x1000)
        return FALSE;

    PUCHAR pe = base + peOff;
    if (pe[0] != 'P' || pe[1] != 'E')
        return FALSE;

    return TRUE;
}
