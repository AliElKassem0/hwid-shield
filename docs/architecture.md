# HWID Shield - Architecture

## System Overview

```
+------------------+       +------------------+       +------------------+
|                  |       |                  |       |                  |
|    COLLECTOR     | ----> |   JSON OUTPUT    | ----> |    DETECTOR      |
|  (hwid-collector)|       | (hwid_output.json)|      |  (hwid-detector) |
|                  |       |                  |       |                  |
+------------------+       +------------------+       +------------------+
        ^                                                     |
        |                                                     v
+------------------+                               +------------------+
|                  |                               |                  |
|     SPOOFER      |                               |  VERDICT REPORT  |
|  (hwid-spoofer)  |                               |  CLEAN/SUSPICIOUS|
|  + spoof-dll.dll |                               |  /SPOOFED (0-100)|
|                  |                               |                  |
+------------------+                               +------------------+
```

## Components

### Collector (`collector/`)
Reads 10 hardware identifiers via low-level Windows APIs (no WMI):
1. Disk serial (DeviceIoControl + IOCTL_STORAGE_QUERY_PROPERTY)
2. BIOS UUID (GetSystemFirmwareTable, raw SMBIOS parse)
3. CPU ID (__cpuid intrinsic)
4. MAC addresses (GetAdaptersAddresses, VM OUI filtering)
5. GPU device ID + driver version (SetupAPI)
6. Monitor EDID serial (SetupAPI + EDID blob parse)
7. RAM DIMM serials (SMBIOS Type 17)
8. NTFS volume creation timestamp (FSCTL_GET_NTFS_VOLUME_DATA)
9. Windows install date (registry)
10. Registry hardware history hash (HKLM\SYSTEM\CurrentControlSet\Enum)

Each read is timed with high-resolution timer. Output is printed and serialized to JSON.

### Spoofer (`spoofer/`)
Red-team tool. Process-level only, zero persistent system changes.
- **CLI** (`hwid-spoofer`): creates target suspended, injects DLL, resumes
- **DLL** (`spoof-dll.dll`): IAT hooks WinAPI calls, returns fake values from profiles
- **Config passing**: named shared memory between CLI and DLL
- **Hook modules**: one per API (DeviceIoControl, GetSystemFirmwareTable, GetAdaptersAddresses, SetupDiGetDeviceRegistryPropertyW)

### Detector (`detector/`)
Analyzes collector JSON output:
- **Timing analysis**: compares call latency against baselines, flags >3x deviation
- **Cross-reference**: checks consistency between related identifiers
- **Registry analysis**: scans for spoofing tool artifacts
- **Scoring**: 0-100 scale with verdict (CLEAN <= 25, SUSPICIOUS <= 60, SPOOFED > 60)

## Data Flow

1. **Normal**: Collector -> JSON -> Detector -> CLEAN
2. **Spoofed**: Spoofer injects DLL -> Collector (hooked) -> JSON -> Detector -> SPOOFED
3. **Testing**: Run both paths, compare detection accuracy

## Build Instructions

```
cmake -B build -G "Visual Studio 17 2022"
cmake --build build --config Release
```

Produces:
- `build/collector/Release/hwid-collector.exe`
- `build/spoofer/Release/hwid-spoofer.exe`
- `build/spoofer/Release/spoof-dll.dll`
- `build/detector/Release/hwid-detector.exe`

## Usage

```
# Collect real hardware IDs
hwid-collector.exe

# Spoof and collect (red-team test)
hwid-spoofer.exe --spoof all --target hwid-collector.exe --profile 0

# Analyze output
hwid-detector.exe hwid_output.json
```

## Libraries
- setupapi.lib (SetupAPI device enumeration)
- iphlpapi.lib (network adapter enumeration)
- advapi32.lib (CryptoAPI, registry)
