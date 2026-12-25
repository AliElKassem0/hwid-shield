# Detection Methods

## Tier Model

| Tier | Spoofer Sophistication | Example |
|------|----------------------|---------|
| T1 | Registry/value editor | VolumeID, manual reg edits |
| T2 | User-mode API hooks (IAT) | Our mock spoofer, most public tools |
| T3 | Kernel-mode hooks/filter drivers | Professional spoofers |
| T4 | Firmware-level | BIOS/UEFI modifications |

## Detection Methods

### 1. Timing Analysis
**What it catches**: T2 (IAT hooks add measurable latency)

Hooked API calls pass through an extra function that inspects and modifies the result. This adds latency measurable by high-resolution timer. A call taking >3x its baseline strongly suggests interception.

| Identifier | Baseline (us) | Flagged if > |
|-----------|--------------|-------------|
| disk_serial | 500 | 1500 |
| bios_uuid | 200 | 600 |
| cpu_id | 10 | 30 |
| mac_addresses | 800 | 2400 |
| gpu_info | 1500 | 4500 |

### 2. Cross-Reference: Disk vs NTFS Timestamp
**What it catches**: T1, T2

If the disk serial was spoofed but the NTFS volume creation timestamp wasn't, the combination of a "new" serial with an old volume is inconsistent.

### 3. Cross-Reference: Registry History vs Current Values
**What it catches**: T1, T2

Windows keeps a record of all hardware ever connected in `HKLM\SYSTEM\CurrentControlSet\Enum`. A spoofed current identifier that doesn't match any historical entry is suspicious.

### 4. Cross-Reference: Install Date vs Hardware Pattern
**What it catches**: T1

A very recent Windows install date combined with old hardware timestamps suggests the OS was reinstalled to reset HWID tracking.

### 5. Cross-Reference: GPU Format Validation
**What it catches**: T2

Spoofed GPU hardware IDs may not follow the standard PCI naming convention (`PCI\VEN_XXXX&DEV_XXXX`). Format validation catches poorly constructed fakes.

### 6. Cross-Reference: BIOS UUID Format
**What it catches**: T1, T2

A UUID that doesn't match the standard 8-4-4-4-12 hex format is likely spoofed or corrupted.

### 7. Registry Artifact Scan
**What it catches**: T1

Known spoofing tools leave registry keys behind. Detecting `SOFTWARE\HWID Changer`, `SOFTWARE\VolumeID`, etc. is a strong signal.

### 8. Layer Mismatch (Future)
**What it catches**: T2, T3

Reading the same identifier from two different API levels (e.g., WMI vs DeviceIoControl for disk serial). If a user-mode hook patches one but not the other, the values diverge.

## Detection Coverage Matrix

| Method | T1 | T2 | T3 | T4 |
|--------|----|----|----|----|
| Timing analysis | - | YES | - | - |
| Disk vs NTFS | YES | YES | - | - |
| Registry history | YES | YES | - | - |
| Install date | YES | - | - | - |
| GPU format | - | YES | - | - |
| UUID format | YES | YES | - | - |
| Registry artifacts | YES | - | - | - |
| Layer mismatch* | - | YES | YES | - |

*Planned for future implementation
