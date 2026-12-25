# Test Results

## Test Environment
- OS: Windows 10/11 (version TBD)
- Hardware: (fill in)
- Build: Release x64

## Test Matrix

| Test ID | Tier | What Was Spoofed | Detection Result | Score | Primary Check | Pass/Fail |
|---------|------|-----------------|-----------------|-------|---------------|-----------|
| T001 | - | Nothing (baseline) | CLEAN | 0 | - | |
| T002 | T2 | Disk serial only | | | | |
| T003 | T2 | BIOS UUID only | | | | |
| T004 | T2 | MAC address only | | | | |
| T005 | T2 | GPU device ID only | | | | |
| T006 | T2 | All identifiers | | | | |
| T007 | T2 | Disk + MAC | | | | |
| T008 | T2 | All, profile 0 | | | | |
| T009 | T2 | All, profile 1 | | | | |
| T010 | T2 | All, profile 2 | | | | |

## Expected Outcomes
- T001: Score 0, CLEAN verdict (validates no false positives)
- T002-T005: Score > 25, at least SUSPICIOUS
- T006-T010: Score > 60, SPOOFED verdict

## Notes
- Fill in results after running each test on target hardware
- Record any false positives or missed detections
- Timing baselines may need calibration per machine
