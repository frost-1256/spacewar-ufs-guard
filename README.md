# EpiUfsGuard — Boot-Start KMDF Disk LowerFilter for UFS LUN Protection

Clean-room Windows 11 ARM64 Boot-Start (`StartType = 0`, `ErrorControl = 0`, `LoadOrderGroup = PnP Filter`) KMDF 1.33 Disk class LowerFilter (`EpiUfsGuard.sys`) protecting multi-LUN UFS 3.1 storage (e.g. Nothing Phone (1) / SM7325, LUN 0..5).

**Live-verified on Windows 11 ARM64 22H2 and 26H2 (`26300.10253`)** paired with **`v38 RELEASE` UEFI `UfsGuardDxe`** (pre-OS layer) and `spacewar-modem` CoW RMTFS: `protectedLunMask = 0x3E` (UFS LUN 1–5 `IsReadOnly = True`, 0 writes to LUN 1–5).

## Interception Policy

- **Non-UFS disks (USB, VHDX, virtual):** strict zero-allocation `WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET` pass-through. Bus confirmation requires `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageAdapterProperty`) returning `BusType == BusTypeUfs (0x13)`.
- **Confirmed UFS disks with an unresolved LUN (fail-closed hardening, commit `f056994`):** stay on the **fail-closed write-protect path** — all mutating SCSI/SPTI opcodes and `IOCTL_DISK_IS_WRITABLE` are blocked with `STATUS_MEDIA_WRITE_PROTECTED`, preventing any raw write or `UNMAP` from reaching an unidentified UFS LUN (such as LUN 5 EFS).
- **UFS LUN 0 (OS / userdata):**
  - Swallows `UNMAP (0x42)` -> `SRB_STATUS_SUCCESS`, `ScsiStatus = 0`, `STATUS_SUCCESS`, `Information = 0`.
  - Swallows `WRITE_SAME (0x41)` and `WRITE_SAME16 (0x93)` when `UNMAP` bit (`Cdb[1] & 0x08`) is set.
  - Allows all normal reads, writes, flushes, and management commands.
- **UFS LUN 1..7 (boot / XBL / ABL / TZ / modem / EFS):**
  - Blocks mutating opcodes (`WRITE6 0x0A`, `WRITE 0x2A`, `WRITE12 0xAA`, `WRITE16 0x8A`, `WRITE_VERIFY 0x2E`, `WRITE_VERIFY12 0xAE`, `WRITE_VERIFY16 0x8E`, `WRITE_SAME 0x41`, `WRITE_SAME16 0x93`, `UNMAP 0x42`, `FORMAT_UNIT 0x04`, `SANITIZE 0x48`) with `SRB_STATUS_ERROR` (+ `SRB_STATUS_AUTOSENSE_VALID` when sense buffer >= 18 bytes: fixed sense `0x70`, `SenseKey = 0x07`, `ASC = 0x27`, `ASCQ = 0x00`), `ScsiStatus = 0x02`, `STATUS_MEDIA_WRITE_PROTECTED`.
  - Sets Write-Protect (`WP`, `0x80`) in the Mode Parameter Header on `MODE_SENSE (0x1A)` (byte `[2]`) and `MODE_SENSE10 (0x5A)` (byte `[3]`) completions (MDL-safe via `MmGetSystemAddressForMdlSafe`, supporting `SRB_STATUS_SUCCESS` and `SRB_STATUS_DATA_OVERRUN`).
  - Fails `IOCTL_DISK_IS_WRITABLE` with `STATUS_MEDIA_WRITE_PROTECTED`.
- **Both SRB formats:** supports legacy `SCSI_REQUEST_BLOCK` and extended `STORAGE_REQUEST_BLOCK` (`SRB_SIGNATURE = 0x53524258`, `SrbExDataTypeScsiCdb16`, `SrbExDataTypeScsiCdb32`, `SrbExDataTypeScsiCdbVar`) with overflow-checked offset walking.
- **Hot-path safety:** zero floating-point instructions, zero heap allocations, lock-free atomic policy word and counters, parallel queue, non-paged hot path, `EvtDeviceUsageNotification` handling `WdfSpecialFilePaging`, `WdfSpecialFileHibernation`, and `WdfSpecialFileDump`. `WdfFdoInitSetFilter` inherits `DO_POWER_PAGABLE` safely from the next-lower driver in the storage stack rather than forcing it unconditionally.

## Layout

- `src/common/ufs_guard_logic.hxx` — pure, standalone C++17 SRB parsing, decision, sense, MODE_SENSE WP, and string helper logic.
- `src/common/epiufsguard_ioctl.h` — shared kernel/user read-only stats IOCTL contract (`\\.\EpiUfsGuard`, `IOCTL_EPIUFSGUARD_STATS`).
- `src/driver/driver.cxx` — Boot-Start KMDF 1.33 Disk LowerFilter + single ADMIN/SYSTEM control device (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`).
- `src/driver/EpiUfsGuard.inf` — primitive boot-start driver INF (`StartType = 0`, `ErrorControl = 0`, `LoadOrderGroup = PnP Filter`, DIRID `%13%`).
- `src/cli/epiufsguardctl.cpp` — inbox-only (`kernel32.dll`) ARM64 diagnostic CLI.
- `tests/ufs_guard_test.cxx`, `tests/run_tests.cmd` — host x64 unit tests (`/W4 /WX /fsanitize=address`) + CLI smoke checks.
- `build_ufs_guard.cmd` — EWDK ARM64 build, 0-FP audit, inbox import check, `InfVerif`, `Inf2Cat`, and test-signing.
- `scripts/install.ps1`, `scripts/rollback.ps1` — safe install/rollback scripts preserving existing `LowerFilters` (e.g. `EhStorClass`).

## Build & Test

1. Run host x64 unit tests (with EWDK mounted at `H:` or `EWDK` env var set):
   `tests\run_tests.cmd`
2. Build, verify, and test-sign ARM64 driver and CLI:
   `build_ufs_guard.cmd`

## Install & Rollback (on target ARM64 device only)

1. Confirm `testsigning` is `Yes` and ensure you have WinRE/offline registry access.
2. Preview changes without modifying the system:
   `powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -WhatIf`
3. Install (stages the signed primitive package via `pnputil /add-driver /install`, verifies `ImagePath` exists, backs up `LowerFilters`, and appends `EpiUfsGuard` to Disk class `LowerFilters` while preserving `EhStorClass`):
   `powershell -ExecutionPolicy Bypass -File scripts\install.ps1`
4. Reboot, then verify:
   `epiufsguardctl.exe stats`
5. Roll back (removes `EpiUfsGuard` from `LowerFilters` and disables the service):
   `powershell -ExecutionPolicy Bypass -File scripts\rollback.ps1`

### Offline WinRE Recovery

```cmd
reg load HKLM\OFFLINE C:\Windows\System32\config\SYSTEM
reg add "HKLM\OFFLINE\ControlSet001\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}" /v LowerFilters /t REG_MULTI_SZ /d "EhStorClass" /f
reg add "HKLM\OFFLINE\ControlSet001\Services\EpiUfsGuard" /v Start /t REG_DWORD /d 4 /f
reg unload HKLM\OFFLINE
```
