# EpiUfsGuard (`spacewar-ufs-guard`)

Clean-room Windows 11 ARM64 Boot-Start (`StartType = 0`, `ErrorControl = 0`, `LoadOrderGroup = PnP Filter`) KMDF 1.33 Disk class `LowerFilter` (`EpiUfsGuard.sys`) protecting multi-LUN UFS 3.1 storage on the Nothing Phone (1) (`spacewar` / SM7325, LUN 0..5).

Verified on Windows 11 ARM64 22H2 and 26H2 (`26300.10253`) alongside UEFI `UfsGuardDxe` and `spacewar-modem` Copy-on-Write RMTFS (`protectedLunMask = 0x3E`, UFS LUN 1–5 read-only with 0 writes).

## Interception Policy

- **Non-UFS disks (USB, VHDX, virtual):** Zero-allocation `WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET` pass-through when `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageAdapterProperty`) is not `BusTypeUfs (0x13)`.
- **UFS disks with unresolved LUN (fail-closed):** Remain on the write-protect path — all mutating SCSI/SPTI commands and `IOCTL_DISK_IS_WRITABLE` fail with `STATUS_MEDIA_WRITE_PROTECTED`, preventing writes or `UNMAP` to unidentified LUNs.
- **UFS LUN 0 (OS / userdata):** Swallows `UNMAP (0x42)` and `WRITE_SAME` / `WRITE_SAME16` with `UNMAP` (`Cdb[1] & 0x08`) as `STATUS_SUCCESS`; passes all normal reads, writes, and flushes through.
- **UFS LUN 1..7 (boot / XBL / ABL / TZ / modem / EFS):**
  - Blocks all mutating opcodes (`WRITE6/10/12/16`, `WRITE_VERIFY10/12/16`, `WRITE_SAME10/16`, `UNMAP`, `FORMAT_UNIT`, `SANITIZE`) with Write-Protected fixed sense (`0x70`, `SenseKey = 0x07`, `ASC = 0x27`) and `STATUS_MEDIA_WRITE_PROTECTED`.
  - Sets `WP (0x80)` in `MODE_SENSE (0x1A)` and `MODE_SENSE10 (0x5A)` completion headers (MDL-safe) and fails `IOCTL_DISK_IS_WRITABLE` with `STATUS_MEDIA_WRITE_PROTECTED`.
- **SRB & hot-path safety:** Validates both legacy `SCSI_REQUEST_BLOCK` and extended `STORAGE_REQUEST_BLOCK` (`SrbExDataTypeScsiCdb16/32/Var`) in a non-paged, lock-free, zero-allocation, zero-FP hot path. Handles paging/hibernation/crashdump notifications and inherits `DO_POWER_PAGABLE` from the lower storage stack.

## Layout

- `src/common/ufs_guard_logic.hxx`, `epiufsguard_ioctl.h` — Standalone C++17 SRB policy engine and `\\.\EpiUfsGuard` stats IOCTL contract.
- `src/driver/driver.cxx`, `EpiUfsGuard.inf` — Boot-Start KMDF 1.33 Disk `LowerFilter` (`DIRID %13%`, `SY`/`BA` control device SDDL).
- `src/cli/epiufsguardctl.cpp` — Inbox-only (`kernel32.dll`) ARM64 stats CLI.
- `tests/` — x64 ASan unit tests (`tests\run_tests.cmd`) and CLI smoke tests.
- `scripts/install.ps1`, `scripts/rollback.ps1` — Safe install and rollback scripts preserving existing Disk `LowerFilters` (e.g. `EhStorClass`).

## Build & Test

Requires EWDK (`10.0.28000.0`, default `H:` or `EWDK` env var):

```cmd
tests\run_tests.cmd
build_ufs_guard.cmd
```

## Install & Rollback (Target ARM64 Device)

1. Confirm `testsigning` is enabled and keep WinRE / offline registry recovery access available.
2. Dry-run installation: `powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -WhatIf`
3. Stage driver and append `EpiUfsGuard` to Disk `LowerFilters`: `powershell -ExecutionPolicy Bypass -File scripts\install.ps1`
4. Reboot and verify: `epiufsguardctl.exe stats`
5. Roll back if needed: `powershell -ExecutionPolicy Bypass -File scripts\rollback.ps1`

### Offline WinRE Recovery

```cmd
reg load HKLM\OFFLINE C:\Windows\System32\config\SYSTEM
reg add "HKLM\OFFLINE\ControlSet001\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}" /v LowerFilters /t REG_MULTI_SZ /d "EhStorClass" /f
reg add "HKLM\OFFLINE\ControlSet001\Services\EpiUfsGuard" /v Start /t REG_DWORD /d 4 /f
reg unload HKLM\OFFLINE
```

## License

MIT — see [LICENSE](LICENSE).
