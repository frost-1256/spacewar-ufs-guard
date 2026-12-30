// SPDX-License-Identifier: MIT
// Shared kernel/user IOCTL diagnostic contract for EpiUfsGuard.sys
// (Boot-Start KMDF 1.33 Disk LowerFilter for UFS LUN protection).
// Compatible with KMDF (<ntddk.h>), Win32 (<windows.h>/<winioctl.h>), and pure C++17 host tests.
#pragma once

#include <stdint.h>

#ifndef CTL_CODE
#define FILE_DEVICE_UNKNOWN 0x00000022U
#define METHOD_BUFFERED     0U
#define FILE_READ_ACCESS    1U
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((uint32_t)(DeviceType) << 16) | ((uint32_t)(Access) << 14) | ((uint32_t)(Function) << 2) | (uint32_t)(Method))
#endif

#define EPIUFSGUARD_DEVICE_NAME   L"\\Device\\EpiUfsGuard"
#define EPIUFSGUARD_DOS_NAME      L"\\DosDevices\\EpiUfsGuard"
#define EPIUFSGUARD_USER_PATH     L"\\\\.\\EpiUfsGuard"
#define EPIUFSGUARD_SDDL          L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

#define EPIUFSGUARD_ABI_VERSION   1U
#define EPIUFSGUARD_MAX_LUNS      8U

// Read-only diagnostic statistics IOCTL (SYSTEM/Admin enforced by control device SDDL).
#define IOCTL_EPIUFSGUARD_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801U, METHOD_BUFFERED, FILE_READ_ACCESS)

// Source used to resolve the LUN number on a confirmed BusTypeUfs disk.
typedef enum _EPIUFSGUARD_LUN_SOURCE {
    EPIUFSGUARD_LUN_SRC_NONE     = 0U,
    EPIUFSGUARD_LUN_SRC_SCSI_GET = 1U,  // IOCTL_SCSI_GET_ADDRESS
    EPIUFSGUARD_LUN_SRC_LOCATION = 2U   // DevicePropertyLocationInformation ("LUN N") fallback
} EPIUFSGUARD_LUN_SOURCE;

// Per-LUN flags in EPIUFSGUARD_LUN_STATS.flags
#define EPIUFSGUARD_LUN_FLAG_PRESENT       0x00000001U
#define EPIUFSGUARD_LUN_FLAG_UFS           0x00000002U
#define EPIUFSGUARD_LUN_FLAG_PROTECTED_RO  0x00000004U
#define EPIUFSGUARD_LUN_FLAG_LUN0_GUARD    0x00000008U
#define EPIUFSGUARD_LUN_FLAG_HWID_UFS_HINT 0x00000010U
#define EPIUFSGUARD_LUN_FLAG_PAGING        0x00000020U
#define EPIUFSGUARD_LUN_FLAG_HIBERNATION   0x00000040U
#define EPIUFSGUARD_LUN_FLAG_DUMP          0x00000080U

#pragma pack(push, 1)

typedef struct _EPIUFSGUARD_LUN_STATS {
    uint32_t lun;
    uint32_t flags;               // EPIUFSGUARD_LUN_FLAG_*
    uint32_t busType;             // STORAGE_BUS_TYPE (0x13 = BusTypeUfs)
    uint32_t lunSource;           // EPIUFSGUARD_LUN_SOURCE
    uint8_t  portNumber;
    uint8_t  pathId;
    uint8_t  targetId;
    uint8_t  reserved;
    uint32_t queryPropStatus;     // NTSTATUS from IOCTL_STORAGE_QUERY_PROPERTY
    uint32_t scsiAddrStatus;      // NTSTATUS from IOCTL_SCSI_GET_ADDRESS
    uint32_t reserved2;
    uint64_t unmapSwallowed;
    uint64_t writeBlocked;
    uint64_t modeSenseWpPatched;
    uint64_t isWritableBlocked;
} EPIUFSGUARD_LUN_STATS;

typedef struct _EPIUFSGUARD_STATS {
    uint32_t abiVersion;          // EPIUFSGUARD_ABI_VERSION
    uint32_t structSize;          // sizeof(EPIUFSGUARD_STATS)
    uint32_t ufsDisksSeen;        // Confirmed BusTypeUfs disks attached (with valid LUN)
    uint32_t nonUfsDisksSeen;     // Non-UFS or unconfirmed disks (strict pass-through)
    uint32_t ufsUnresolvedSeen;   // Confirmed BusTypeUfs disks whose LUN could not be resolved
    uint32_t protectedLunMask;    // Bit N set iff UFS LUN N (1..7) is write-protected
    uint32_t activeFilterCount;   // Currently attached disk filter instances
    uint32_t reserved;
    uint64_t unmapSwallowed;      // Total LUN 0 UNMAP / WRITE_SAME(UNMAP) swallowed
    uint64_t writeBlocked;        // Total LUN 1..7 mutating SRBs blocked
    uint64_t modeSenseWpPatched;  // Total LUN 1..7 MODE_SENSE / MODE_SENSE10 WP bits set
    uint64_t isWritableBlocked;   // Total LUN 1..7 IOCTL_DISK_IS_WRITABLE blocked
    EPIUFSGUARD_LUN_STATS luns[EPIUFSGUARD_MAX_LUNS];
} EPIUFSGUARD_STATS;

#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(EPIUFSGUARD_LUN_STATS) == 64, "EPIUFSGUARD_LUN_STATS ABI size");
static_assert(sizeof(EPIUFSGUARD_STATS) == 64 + (8 * 64), "EPIUFSGUARD_STATS ABI size");
#endif
