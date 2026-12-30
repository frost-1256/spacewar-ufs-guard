// SPDX-License-Identifier: MIT
// epiufsguardctl.exe — Tiny inbox-only (kernel32.dll) diagnostic CLI for EpiUfsGuard.sys.
// Queries IOCTL_EPIUFSGUARD_STATS from \\.\EpiUfsGuard (read-only; requires Administrator).
#include <windows.h>
#include <winioctl.h>
#include <ntddstor.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../common/epiufsguard_ioctl.h"

static const char* LunSourceName(uint32_t src) {
    switch (src) {
        case EPIUFSGUARD_LUN_SRC_SCSI_GET: return "SCSI_GET_ADDRESS";
        case EPIUFSGUARD_LUN_SRC_LOCATION: return "LOCATION_FALLBACK";
        default:                           return "NONE";
    }
}

static void PrintFlags(uint32_t flags) {
    int any = 0;
    const struct { uint32_t bit; const char* name; } table[] = {
        { EPIUFSGUARD_LUN_FLAG_PRESENT,       "PRESENT" },
        { EPIUFSGUARD_LUN_FLAG_UFS,           "UFS" },
        { EPIUFSGUARD_LUN_FLAG_LUN0_GUARD,    "LUN0_GUARD" },
        { EPIUFSGUARD_LUN_FLAG_PROTECTED_RO,  "PROTECTED_RO" },
        { EPIUFSGUARD_LUN_FLAG_HWID_UFS_HINT, "HWID_HINT" },
        { EPIUFSGUARD_LUN_FLAG_PAGING,        "PAGING" },
        { EPIUFSGUARD_LUN_FLAG_HIBERNATION,   "HIBER" },
        { EPIUFSGUARD_LUN_FLAG_DUMP,          "DUMP" },
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i) {
        if ((flags & table[i].bit) != 0U) {
            printf("%s%s", any ? "|" : "", table[i].name);
            any = 1;
        }
    }
    if (!any) {
        printf("-");
    }
}

static const char* PreEolName(uint8_t v) {
    switch (v) {
        case 0x00: return "Not defined";
        case 0x01: return "Normal (<80% spare blocks used)";
        case 0x02: return "WARNING (>=80% spare blocks used)";
        case 0x03: return "CRITICAL (spare blocks exhausted / emergency RO)";
        default:   return "Reserved/Unknown";
    }
}

static const char* LifeTimeEstName(uint8_t v) {
    switch (v) {
        case 0x00: return "Not available";
        case 0x01: return "0% - 10% used";
        case 0x02: return "10% - 20% used";
        case 0x03: return "20% - 30% used";
        case 0x04: return "30% - 40% used";
        case 0x05: return "40% - 50% used";
        case 0x06: return "50% - 60% used";
        case 0x07: return "60% - 70% used";
        case 0x08: return "70% - 80% used";
        case 0x09: return "80% - 90% used";
        case 0x0A: return "90% - 100% used";
        case 0x0B: return "EXCEEDED (>100% max life)";
        default:   return "Reserved/Unknown";
    }
}

static const char* LuWpName(uint8_t v) {
    switch (v) {
        case 0x00: return "None (0x00)";
        case 0x01: return "Power-On WP (0x01)";
        case 0x02: return "Permanent WP (0x02)";
        default:   return "Reserved";
    }
}

static BOOL QueryUfsProtocolData(HANDLE hDisk, STORAGE_PROPERTY_ID propId,
                                 STORAGE_PROTOCOL_UFS_DATA_TYPE dataType,
                                 uint32_t idn, uint32_t index,
                                 uint8_t* outData, uint32_t outCap, uint32_t* outLen,
                                 DWORD* outErr) {
    const size_t qOff = FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters);
    const size_t hdrSize = qOff + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    const size_t totalSize = hdrSize + outCap;
    uint8_t stackBuf[512];
    if (totalSize > sizeof(stackBuf)) {
        if (outErr) *outErr = ERROR_INSUFFICIENT_BUFFER;
        return FALSE;
    }
    memset(stackBuf, 0, totalSize);

    auto* q = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(stackBuf);
    q->PropertyId = propId;
    q->QueryType = PropertyStandardQuery;

    auto* psd = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(stackBuf + qOff);
    psd->ProtocolType = ProtocolTypeUfs;
    psd->DataType = static_cast<DWORD>(dataType);
    psd->ProtocolDataRequestValue = idn;
    psd->ProtocolDataRequestSubValue = index;
    psd->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    psd->ProtocolDataLength = outCap;

    DWORD returned = 0;
    BOOL ok = DeviceIoControl(hDisk, IOCTL_STORAGE_QUERY_PROPERTY,
                              stackBuf, static_cast<DWORD>(totalSize),
                              stackBuf, static_cast<DWORD>(totalSize),
                              &returned, nullptr);
    if (!ok) {
        if (outErr) *outErr = GetLastError();
        return FALSE;
    }
    auto* desc = reinterpret_cast<STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(stackBuf);
    if (returned < sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR)) {
        if (outErr) *outErr = ERROR_INVALID_DATA;
        return FALSE;
    }
    const DWORD dataOff = FIELD_OFFSET(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData) +
                          desc->ProtocolSpecificData.ProtocolDataOffset;
    const DWORD dataLen = desc->ProtocolSpecificData.ProtocolDataLength;
    if (dataOff > returned || dataLen > returned - dataOff || dataLen > outCap) {
        if (outErr) *outErr = ERROR_INVALID_DATA;
        return FALSE;
    }
    if (dataLen > 0) memcpy(outData, stackBuf + dataOff, dataLen);
    if (outLen) *outLen = dataLen;
    if (outErr) *outErr = ERROR_SUCCESS;
    return TRUE;
}

static int CmdHealth() {
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "ERROR: Open \\\\.\\PhysicalDrive0 failed (win32=%lu) — run as Administrator\n",
                GetLastError());
        return 1;
    }

    uint8_t buf[128];
    uint32_t len = 0;
    DWORD err = 0;
    STORAGE_PROPERTY_ID usedProp = StorageDeviceProtocolSpecificProperty;
    BOOL ok = QueryUfsProtocolData(h, StorageDeviceProtocolSpecificProperty,
                                   UfsDataTypeQueryDescriptor, 0x09U, 0U, buf, 64U, &len, &err);
    if (!ok) {
        usedProp = StorageAdapterProtocolSpecificProperty;
        ok = QueryUfsProtocolData(h, StorageAdapterProtocolSpecificProperty,
                                  UfsDataTypeQueryDescriptor, 0x09U, 0U, buf, 64U, &len, &err);
    }

    printf("UFS Device Health Descriptor (IDN=0x09):\n");
    if (ok && len >= 5U) {
        const uint8_t preEol = buf[2];
        const uint8_t lifeA = buf[3];
        const uint8_t lifeB = buf[4];
        printf("  bLength            : %u (IDN=0x%02X, returned=%u B, prop=%d)\n",
               buf[0], buf[1], len, static_cast<int>(usedProp));
        printf("  bPreEOLInfo        : 0x%02X — %s\n", preEol, PreEolName(preEol));
        printf("  bDeviceLifeTimeEstA: 0x%02X — %s\n", lifeA, LifeTimeEstName(lifeA));
        printf("  bDeviceLifeTimeEstB: 0x%02X — %s\n", lifeB, LifeTimeEstName(lifeB));
    } else {
        printf("  Query failed (win32=%lu, len=%u)\n", err, len);
    }

    // Query UFS flags per JEDEC / WDK shared/ufs.h:
    //   IDN=0x02: fPermanentWPEn, IDN=0x03: fPowerOnWPEn, IDN=0x04: fBackgroundOpsEn
    printf("\nUFS Flags (WDK shared/ufs.h):\n");
    const struct { uint32_t idn; const char* name; } flags[] = {
        { 0x02U, "fPermanentWPEn  " },
        { 0x03U, "fPowerOnWPEn    " },
        { 0x04U, "fBackgroundOpsEn" },
    };
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        uint8_t fbuf[8] = {};
        uint32_t flen = 0;
        DWORD ferr = 0;
        if (QueryUfsProtocolData(h, usedProp, UfsDataTypeQueryFlag, flags[i].idn, 0U, fbuf, 4U, &flen, &ferr) &&
            flen >= 1U) {
            printf("  %s (IDN=0x%02X): %u\n", flags[i].name, flags[i].idn, fbuf[0]);
        } else {
            printf("  %s (IDN=0x%02X): query err=%lu\n", flags[i].name, flags[i].idn, ferr);
        }
    }

    // Query Unit Descriptors (IDN=0x02) for LUN 0..5 to inspect factory bLUWriteProtect
    printf("\nUFS Unit Descriptors (LUN 0..5 bLUWriteProtect):\n");
    for (uint32_t lun = 0; lun < 6U; ++lun) {
        uint8_t ubuf[64] = {};
        uint32_t ulen = 0;
        DWORD uerr = 0;
        if (QueryUfsProtocolData(h, usedProp, UfsDataTypeQueryDescriptor, 0x02U, lun, ubuf, 45U, &ulen, &uerr) &&
            ulen >= 6U) {
            printf("  LUN %u: bLUEnable=%u bBootLunID=%u bLUWriteProtect=%s\n",
                   lun, ubuf[3], ubuf[4], LuWpName(ubuf[5]));
        } else {
            printf("  LUN %u: query err=%lu (len=%u)\n", lun, uerr, ulen);
        }
    }

    CloseHandle(h);
    return ok ? 0 : 1;
}

static void PrintUsage() {
    printf("Usage: epiufsguardctl.exe [stats|health|--help]\n");
    printf("  stats  : Read statistics from \\\\.\\EpiUfsGuard (requires EpiUfsGuard.sys).\n");
    printf("  health : Query JEDEC UFS Health Descriptor (bPreEOLInfo/LifeTime) & LUN WP flags.\n");
}

int wmain(int argc, wchar_t** argv) {
    if (argc > 2) {
        PrintUsage();
        return 2;
    }
    if (argc == 2) {
        if (_wcsicmp(argv[1], L"--help") == 0 || _wcsicmp(argv[1], L"-h") == 0 || _wcsicmp(argv[1], L"/?") == 0) {
            PrintUsage();
            return 0;
        }
        if (_wcsicmp(argv[1], L"health") == 0) {
            return CmdHealth();
        }
        if (_wcsicmp(argv[1], L"stats") != 0) {
            fprintf(stderr, "ERROR: unknown argument '%ls'\n", argv[1]);
            PrintUsage();
            return 2;
        }
    }

    HANDLE h = CreateFileW(
        EPIUFSGUARD_USER_PATH,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        fprintf(stderr, "ERROR: CreateFileW(%ls) failed (win32=%lu)\n", EPIUFSGUARD_USER_PATH, err);
        return 1;
    }

    EPIUFSGUARD_STATS stats{};
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(
        h,
        IOCTL_EPIUFSGUARD_STATS,
        nullptr,
        0,
        &stats,
        sizeof(stats),
        &returned,
        nullptr);
    const DWORD ioctlErr = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(h);

    if (!ok) {
        fprintf(stderr, "ERROR: IOCTL_EPIUFSGUARD_STATS failed (win32=%lu)\n", ioctlErr);
        return 1;
    }
    if (returned < sizeof(stats) || stats.abiVersion != EPIUFSGUARD_ABI_VERSION) {
        fprintf(stderr, "ERROR: unexpected stats payload (returned=%lu expected=%zu abi=%u)\n",
                returned, sizeof(stats), stats.abiVersion);
        return 1;
    }

    printf("EpiUfsGuard ABI v%u (size=%u)\n", stats.abiVersion, stats.structSize);
    printf("  activeFilters     : %u\n", stats.activeFilterCount);
    printf("  ufsDisksSeen      : %u\n", stats.ufsDisksSeen);
    printf("  ufsUnresolvedSeen : %u\n", stats.ufsUnresolvedSeen);
    printf("  nonUfsDisksSeen   : %u\n", stats.nonUfsDisksSeen);
    printf("  protectedLunMask  : 0x%02X\n", stats.protectedLunMask);
    printf("  unmapSwallowed    : %llu\n", static_cast<unsigned long long>(stats.unmapSwallowed));
    printf("  writeBlocked      : %llu\n", static_cast<unsigned long long>(stats.writeBlocked));
    printf("  modeSenseWpPatched: %llu\n", static_cast<unsigned long long>(stats.modeSenseWpPatched));
    printf("  isWritableBlocked : %llu\n", static_cast<unsigned long long>(stats.isWritableBlocked));

    int anyLun = 0;
    for (uint32_t i = 0; i < EPIUFSGUARD_MAX_LUNS; ++i) {
        const EPIUFSGUARD_LUN_STATS& l = stats.luns[i];
        if ((l.flags & EPIUFSGUARD_LUN_FLAG_PRESENT) == 0U &&
            l.unmapSwallowed == 0U && l.writeBlocked == 0U &&
            l.modeSenseWpPatched == 0U && l.isWritableBlocked == 0U) {
            continue;
        }
        anyLun = 1;
        printf("\n  LUN %u: bus=0x%02X src=%s addr=%u:%u:%u propSt=0x%08X scsiSt=0x%08X flags=",
               l.lun, l.busType, LunSourceName(l.lunSource),
               l.portNumber, l.pathId, l.targetId,
               l.queryPropStatus, l.scsiAddrStatus);
        PrintFlags(l.flags);
        printf("\n    unmapSwallowed=%llu writeBlocked=%llu modeSenseWp=%llu isWritableBlocked=%llu\n",
               static_cast<unsigned long long>(l.unmapSwallowed),
               static_cast<unsigned long long>(l.writeBlocked),
               static_cast<unsigned long long>(l.modeSenseWpPatched),
               static_cast<unsigned long long>(l.isWritableBlocked));
    }
    if (!anyLun) {
        printf("\n  (no UFS LUNs recorded yet)\n");
    }
    return 0;
}
