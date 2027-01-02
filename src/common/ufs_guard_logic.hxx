// SPDX-License-Identifier: MIT
// Pure, zero-allocation, integer-only SCSI/SRB interception logic for EpiUfsGuard.sys.
// Compiles identically in ARM64 KMDF 1.33 kernel mode (/kernel) and host x64 C++17 tests (/W4 /WX + ASan).
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace epi {
namespace ufs_guard {

// ============================================================================
// Storage / SCSI constants (verified against WDK 10.0.28000.0 srb.h/scsi.h/ntddstor.h)
// ============================================================================
constexpr uint32_t kBusTypeUfs = 0x13U;  // BusTypeUfs (19)

constexpr uint8_t  kSrbFuncExecuteScsi        = 0x00U;
constexpr uint8_t  kSrbFuncStorageReqBlock    = 0x28U;
constexpr uint32_t kSrbSignature              = 0x53524258U;  // "SRBX"
constexpr uint32_t kSrbExVersion1             = 0x00000001U;
constexpr uint16_t kSrbExHeaderLength         = 8U;   // FIELD_OFFSET(STORAGE_REQUEST_BLOCK, Signature)

constexpr uint32_t kSrbExTypeScsiCdb16        = 0x00000040U;
constexpr uint32_t kSrbExTypeScsiCdb32        = 0x00000041U;
constexpr uint32_t kSrbExTypeScsiCdbVar       = 0x00000042U;
// Payload lengths excluding the 8-byte SRBEX_DATA header (Type + Length), matching WDK srb.h.
constexpr uint32_t kSrbExDataScsiCdb16Length     = 32U;  // SRBEX_DATA_SCSI_CDB16_LENGTH
constexpr uint32_t kSrbExDataScsiCdb32Length     = 48U;  // SRBEX_DATA_SCSI_CDB32_LENGTH
constexpr uint32_t kSrbExDataScsiCdbVarLengthMin = 24U;  // SRBEX_DATA_SCSI_CDB_VAR_LENGTH_MIN

constexpr uint8_t  kSrbStatusSuccess          = 0x01U;
constexpr uint8_t  kSrbStatusError            = 0x04U;
constexpr uint8_t  kSrbStatusDataOverrun      = 0x12U;
constexpr uint8_t  kSrbStatusQueueFrozen      = 0x40U;
constexpr uint8_t  kSrbStatusAutosenseValid   = 0x80U;

constexpr uint32_t kSrbFlagsDataIn            = 0x00000040U;
constexpr uint32_t kSrbFlagsDataOut           = 0x00000080U;
constexpr uint32_t kSrbFlagsUnspecDirection   = (kSrbFlagsDataIn | kSrbFlagsDataOut);

constexpr uint8_t  kScsiStatGood              = 0x00U;
constexpr uint8_t  kScsiStatCheckCondition    = 0x02U;

constexpr uint8_t  kSenseFixedCurrent         = 0x70U;
constexpr uint8_t  kSenseKeyDataProtect       = 0x07U;
constexpr uint8_t  kAscWriteProtect           = 0x27U;
constexpr uint8_t  kAscqNone                  = 0x00U;
constexpr uint32_t kMinFixedSenseBytes        = 18U;

constexpr uint8_t  kModeDspWriteProtect       = 0x80U;
constexpr uint32_t kModeParamHeader6Len       = 4U;
constexpr uint32_t kModeParamHeader6WpOffset  = 2U;
constexpr uint32_t kModeParamHeader10Len      = 8U;
constexpr uint32_t kModeParamHeader10WpOffset = 3U;

// SCSI opcodes
constexpr uint8_t kScsiOpFormatUnit           = 0x04U;
constexpr uint8_t kScsiOpReassignBlocks       = 0x07U;
constexpr uint8_t kScsiOpWrite6               = 0x0AU;
constexpr uint8_t kScsiOpModeSelect6          = 0x15U;
constexpr uint8_t kScsiOpModeSense6           = 0x1AU;
constexpr uint8_t kScsiOpWrite10              = 0x2AU;
constexpr uint8_t kScsiOpWriteVerify10        = 0x2EU;
constexpr uint8_t kScsiOpWriteBuffer          = 0x3BU;
constexpr uint8_t kScsiOpWriteLong10          = 0x3FU;
constexpr uint8_t kScsiOpWriteSame10          = 0x41U;
constexpr uint8_t kScsiOpUnmap                = 0x42U;
constexpr uint8_t kScsiOpSanitize             = 0x48U;
constexpr uint8_t kScsiOpModeSelect10         = 0x55U;
constexpr uint8_t kScsiOpModeSense10          = 0x5AU;
constexpr uint8_t kScsiOpVariableLengthCdb    = 0x7FU;  // fail-closed on protected LUNs
constexpr uint8_t kScsiOpExtendedCopy         = 0x83U;  // EXTENDED COPY / WRITE USING TOKEN
constexpr uint8_t kScsiOpCompareAndWrite      = 0x89U;
constexpr uint8_t kScsiOpWrite16              = 0x8AU;
constexpr uint8_t kScsiOpOrwrite16            = 0x8BU;
constexpr uint8_t kScsiOpWriteVerify16        = 0x8EU;
constexpr uint8_t kScsiOpWriteSame16          = 0x93U;
constexpr uint8_t kScsiOpZoneManagementOut    = 0x94U;
constexpr uint8_t kScsiOpWriteStream16        = 0x9AU;
constexpr uint8_t kScsiOpWriteAtomic16Alt     = 0x9BU;  // WDK names 0x9B READ_DATA_BUFF16; fail-closed per audit
constexpr uint8_t kScsiOpWriteAtomic16        = 0x9CU;
constexpr uint8_t kScsiOpServiceActionOut16   = 0x9FU;  // incl. WRITE LONG (16)
constexpr uint8_t kScsiOpWrite12              = 0xAAU;
constexpr uint8_t kScsiOpWriteVerify12        = 0xAEU;
constexpr uint8_t kScsiOpSecurityProtocolOut  = 0xB5U;

// SPTI DataIn / DataDirection values (verified against ntddscsi.h in driver.cxx)
constexpr uint8_t kScsiIoctlDataOut           = 0U;
constexpr uint8_t kScsiIoctlDataIn            = 1U;
constexpr uint8_t kScsiIoctlDataUnspecified   = 2U;
constexpr uint8_t kScsiIoctlDataBidirectional = 3U;

constexpr uint8_t kWriteSameUnmapBit          = 0x08U;

// NTSTATUS values (stable architectural constants; verified against ntstatus.h in driver.cxx)
constexpr uint32_t kNtStatusSuccess             = 0x00000000U;
constexpr uint32_t kNtStatusBufferOverflow      = 0x80000005U;
constexpr uint32_t kNtStatusDataOverrun         = 0xC000003CU;
constexpr uint32_t kNtStatusMediaWriteProtected = 0xC00000A2U;

// SCSI Pass-Through IOCTLs (verified against ntddscsi.h in driver.cxx)
constexpr uint32_t kIoctlScsiPassThrough         = 0x0004D004U;
constexpr uint32_t kIoctlScsiPassThroughDirect   = 0x0004D014U;
constexpr uint32_t kIoctlScsiPassThroughEx       = 0x0004D044U;
constexpr uint32_t kIoctlScsiPassThroughDirectEx = 0x0004D048U;

constexpr uint8_t  kMaxProtectedLun = 7U;
constexpr uint32_t kMaxSrbExEntries = 32U;

// ============================================================================
// Exact 64-bit ABI mirrors of WDK SRB structs (static_asserted in driver.cxx)
// ============================================================================
static_assert(sizeof(void*) == 8, "EpiUfsGuard targets 64-bit Windows (ARM64/x64)");

struct SrbHeaderWire {
    uint16_t Length;
    uint8_t  Function;
    uint8_t  SrbStatus;
};

struct LegacySrbWire {
    uint16_t Length;
    uint8_t  Function;
    uint8_t  SrbStatus;
    uint8_t  ScsiStatus;
    uint8_t  PathId;
    uint8_t  TargetId;
    uint8_t  Lun;
    uint8_t  QueueTag;
    uint8_t  QueueAction;
    uint8_t  CdbLength;
    uint8_t  SenseInfoBufferLength;
    uint32_t SrbFlags;
    uint32_t DataTransferLength;
    uint32_t TimeOutValue;
    void*    DataBuffer;
    void*    SenseInfoBuffer;
    void*    NextSrb;
    void*    OriginalRequest;
    void*    SrbExtension;
    uint32_t InternalStatus;
    uint32_t Reserved;
    uint8_t  Cdb[16];
};

struct SrbExHeaderWire {
    uint16_t Length;
    uint8_t  Function;
    uint8_t  SrbStatus;
    uint32_t ReservedUlong1;
    uint32_t Signature;
    uint32_t Version;
    uint32_t SrbLength;
    uint32_t SrbFunction;
    uint32_t SrbFlags;
    uint32_t ReservedUlong2;
    uint32_t RequestTag;
    uint16_t RequestPriority;
    uint16_t RequestAttribute;
    uint32_t TimeOutValue;
    uint32_t SystemStatus;
    uint32_t ZeroGuard1;
    uint32_t AddressOffset;
    uint32_t NumSrbExData;
    uint32_t DataTransferLength;
    void*    DataBuffer;
    void*    ZeroGuard2;
    void*    OriginalRequest;
    void*    ClassContext;
    void*    PortContext;
    void*    MiniportContext;
    void*    NextSrb;
    uint32_t SrbExDataOffset[1];
};

struct SrbExDataHeaderWire {
    uint32_t Type;
    uint32_t Length;
};

struct SrbExDataScsiCdb16Wire {
    uint32_t Type;
    uint32_t Length;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoBufferLength;
    uint8_t  CdbLength;
    uint8_t  Reserved;
    uint32_t Reserved1;
    void*    SenseInfoBuffer;
    uint8_t  Cdb[16];
};

struct SrbExDataScsiCdb32Wire {
    uint32_t Type;
    uint32_t Length;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoBufferLength;
    uint8_t  CdbLength;
    uint8_t  Reserved;
    uint32_t Reserved1;
    void*    SenseInfoBuffer;
    uint8_t  Cdb[32];
};

struct SrbExDataScsiCdbVarWire {
    uint32_t Type;
    uint32_t Length;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoBufferLength;
    uint8_t  Reserved[2];
    uint32_t CdbLength;
    uint32_t Reserved1[2];
    void*    SenseInfoBuffer;
    uint8_t  Cdb[1];
};

static_assert(sizeof(LegacySrbWire) == 88, "LegacySrbWire size");
static_assert(offsetof(LegacySrbWire, Cdb) == 72, "LegacySrbWire::Cdb offset");
static_assert(sizeof(SrbExHeaderWire) == 128, "SrbExHeaderWire size");
static_assert(offsetof(SrbExHeaderWire, Signature) == kSrbExHeaderLength, "SrbExHeaderWire::Signature offset");
static_assert(offsetof(SrbExHeaderWire, SrbExDataOffset) == 120, "SrbExHeaderWire::SrbExDataOffset offset");
static_assert(sizeof(SrbExDataHeaderWire) == 8, "SrbExDataHeaderWire size");
static_assert(sizeof(SrbExDataScsiCdb16Wire) == 40, "SrbExDataScsiCdb16Wire size");
static_assert(sizeof(SrbExDataScsiCdb16Wire) - sizeof(SrbExDataHeaderWire) == kSrbExDataScsiCdb16Length, "CDB16 payload len");
static_assert(offsetof(SrbExDataScsiCdb16Wire, Cdb) == 24, "SrbExDataScsiCdb16Wire::Cdb offset");
static_assert(sizeof(SrbExDataScsiCdb32Wire) == 56, "SrbExDataScsiCdb32Wire size");
static_assert(sizeof(SrbExDataScsiCdb32Wire) - sizeof(SrbExDataHeaderWire) == kSrbExDataScsiCdb32Length, "CDB32 payload len");
static_assert(offsetof(SrbExDataScsiCdb32Wire, Cdb) == 24, "SrbExDataScsiCdb32Wire::Cdb offset");
static_assert(offsetof(SrbExDataScsiCdbVarWire, Cdb) == 32, "SrbExDataScsiCdbVarWire::Cdb offset");
static_assert(offsetof(SrbExDataScsiCdbVarWire, Cdb) - sizeof(SrbExDataHeaderWire) == kSrbExDataScsiCdbVarLengthMin, "CDB_VAR min payload len");

// Exact ABI mirrors of WDK SCSI_PASS_THROUGH* structs (64-bit native & 32-bit WOW64).
struct ScsiPassThrough64Wire {
    uint16_t Length;
    uint8_t  ScsiStatus;
    uint8_t  PathId;
    uint8_t  TargetId;
    uint8_t  Lun;
    uint8_t  CdbLength;
    uint8_t  SenseInfoLength;
    uint8_t  DataIn;
    uint32_t DataTransferLength;
    uint32_t TimeOutValue;
    uint64_t DataBufferOffset;
    uint32_t SenseInfoOffset;
    uint8_t  Cdb[16];
};

struct ScsiPassThrough32Wire {
    uint16_t Length;
    uint8_t  ScsiStatus;
    uint8_t  PathId;
    uint8_t  TargetId;
    uint8_t  Lun;
    uint8_t  CdbLength;
    uint8_t  SenseInfoLength;
    uint8_t  DataIn;
    uint32_t DataTransferLength;
    uint32_t TimeOutValue;
    uint32_t DataBufferOffset;
    uint32_t SenseInfoOffset;
    uint8_t  Cdb[16];
};

struct ScsiPassThroughDirect64Wire {
    uint16_t Length;
    uint8_t  ScsiStatus;
    uint8_t  PathId;
    uint8_t  TargetId;
    uint8_t  Lun;
    uint8_t  CdbLength;
    uint8_t  SenseInfoLength;
    uint8_t  DataIn;
    uint32_t DataTransferLength;
    uint32_t TimeOutValue;
    uint64_t DataBuffer;
    uint32_t SenseInfoOffset;
    uint8_t  Cdb[16];
};

struct ScsiPassThroughDirect32Wire {
    uint16_t Length;
    uint8_t  ScsiStatus;
    uint8_t  PathId;
    uint8_t  TargetId;
    uint8_t  Lun;
    uint8_t  CdbLength;
    uint8_t  SenseInfoLength;
    uint8_t  DataIn;
    uint32_t DataTransferLength;
    uint32_t TimeOutValue;
    uint32_t DataBuffer;
    uint32_t SenseInfoOffset;
    uint8_t  Cdb[16];
};

struct ScsiPassThroughEx64Wire {
    uint32_t Version;
    uint32_t Length;
    uint32_t CdbLength;
    uint32_t StorAddressLength;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoLength;
    uint8_t  DataDirection;
    uint8_t  Reserved;
    uint32_t TimeOutValue;
    uint32_t StorAddressOffset;
    uint32_t SenseInfoOffset;
    uint32_t DataOutTransferLength;
    uint32_t DataInTransferLength;
    uint64_t DataOutBufferOffset;
    uint64_t DataInBufferOffset;
    uint8_t  Cdb[1];
};

struct ScsiPassThroughEx32Wire {
    uint32_t Version;
    uint32_t Length;
    uint32_t CdbLength;
    uint32_t StorAddressLength;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoLength;
    uint8_t  DataDirection;
    uint8_t  Reserved;
    uint32_t TimeOutValue;
    uint32_t StorAddressOffset;
    uint32_t SenseInfoOffset;
    uint32_t DataOutTransferLength;
    uint32_t DataInTransferLength;
    uint32_t DataOutBufferOffset;
    uint32_t DataInBufferOffset;
    uint8_t  Cdb[1];
};

struct ScsiPassThroughDirectEx64Wire {
    uint32_t Version;
    uint32_t Length;
    uint32_t CdbLength;
    uint32_t StorAddressLength;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoLength;
    uint8_t  DataDirection;
    uint8_t  Reserved;
    uint32_t TimeOutValue;
    uint32_t StorAddressOffset;
    uint32_t SenseInfoOffset;
    uint32_t DataOutTransferLength;
    uint32_t DataInTransferLength;
    uint64_t DataOutBuffer;
    uint64_t DataInBuffer;
    uint8_t  Cdb[1];
};

struct ScsiPassThroughDirectEx32Wire {
    uint32_t Version;
    uint32_t Length;
    uint32_t CdbLength;
    uint32_t StorAddressLength;
    uint8_t  ScsiStatus;
    uint8_t  SenseInfoLength;
    uint8_t  DataDirection;
    uint8_t  Reserved;
    uint32_t TimeOutValue;
    uint32_t StorAddressOffset;
    uint32_t SenseInfoOffset;
    uint32_t DataOutTransferLength;
    uint32_t DataInTransferLength;
    uint32_t DataOutBuffer;
    uint32_t DataInBuffer;
    uint8_t  Cdb[1];
};

static_assert(sizeof(ScsiPassThrough64Wire) == 56, "SPT64 size");
static_assert(sizeof(ScsiPassThrough32Wire) == 44, "SPT32 size");
static_assert(sizeof(ScsiPassThroughDirect64Wire) == 56, "SPTD64 size");
static_assert(sizeof(ScsiPassThroughDirect32Wire) == 44, "SPTD32 size");
static_assert(offsetof(ScsiPassThroughEx64Wire, Cdb) == 56, "SPTEX64::Cdb offset");
static_assert(offsetof(ScsiPassThroughEx32Wire, Cdb) == 48, "SPTEX32::Cdb offset");
static_assert(offsetof(ScsiPassThroughDirectEx64Wire, Cdb) == 56, "SPTDEX64::Cdb offset");
static_assert(offsetof(ScsiPassThroughDirectEx32Wire, Cdb) == 48, "SPTDEX32::Cdb offset");

// ============================================================================
// Packed 32-bit atomic policy word for lock-free hot-path reads
// ============================================================================
//   bits  0.. 7 : Lun (0..255)
//   bits  8..15 : LunSource (0=None, 1=ScsiGetAddress, 2=LocationFallback)
//   bit      16 : IsUfsConfirmed
//   bit      17 : LunValid
constexpr uint32_t kPolicyFlagUfsConfirmed = (1U << 16);
constexpr uint32_t kPolicyFlagLunValid     = (1U << 17);

inline uint32_t MakePolicyWord(bool isUfsConfirmed, bool lunValid, uint8_t lun, uint8_t lunSource) noexcept {
    uint32_t word = static_cast<uint32_t>(lun) | (static_cast<uint32_t>(lunSource) << 8);
    if (isUfsConfirmed) {
        word |= kPolicyFlagUfsConfirmed;
    }
    if (lunValid) {
        word |= kPolicyFlagLunValid;
    }
    return word;
}

inline bool PolicyIsUfsConfirmed(uint32_t word) noexcept {
    return (word & kPolicyFlagUfsConfirmed) != 0U;
}

inline bool PolicyIsLunValid(uint32_t word) noexcept {
    return (word & kPolicyFlagLunValid) != 0U;
}

inline uint8_t PolicyLun(uint32_t word) noexcept {
    return static_cast<uint8_t>(word & 0xFFU);
}

inline uint8_t PolicyLunSource(uint32_t word) noexcept {
    return static_cast<uint8_t>((word >> 8) & 0xFFU);
}

inline bool PolicyIsUfsUnresolved(uint32_t word) noexcept {
    return PolicyIsUfsConfirmed(word) && !PolicyIsLunValid(word);
}

inline bool PolicyIsLun0Guard(uint32_t word) noexcept {
    return PolicyIsUfsConfirmed(word) && PolicyIsLunValid(word) && (PolicyLun(word) == 0U);
}

inline bool PolicyIsWriteProtected(uint32_t word) noexcept {
    if (!PolicyIsUfsConfirmed(word)) {
        return false;
    }
    // Fail-closed for positively confirmed UFS disks whose LUN could not be resolved
    // (never risk raw writes/UNMAP to an unidentified UFS LUN such as LUN 5 EFS).
    if (!PolicyIsLunValid(word)) {
        return true;
    }
    const uint8_t lun = PolicyLun(word);
    return (lun >= 1U) && (lun <= kMaxProtectedLun);
}

// ============================================================================
// SRB parser / mutator
// ============================================================================
struct ParsedSrb {
    bool     IsExtended;
    uint8_t  SrbStatus;
    uint8_t* SrbStatusPtr;
    uint8_t* ScsiStatusPtr;
    uint32_t* DataTransferLengthPtr;
    uint32_t SrbFlags;
    void*    DataBuffer;
    uint8_t* SenseInfoBuffer;
    uint32_t SenseInfoBufferLength;
    const uint8_t* Cdb;
    uint32_t CdbLength;
};

inline uint8_t MaskBaseSrbStatus(uint8_t status) noexcept {
    return static_cast<uint8_t>(status & ~(kSrbStatusAutosenseValid | kSrbStatusQueueFrozen));
}

// Parses legacy SCSI_REQUEST_BLOCK or extended STORAGE_REQUEST_BLOCK for SRB_FUNCTION_EXECUTE_SCSI.
// Returns true only when all headers, offsets, lengths, and CDB bounds are validated.
inline bool InspectSrb(void* rawSrb, ParsedSrb* out) noexcept {
    if (rawSrb == nullptr || out == nullptr) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    auto* hdr = static_cast<SrbHeaderWire*>(rawSrb);

    if (hdr->Function == kSrbFuncExecuteScsi) {
        if (hdr->Length < sizeof(LegacySrbWire)) {
            return false;
        }
        auto* srb = static_cast<LegacySrbWire*>(rawSrb);
        if (srb->CdbLength == 0U || srb->CdbLength > sizeof(srb->Cdb)) {
            return false;
        }
        out->IsExtended            = false;
        out->SrbStatus             = srb->SrbStatus;
        out->SrbStatusPtr          = &srb->SrbStatus;
        out->ScsiStatusPtr         = &srb->ScsiStatus;
        out->DataTransferLengthPtr = &srb->DataTransferLength;
        out->SrbFlags              = srb->SrbFlags;
        out->DataBuffer            = srb->DataBuffer;
        out->SenseInfoBuffer       = static_cast<uint8_t*>(srb->SenseInfoBuffer);
        out->SenseInfoBufferLength = srb->SenseInfoBufferLength;
        out->Cdb                   = srb->Cdb;
        out->CdbLength             = srb->CdbLength;
        return true;
    }

    if (hdr->Function != kSrbFuncStorageReqBlock) {
        return false;
    }

    // Per WDK srb.h and classpnp/disk.sys, STORAGE_REQUEST_BLOCK.Length is
    // FIELD_OFFSET(STORAGE_REQUEST_BLOCK, Signature) (8 bytes); total size is in SrbLength.
    if (hdr->Length != offsetof(SrbExHeaderWire, Signature)) {
        return false;
    }

    auto* srbEx = static_cast<SrbExHeaderWire*>(rawSrb);
    if (srbEx->Signature != kSrbSignature || srbEx->Version != kSrbExVersion1) {
        return false;
    }
    if (srbEx->SrbFunction != kSrbFuncExecuteScsi) {
        return false;
    }
    const uint32_t offsetsBase = static_cast<uint32_t>(offsetof(SrbExHeaderWire, SrbExDataOffset));
    if (srbEx->SrbLength < offsetsBase) {
        return false;
    }
    if (srbEx->NumSrbExData == 0U || srbEx->NumSrbExData > kMaxSrbExEntries) {
        return false;
    }

    const uint32_t availForOffsets = srbEx->SrbLength - offsetsBase;
    if (srbEx->NumSrbExData > (availForOffsets / sizeof(uint32_t))) {
        return false;
    }

    const uint32_t minDataOffset = offsetsBase + (srbEx->NumSrbExData * static_cast<uint32_t>(sizeof(uint32_t)));
    auto* baseBytes = static_cast<uint8_t*>(rawSrb);

    for (uint32_t i = 0; i < srbEx->NumSrbExData; ++i) {
        const uint32_t off = srbEx->SrbExDataOffset[i];
        if (off == 0U) {
            continue;
        }
        if (off < minDataOffset || off >= srbEx->SrbLength) {
            return false;
        }
        if ((off & 0x7U) != 0U) {
            return false;
        }
        const uint32_t remain = srbEx->SrbLength - off;
        if (remain < sizeof(SrbExDataHeaderWire)) {
            return false;
        }
        // In SRBEX_DATA, Length is the payload size excluding the 8-byte (Type + Length) header.
        const uint32_t payloadRemain = remain - static_cast<uint32_t>(sizeof(SrbExDataHeaderWire));

        auto* exHdr = reinterpret_cast<SrbExDataHeaderWire*>(baseBytes + off);
        if (exHdr->Type == kSrbExTypeScsiCdb16) {
            if (remain < sizeof(SrbExDataScsiCdb16Wire)) {
                return false;
            }
            auto* d = reinterpret_cast<SrbExDataScsiCdb16Wire*>(baseBytes + off);
            if (d->Length < kSrbExDataScsiCdb16Length || d->Length > payloadRemain) {
                return false;
            }
            if (d->CdbLength == 0U || d->CdbLength > sizeof(d->Cdb)) {
                return false;
            }
            out->IsExtended            = true;
            out->SrbStatus             = srbEx->SrbStatus;
            out->SrbStatusPtr          = &srbEx->SrbStatus;
            out->ScsiStatusPtr         = &d->ScsiStatus;
            out->DataTransferLengthPtr = &srbEx->DataTransferLength;
            out->SrbFlags              = srbEx->SrbFlags;
            out->DataBuffer            = srbEx->DataBuffer;
            out->SenseInfoBuffer       = static_cast<uint8_t*>(d->SenseInfoBuffer);
            out->SenseInfoBufferLength = d->SenseInfoBufferLength;
            out->Cdb                   = d->Cdb;
            out->CdbLength             = d->CdbLength;
            return true;
        }

        if (exHdr->Type == kSrbExTypeScsiCdb32) {
            if (remain < sizeof(SrbExDataScsiCdb32Wire)) {
                return false;
            }
            auto* d = reinterpret_cast<SrbExDataScsiCdb32Wire*>(baseBytes + off);
            if (d->Length < kSrbExDataScsiCdb32Length || d->Length > payloadRemain) {
                return false;
            }
            if (d->CdbLength == 0U || d->CdbLength > sizeof(d->Cdb)) {
                return false;
            }
            out->IsExtended            = true;
            out->SrbStatus             = srbEx->SrbStatus;
            out->SrbStatusPtr          = &srbEx->SrbStatus;
            out->ScsiStatusPtr         = &d->ScsiStatus;
            out->DataTransferLengthPtr = &srbEx->DataTransferLength;
            out->SrbFlags              = srbEx->SrbFlags;
            out->DataBuffer            = srbEx->DataBuffer;
            out->SenseInfoBuffer       = static_cast<uint8_t*>(d->SenseInfoBuffer);
            out->SenseInfoBufferLength = d->SenseInfoBufferLength;
            out->Cdb                   = d->Cdb;
            out->CdbLength             = d->CdbLength;
            return true;
        }

        if (exHdr->Type == kSrbExTypeScsiCdbVar) {
            const uint32_t cdbOffset = static_cast<uint32_t>(offsetof(SrbExDataScsiCdbVarWire, Cdb));
            if (remain < cdbOffset) {
                return false;
            }
            auto* d = reinterpret_cast<SrbExDataScsiCdbVarWire*>(baseBytes + off);
            if (d->Length < kSrbExDataScsiCdbVarLengthMin || d->Length > payloadRemain) {
                return false;
            }
            if (d->CdbLength == 0U || d->CdbLength > (remain - cdbOffset) ||
                d->CdbLength > (d->Length - kSrbExDataScsiCdbVarLengthMin)) {
                return false;
            }
            out->IsExtended            = true;
            out->SrbStatus             = srbEx->SrbStatus;
            out->SrbStatusPtr          = &srbEx->SrbStatus;
            out->ScsiStatusPtr         = &d->ScsiStatus;
            out->DataTransferLengthPtr = &srbEx->DataTransferLength;
            out->SrbFlags              = srbEx->SrbFlags;
            out->DataBuffer            = srbEx->DataBuffer;
            out->SenseInfoBuffer       = static_cast<uint8_t*>(d->SenseInfoBuffer);
            out->SenseInfoBufferLength = d->SenseInfoBufferLength;
            out->Cdb                   = d->Cdb;
            out->CdbLength             = d->CdbLength;
            return true;
        }
    }

    return false;
}

// ============================================================================
// Decision logic
// ============================================================================
enum class SrbDecision : uint8_t {
    Allow = 0,
    AllowTrackModeSense6,
    AllowTrackModeSense10,
    SwallowSuccess,
    BlockWriteProtect
};

inline bool IsMutatingScsiOpcode(uint8_t op) noexcept {
    switch (op) {
        case kScsiOpFormatUnit:
        case kScsiOpReassignBlocks:
        case kScsiOpWrite6:
        case kScsiOpModeSelect6:
        case kScsiOpWrite10:
        case kScsiOpWriteVerify10:
        case kScsiOpWriteBuffer:
        case kScsiOpWriteLong10:
        case kScsiOpWriteSame10:
        case kScsiOpUnmap:
        case kScsiOpSanitize:
        case kScsiOpModeSelect10:
        case kScsiOpVariableLengthCdb:
        case kScsiOpExtendedCopy:
        case kScsiOpCompareAndWrite:
        case kScsiOpWrite16:
        case kScsiOpOrwrite16:
        case kScsiOpWriteVerify16:
        case kScsiOpWriteSame16:
        case kScsiOpZoneManagementOut:
        case kScsiOpWriteStream16:
        case kScsiOpWriteAtomic16Alt:
        case kScsiOpWriteAtomic16:
        case kScsiOpServiceActionOut16:
        case kScsiOpWrite12:
        case kScsiOpWriteVerify12:
        case kScsiOpSecurityProtocolOut:
            return true;
        default:
            return false;
    }
}

inline SrbDecision EvaluateScsiCommand(uint32_t policyWord, const uint8_t* cdb, uint32_t cdbLength) noexcept {
    if (!PolicyIsUfsConfirmed(policyWord)) {
        return SrbDecision::Allow;
    }

    if (cdb == nullptr || cdbLength == 0U) {
        return PolicyIsWriteProtected(policyWord) ? SrbDecision::BlockWriteProtect : SrbDecision::Allow;
    }

    const uint8_t op = cdb[0];

    if (PolicyIsLun0Guard(policyWord)) {
        if (op == kScsiOpUnmap) {
            return SrbDecision::SwallowSuccess;
        }
        if ((op == kScsiOpWriteSame10 || op == kScsiOpWriteSame16) &&
            cdbLength >= 2U && (cdb[1] & kWriteSameUnmapBit) != 0U) {
            return SrbDecision::SwallowSuccess;
        }
        return SrbDecision::Allow;
    }

    if (PolicyIsWriteProtected(policyWord)) {
        if (IsMutatingScsiOpcode(op)) {
            return SrbDecision::BlockWriteProtect;
        }
        if (op == kScsiOpModeSense6) {
            return SrbDecision::AllowTrackModeSense6;
        }
        if (op == kScsiOpModeSense10) {
            return SrbDecision::AllowTrackModeSense10;
        }
        return SrbDecision::Allow;
    }

    return SrbDecision::Allow;
}

// Writes fixed-format SCSI sense (0x70): Data Protect (0x07), ASC=0x27, ASCQ=0x00.
inline bool BuildWriteProtectSense(uint8_t* senseBuf, uint32_t senseLen) noexcept {
    if (senseBuf == nullptr || senseLen < kMinFixedSenseBytes) {
        return false;
    }
    memset(senseBuf, 0, kMinFixedSenseBytes);
    senseBuf[0]  = kSenseFixedCurrent;
    senseBuf[2]  = kSenseKeyDataProtect;
    senseBuf[7]  = static_cast<uint8_t>(kMinFixedSenseBytes - 8U);
    senseBuf[12] = kAscWriteProtect;
    senseBuf[13] = kAscqNone;
    return true;
}

inline void ApplySrbAction(const ParsedSrb& srb, SrbDecision decision, uint32_t* outNtStatus) noexcept {
    if (decision == SrbDecision::SwallowSuccess) {
        *srb.SrbStatusPtr          = kSrbStatusSuccess;
        *srb.ScsiStatusPtr         = kScsiStatGood;
        *srb.DataTransferLengthPtr = 0U;
        if (outNtStatus != nullptr) {
            *outNtStatus = kNtStatusSuccess;
        }
        return;
    }

    if (decision == SrbDecision::BlockWriteProtect) {
        uint8_t srbStatus = kSrbStatusError;
        if (BuildWriteProtectSense(srb.SenseInfoBuffer, srb.SenseInfoBufferLength)) {
            srbStatus |= kSrbStatusAutosenseValid;
        }
        *srb.SrbStatusPtr          = srbStatus;
        *srb.ScsiStatusPtr         = kScsiStatCheckCondition;
        *srb.DataTransferLengthPtr = 0U;
        if (outNtStatus != nullptr) {
            *outNtStatus = kNtStatusMediaWriteProtected;
        }
        return;
    }

    if (outNtStatus != nullptr) {
        *outNtStatus = kNtStatusSuccess;
    }
}

inline bool IsModeSensePatchableStatus(uint8_t rawSrbStatus, uint32_t srbFlags) noexcept {
    const uint8_t base = MaskBaseSrbStatus(rawSrbStatus);
    if (base != kSrbStatusSuccess && base != kSrbStatusDataOverrun) {
        return false;
    }
    const uint32_t dir = srbFlags & kSrbFlagsUnspecDirection;
    return (dir == kSrbFlagsDataIn) || (dir == kSrbFlagsUnspecDirection);
}

inline bool PatchModeSenseWp(uint8_t* dataBuf, uint32_t dataLen, bool isModeSense10) noexcept {
    if (dataBuf == nullptr) {
        return false;
    }
    const uint32_t minLen   = isModeSense10 ? kModeParamHeader10Len : kModeParamHeader6Len;
    const uint32_t wpOffset = isModeSense10 ? kModeParamHeader10WpOffset : kModeParamHeader6WpOffset;
    if (dataLen < minLen) {
        return false;
    }
    dataBuf[wpOffset] |= kModeDspWriteProtect;
    return true;
}

// ============================================================================
// SCSI Pass-Through (SPTI / SPTI_EX) CDB extraction & bounds validation
// ============================================================================
struct ParsedSpti {
    const uint8_t* Cdb;
    uint32_t       CdbLength;
    uint8_t*       ScsiStatusPtr;
    uint32_t*      DataTransferLengthPtr;
    uint32_t*      DataOutTransferLengthPtr;
    uint32_t*      DataInTransferLengthPtr;
    uint8_t        DataDirection;
    uint32_t       DataOutLength;
    bool           IsEx;
    size_t         WritebackLen;
};

inline bool IsScsiPassThroughIoctl(uint32_t ioctlCode) noexcept {
    return ioctlCode == kIoctlScsiPassThrough ||
           ioctlCode == kIoctlScsiPassThroughDirect ||
           ioctlCode == kIoctlScsiPassThroughEx ||
           ioctlCode == kIoctlScsiPassThroughDirectEx;
}

template <typename WireT, bool IsDirect>
inline bool InspectLegacySptiT(void* rawBuf, size_t inputLen, size_t outputLen, ParsedSpti* out) noexcept {
    if (inputLen < sizeof(WireT)) {
        return false;
    }
    auto* s = static_cast<WireT*>(rawBuf);
    if (s->Length != sizeof(WireT)) {
        return false;
    }
    if (s->CdbLength == 0U || s->CdbLength > sizeof(s->Cdb)) {
        return false;
    }
    if (s->DataIn > kScsiIoctlDataUnspecified) {
        return false;
    }
    const size_t ioBufLen = (outputLen > inputLen) ? outputLen : inputLen;
    if (s->SenseInfoLength > 0U) {
        if (s->SenseInfoOffset < sizeof(WireT) ||
            s->SenseInfoOffset > ioBufLen ||
            s->SenseInfoLength > (ioBufLen - s->SenseInfoOffset)) {
            return false;
        }
    }
    if constexpr (!IsDirect) {
        if (s->DataTransferLength > 0U) {
            const size_t dataLimit = (s->DataIn == kScsiIoctlDataOut) ? inputLen : ioBufLen;
            if (s->DataBufferOffset < sizeof(WireT) ||
                s->DataBufferOffset > dataLimit ||
                s->DataTransferLength > (dataLimit - s->DataBufferOffset)) {
                return false;
            }
        }
    }
    out->Cdb                   = s->Cdb;
    out->CdbLength             = s->CdbLength;
    out->ScsiStatusPtr         = &s->ScsiStatus;
    out->DataTransferLengthPtr = &s->DataTransferLength;
    out->DataDirection         = s->DataIn;
    out->DataOutLength         = (s->DataIn == kScsiIoctlDataOut || s->DataIn == kScsiIoctlDataUnspecified)
                                     ? s->DataTransferLength
                                     : 0U;
    out->IsEx                  = false;
    out->WritebackLen          = sizeof(WireT);
    return true;
}

template <typename WireT>
inline bool InspectSptiExT(void* rawBuf, size_t inputLen, size_t outputLen, ParsedSpti* out) noexcept {
    const size_t kCdbOffset = offsetof(WireT, Cdb);
    if (inputLen < sizeof(WireT)) {
        return false;
    }
    auto* s = static_cast<WireT*>(rawBuf);
    if (s->Version != 0U) {
        return false;
    }
    if (s->Length != sizeof(WireT)) {
        return false;
    }
    if (s->CdbLength == 0U || s->CdbLength > (inputLen - kCdbOffset)) {
        return false;
    }
    if (s->DataDirection > kScsiIoctlDataBidirectional) {
        return false;
    }
    const size_t cdbEnd = kCdbOffset + s->CdbLength;
    if (s->StorAddressLength == 0U ||
        s->StorAddressOffset < cdbEnd ||
        s->StorAddressOffset > inputLen ||
        s->StorAddressLength > (inputLen - s->StorAddressOffset)) {
        return false;
    }
    const size_t ioBufLen = (outputLen > inputLen) ? outputLen : inputLen;
    if (s->SenseInfoLength > 0U) {
        if (s->SenseInfoOffset < cdbEnd ||
            s->SenseInfoOffset > ioBufLen ||
            s->SenseInfoLength > (ioBufLen - s->SenseInfoOffset)) {
            return false;
        }
    }
    out->Cdb                      = s->Cdb;
    out->CdbLength                = s->CdbLength;
    out->ScsiStatusPtr            = &s->ScsiStatus;
    out->DataOutTransferLengthPtr = &s->DataOutTransferLength;
    out->DataInTransferLengthPtr  = &s->DataInTransferLength;
    out->DataDirection            = s->DataDirection;
    out->DataOutLength            = s->DataOutTransferLength;
    out->IsEx                     = true;
    out->WritebackLen             = sizeof(WireT);
    return true;
}

inline bool InspectSpti(
    uint32_t ioctlCode,
    void* rawBuf,
    size_t inputLen,
    bool is32Bit,
    ParsedSpti* out,
    size_t outputLen = 0U) noexcept
{
    if (rawBuf == nullptr || out == nullptr) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    switch (ioctlCode) {
        case kIoctlScsiPassThrough:
            return is32Bit ? InspectLegacySptiT<ScsiPassThrough32Wire, false>(rawBuf, inputLen, outputLen, out)
                           : InspectLegacySptiT<ScsiPassThrough64Wire, false>(rawBuf, inputLen, outputLen, out);
        case kIoctlScsiPassThroughDirect:
            return is32Bit ? InspectLegacySptiT<ScsiPassThroughDirect32Wire, true>(rawBuf, inputLen, outputLen, out)
                           : InspectLegacySptiT<ScsiPassThroughDirect64Wire, true>(rawBuf, inputLen, outputLen, out);
        case kIoctlScsiPassThroughEx:
            return is32Bit ? InspectSptiExT<ScsiPassThroughEx32Wire>(rawBuf, inputLen, outputLen, out)
                           : InspectSptiExT<ScsiPassThroughEx64Wire>(rawBuf, inputLen, outputLen, out);
        case kIoctlScsiPassThroughDirectEx:
            return is32Bit ? InspectSptiExT<ScsiPassThroughDirectEx32Wire>(rawBuf, inputLen, outputLen, out)
                           : InspectSptiExT<ScsiPassThroughDirectEx64Wire>(rawBuf, inputLen, outputLen, out);
        default:
            return false;
    }
}

inline SrbDecision EvaluateSptiCommand(uint32_t policyWord, const ParsedSpti& spti) noexcept {
    if (!PolicyIsUfsConfirmed(policyWord)) {
        return SrbDecision::Allow;
    }

    if (PolicyIsLun0Guard(policyWord)) {
        return EvaluateScsiCommand(policyWord, spti.Cdb, spti.CdbLength);
    }

    if (PolicyIsWriteProtected(policyWord)) {
        const SrbDecision cdbDecision = EvaluateScsiCommand(policyWord, spti.Cdb, spti.CdbLength);
        if (cdbDecision == SrbDecision::BlockWriteProtect) {
            return SrbDecision::BlockWriteProtect;
        }
        const bool isWriteCapable = spti.IsEx
            ? (spti.DataDirection == kScsiIoctlDataOut ||
               spti.DataDirection == kScsiIoctlDataBidirectional ||
               spti.DataOutLength > 0U ||
               (spti.DataDirection == kScsiIoctlDataUnspecified && spti.DataOutLength > 0U))
            : (spti.DataDirection == kScsiIoctlDataOut ||
               (spti.DataDirection == kScsiIoctlDataUnspecified && spti.DataOutLength > 0U));
        if (isWriteCapable) {
            return SrbDecision::BlockWriteProtect;
        }
        return cdbDecision;
    }

    return SrbDecision::Allow;
}

inline void ApplySptiAction(const ParsedSpti& spti, SrbDecision decision, uint32_t* outNtStatus) noexcept {
    if (decision == SrbDecision::SwallowSuccess) {
        if (spti.ScsiStatusPtr != nullptr) {
            *spti.ScsiStatusPtr = kScsiStatGood;
        }
        if (spti.DataTransferLengthPtr != nullptr) {
            *spti.DataTransferLengthPtr = 0U;
        }
        if (spti.DataOutTransferLengthPtr != nullptr) {
            *spti.DataOutTransferLengthPtr = 0U;
        }
        if (spti.DataInTransferLengthPtr != nullptr) {
            *spti.DataInTransferLengthPtr = 0U;
        }
        if (outNtStatus != nullptr) {
            *outNtStatus = kNtStatusSuccess;
        }
        return;
    }

    if (decision == SrbDecision::BlockWriteProtect) {
        if (spti.ScsiStatusPtr != nullptr) {
            *spti.ScsiStatusPtr = kScsiStatCheckCondition;
        }
        if (spti.DataTransferLengthPtr != nullptr) {
            *spti.DataTransferLengthPtr = 0U;
        }
        if (spti.DataOutTransferLengthPtr != nullptr) {
            *spti.DataOutTransferLengthPtr = 0U;
        }
        if (spti.DataInTransferLengthPtr != nullptr) {
            *spti.DataInTransferLengthPtr = 0U;
        }
        if (outNtStatus != nullptr) {
            *outNtStatus = kNtStatusMediaWriteProtected;
        }
        return;
    }

    if (outNtStatus != nullptr) {
        *outNtStatus = kNtStatusSuccess;
    }
}

// ============================================================================
// Diagnostic & fallback string parsers (pure, bounded, locale-independent)
// ============================================================================
inline bool IsAsciiAlpha(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

inline bool IsAsciiDigit(wchar_t c) noexcept {
    return (c >= L'0' && c <= L'9');
}

inline wchar_t ToAsciiUpper(wchar_t c) noexcept {
    return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - (L'a' - L'A')) : c;
}

// Matches standalone "LUN <decimal 0..255>" (case-insensitive) within bounded buffer.
inline bool ParseLocationLun(const wchar_t* text, size_t maxChars, uint8_t* outLun) noexcept {
    if (text == nullptr || outLun == nullptr || maxChars < 5U) {
        return false;
    }
    for (size_t i = 0; i + 4U <= maxChars; ++i) {
        if (text[i] == L'\0') {
            break;
        }
        if (i > 0U && (IsAsciiAlpha(text[i - 1U]) || IsAsciiDigit(text[i - 1U]) || text[i - 1U] == L'_')) {
            continue;
        }
        if (ToAsciiUpper(text[i]) != L'L' ||
            ToAsciiUpper(text[i + 1U]) != L'U' ||
            ToAsciiUpper(text[i + 2U]) != L'N') {
            continue;
        }
        size_t pos = i + 3U;
        if (pos >= maxChars || (text[pos] != L' ' && text[pos] != L'\t')) {
            continue;
        }
        while (pos < maxChars && (text[pos] == L' ' || text[pos] == L'\t')) {
            ++pos;
        }
        if (pos >= maxChars || !IsAsciiDigit(text[pos])) {
            continue;
        }
        uint32_t value = 0U;
        while (pos < maxChars && IsAsciiDigit(text[pos])) {
            value = (value * 10U) + static_cast<uint32_t>(text[pos] - L'0');
            if (value > 255U) {
                value = 256U;
                break;
            }
            ++pos;
        }
        if (value > 255U) {
            continue;
        }
        if (pos < maxChars) {
            const wchar_t tail = text[pos];
            if (IsAsciiAlpha(tail) || IsAsciiDigit(tail) || tail == L'_') {
                continue;
            }
        }
        *outLun = static_cast<uint8_t>(value);
        return true;
    }
    return false;
}

// Diagnostic check for standalone "UFS" token inside a REG_MULTI_SZ HardwareID buffer.
inline bool HardwareIdMentionsUfs(const wchar_t* multiSz, size_t maxChars) noexcept {
    if (multiSz == nullptr || maxChars < 3U) {
        return false;
    }
    bool prevWasNull = true;
    for (size_t i = 0; i < maxChars; ++i) {
        if (multiSz[i] == L'\0') {
            if (prevWasNull) {
                break;  // double-null terminator
            }
            prevWasNull = true;
            continue;
        }
        prevWasNull = false;
        if (i + 3U <= maxChars &&
            ToAsciiUpper(multiSz[i]) == L'U' &&
            ToAsciiUpper(multiSz[i + 1U]) == L'F' &&
            ToAsciiUpper(multiSz[i + 2U]) == L'S') {
            const bool leftOk = (i == 0U) || (!IsAsciiAlpha(multiSz[i - 1U]) && !IsAsciiDigit(multiSz[i - 1U]));
            const bool rightOk = (i + 3U == maxChars) ||
                                 (!IsAsciiAlpha(multiSz[i + 3U]) && !IsAsciiDigit(multiSz[i + 3U]));
            if (leftOk && rightOk) {
                return true;
            }
        }
    }
    return false;
}

}  // namespace ufs_guard
}  // namespace epi
