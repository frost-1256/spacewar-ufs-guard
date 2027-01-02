// SPDX-License-Identifier: MIT
// Host x64 unit tests for src/common/ufs_guard_logic.hxx and src/common/epiufsguard_ioctl.h.
// Built and executed with /W4 /WX /fsanitize=address /std:c++17.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#include "../src/common/epiufsguard_ioctl.h"
#include "../src/common/ufs_guard_logic.hxx"

using namespace epi::ufs_guard;

namespace {

int g_Checks = 0;
int g_Failures = 0;

#define CHECK(expr) do { \
    ++g_Checks; \
    if (!(expr)) { \
        ++g_Failures; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr); \
    } \
} while (0)

constexpr uint8_t kMutatingOpcodes[] = {
    kScsiOpFormatUnit,
    kScsiOpReassignBlocks,
    kScsiOpWrite6,
    kScsiOpModeSelect6,
    kScsiOpWrite10,
    kScsiOpWriteVerify10,
    kScsiOpWriteBuffer,
    kScsiOpWriteLong10,
    kScsiOpWriteSame10,
    kScsiOpUnmap,
    kScsiOpSanitize,
    kScsiOpModeSelect10,
    kScsiOpVariableLengthCdb,
    kScsiOpExtendedCopy,
    kScsiOpCompareAndWrite,
    kScsiOpWrite16,
    kScsiOpOrwrite16,
    kScsiOpWriteVerify16,
    kScsiOpWriteSame16,
    kScsiOpZoneManagementOut,
    kScsiOpWriteStream16,
    kScsiOpWriteAtomic16Alt,
    kScsiOpWriteAtomic16,
    kScsiOpServiceActionOut16,
    kScsiOpWrite12,
    kScsiOpWriteVerify12,
    kScsiOpSecurityProtocolOut,
};

constexpr uint8_t kBenignOpcodes[] = {
    0x00U, // TEST UNIT READY
    0x03U, // REQUEST SENSE
    0x08U, // READ6
    0x12U, // INQUIRY
    0x1BU, // START STOP UNIT
    0x25U, // READ CAPACITY10
    0x28U, // READ10
    0x2FU, // VERIFY10
    0x35U, // SYNCHRONIZE CACHE10
    0x88U, // READ16
    0x91U, // SYNCHRONIZE CACHE16
    0x9EU, // SERVICE ACTION IN16 (READ CAPACITY16)
    0xA0U, // REPORT LUNS
    0xA8U, // READ12
};

LegacySrbWire MakeLegacySrb(const uint8_t* cdb, uint8_t cdbLen, uint8_t* senseBuf, uint8_t senseLen,
                            uint32_t xferLen = 512U, uint32_t flags = kSrbFlagsDataOut) {
    LegacySrbWire srb{};
    srb.Length                = sizeof(LegacySrbWire);
    srb.Function              = kSrbFuncExecuteScsi;
    srb.SrbStatus             = 0U;
    srb.ScsiStatus            = 0U;
    srb.CdbLength             = cdbLen;
    srb.SenseInfoBufferLength = senseLen;
    srb.SrbFlags              = flags;
    srb.DataTransferLength    = xferLen;
    srb.SenseInfoBuffer       = senseBuf;
    if (cdb != nullptr && cdbLen > 0U && cdbLen <= sizeof(srb.Cdb)) {
        memcpy(srb.Cdb, cdb, cdbLen);
    }
    return srb;
}

std::vector<uint8_t> MakeSrbExCdb16(const uint8_t* cdb, uint8_t cdbLen, uint8_t* senseBuf, uint8_t senseLen,
                                    bool prependOtherEntry = false, uint32_t xferLen = 4096U,
                                    uint32_t flags = kSrbFlagsDataOut) {
    const uint32_t numEntries = prependOtherEntry ? 2U : 1U;
    const uint32_t headerSize = 128U;  // offsetof(SrbExDataOffset)=120 + up to 2*4=8 bytes
    const uint32_t otherSize  = prependOtherEntry ? 16U : 0U;
    const uint32_t cdbOff     = headerSize + otherSize;
    const uint32_t totalSize  = cdbOff + static_cast<uint32_t>(sizeof(SrbExDataScsiCdb16Wire));

    std::vector<uint8_t> buf(totalSize, 0U);
    auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
    // Real Windows STORAGE_REQUEST_BLOCK sets Length = FIELD_OFFSET(STORAGE_REQUEST_BLOCK, Signature) = 8.
    hdr->Length             = kSrbExHeaderLength;
    hdr->Function           = kSrbFuncStorageReqBlock;
    hdr->Signature          = kSrbSignature;
    hdr->Version            = kSrbExVersion1;
    hdr->SrbLength          = totalSize;
    hdr->SrbFunction        = kSrbFuncExecuteScsi;
    hdr->SrbFlags           = flags;
    hdr->NumSrbExData       = numEntries;
    hdr->DataTransferLength = xferLen;

    if (prependOtherEntry) {
        hdr->SrbExDataOffset[0] = headerSize;
        auto* other = reinterpret_cast<SrbExDataHeaderWire*>(buf.data() + headerSize);
        other->Type   = 0x00000001U;  // SrbExDataTypeBidirectional / unknown entry
        other->Length = 8U;
        hdr->SrbExDataOffset[1] = cdbOff;
    } else {
        hdr->SrbExDataOffset[0] = cdbOff;
    }

    auto* d = reinterpret_cast<SrbExDataScsiCdb16Wire*>(buf.data() + cdbOff);
    d->Type                  = kSrbExTypeScsiCdb16;
    d->Length                = kSrbExDataScsiCdb16Length;
    d->CdbLength             = cdbLen;
    d->SenseInfoBuffer       = senseBuf;
    d->SenseInfoBufferLength = senseLen;
    if (cdb != nullptr && cdbLen > 0U && cdbLen <= sizeof(d->Cdb)) {
        memcpy(d->Cdb, cdb, cdbLen);
    }
    return buf;
}

std::vector<uint8_t> MakeSrbExCdb32(const uint8_t* cdb, uint8_t cdbLen, uint8_t* senseBuf, uint8_t senseLen) {
    const uint32_t cdbOff    = 128U;
    const uint32_t totalSize = cdbOff + static_cast<uint32_t>(sizeof(SrbExDataScsiCdb32Wire));
    std::vector<uint8_t> buf(totalSize, 0U);

    auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
    hdr->Length             = kSrbExHeaderLength;
    hdr->Function           = kSrbFuncStorageReqBlock;
    hdr->Signature          = kSrbSignature;
    hdr->Version            = kSrbExVersion1;
    hdr->SrbLength          = totalSize;
    hdr->SrbFunction        = kSrbFuncExecuteScsi;
    hdr->SrbFlags           = kSrbFlagsDataOut;
    hdr->NumSrbExData       = 1U;
    hdr->DataTransferLength = 1024U;
    hdr->SrbExDataOffset[0] = cdbOff;

    auto* d = reinterpret_cast<SrbExDataScsiCdb32Wire*>(buf.data() + cdbOff);
    d->Type                  = kSrbExTypeScsiCdb32;
    d->Length                = kSrbExDataScsiCdb32Length;
    d->CdbLength             = cdbLen;
    d->SenseInfoBuffer       = senseBuf;
    d->SenseInfoBufferLength = senseLen;
    memcpy(d->Cdb, cdb, cdbLen);
    return buf;
}

std::vector<uint8_t> MakeSrbExCdbVar(const uint8_t* cdb, uint32_t cdbLen, uint8_t* senseBuf, uint8_t senseLen) {
    const uint32_t cdbOff    = 128U;
    const uint32_t cdbInEx   = static_cast<uint32_t>(offsetof(SrbExDataScsiCdbVarWire, Cdb));
    const uint32_t exTotal   = (cdbInEx + cdbLen + 7U) & ~7U;
    const uint32_t totalSize = cdbOff + exTotal;
    std::vector<uint8_t> buf(totalSize, 0U);

    auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
    hdr->Length             = kSrbExHeaderLength;
    hdr->Function           = kSrbFuncStorageReqBlock;
    hdr->Signature          = kSrbSignature;
    hdr->Version            = kSrbExVersion1;
    hdr->SrbLength          = totalSize;
    hdr->SrbFunction        = kSrbFuncExecuteScsi;
    hdr->SrbFlags           = kSrbFlagsDataOut;
    hdr->NumSrbExData       = 1U;
    hdr->DataTransferLength = 2048U;
    hdr->SrbExDataOffset[0] = cdbOff;

    auto* d = reinterpret_cast<SrbExDataScsiCdbVarWire*>(buf.data() + cdbOff);
    d->Type                  = kSrbExTypeScsiCdbVar;
    d->Length                = exTotal - static_cast<uint32_t>(sizeof(SrbExDataHeaderWire));
    d->CdbLength             = cdbLen;
    d->SenseInfoBuffer       = senseBuf;
    d->SenseInfoBufferLength = senseLen;
    memcpy(d->Cdb, cdb, cdbLen);
    return buf;
}

void TestPolicyWords() {
    const uint32_t nonUfs = MakePolicyWord(false, true, 1U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
    CHECK(!PolicyIsUfsConfirmed(nonUfs));
    CHECK(!PolicyIsLun0Guard(nonUfs));
    CHECK(!PolicyIsWriteProtected(nonUfs));

    const uint32_t ufsNoLun = MakePolicyWord(true, false, 3U, EPIUFSGUARD_LUN_SRC_NONE);
    CHECK(PolicyIsUfsConfirmed(ufsNoLun));
    CHECK(!PolicyIsLunValid(ufsNoLun));
    CHECK(PolicyIsUfsUnresolved(ufsNoLun));
    CHECK(!PolicyIsLun0Guard(ufsNoLun));
    CHECK(PolicyIsWriteProtected(ufsNoLun));

    // Unresolved UFS LUN must fail-closed on mutating & empty CDBs while still allowing reads/INQUIRY
    for (uint8_t op : kMutatingOpcodes) {
        const uint8_t cdb[16] = { op, 0x00U };
        CHECK(EvaluateScsiCommand(ufsNoLun, cdb, 16U) == SrbDecision::BlockWriteProtect);
    }
    CHECK(EvaluateScsiCommand(ufsNoLun, nullptr, 0U) == SrbDecision::BlockWriteProtect);
    for (uint8_t op : kBenignOpcodes) {
        const uint8_t cdb[16] = { op };
        CHECK(EvaluateScsiCommand(ufsNoLun, cdb, 16U) == SrbDecision::Allow);
    }
    {
        const uint8_t ms6[6] = { kScsiOpModeSense6 };
        const uint8_t ms10[10] = { kScsiOpModeSense10 };
        CHECK(EvaluateScsiCommand(ufsNoLun, ms6, 6U) == SrbDecision::AllowTrackModeSense6);
        CHECK(EvaluateScsiCommand(ufsNoLun, ms10, 10U) == SrbDecision::AllowTrackModeSense10);

        ScsiPassThroughDirect64Wire sptd{};
        sptd.Length = sizeof(sptd);
        sptd.CdbLength = 10U;
        sptd.DataIn = kScsiIoctlDataOut;
        sptd.DataTransferLength = 512U;
        sptd.Cdb[0] = kScsiOpWrite10;
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThroughDirect, &sptd, sizeof(sptd), false, &p));
        CHECK(EvaluateSptiCommand(ufsNoLun, p) == SrbDecision::BlockWriteProtect);
        CHECK(EvaluateSptiCommand(nonUfs, p) == SrbDecision::Allow);
    }

    const uint32_t lun0 = MakePolicyWord(true, true, 0U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
    CHECK(PolicyIsLun0Guard(lun0));
    CHECK(!PolicyIsWriteProtected(lun0));
    CHECK(PolicyLun(lun0) == 0U);
    CHECK(PolicyLunSource(lun0) == EPIUFSGUARD_LUN_SRC_SCSI_GET);

    for (uint8_t lun = 1U; lun <= 7U; ++lun) {
        const uint32_t p = MakePolicyWord(true, true, lun, EPIUFSGUARD_LUN_SRC_LOCATION);
        CHECK(!PolicyIsLun0Guard(p));
        CHECK(PolicyIsWriteProtected(p));
        CHECK(PolicyLun(p) == lun);
        CHECK(PolicyLunSource(p) == EPIUFSGUARD_LUN_SRC_LOCATION);
    }

    const uint32_t lun8 = MakePolicyWord(true, true, 8U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
    CHECK(!PolicyIsLun0Guard(lun8));
    CHECK(!PolicyIsWriteProtected(lun8));
}

void TestLun0Rules() {
    const uint32_t lun0 = MakePolicyWord(true, true, 0U, EPIUFSGUARD_LUN_SRC_SCSI_GET);

    // UNMAP swallowed
    {
        const uint8_t cdb[10] = { kScsiOpUnmap };
        auto srb = MakeLegacySrb(cdb, 10U, nullptr, 0U, 24U);
        ParsedSrb parsed{};
        CHECK(InspectSrb(&srb, &parsed));
        const SrbDecision d = EvaluateScsiCommand(lun0, parsed.Cdb, parsed.CdbLength);
        CHECK(d == SrbDecision::SwallowSuccess);
        uint32_t ntSt = 0xDEADBEEFU;
        ApplySrbAction(parsed, d, &ntSt);
        CHECK(ntSt == kNtStatusSuccess);
        CHECK(srb.SrbStatus == kSrbStatusSuccess);
        CHECK(srb.ScsiStatus == kScsiStatGood);
        CHECK(srb.DataTransferLength == 0U);
    }

    // WRITE_SAME and WRITE_SAME16 with UNMAP bit set -> swallowed; without UNMAP bit -> allowed
    for (uint8_t op : { kScsiOpWriteSame10, kScsiOpWriteSame16 }) {
        const uint8_t cdbUnmap[16] = { op, kWriteSameUnmapBit };
        CHECK(EvaluateScsiCommand(lun0, cdbUnmap, 16U) == SrbDecision::SwallowSuccess);

        const uint8_t cdbUnmapMask[16] = { op, 0xFFU };
        CHECK(EvaluateScsiCommand(lun0, cdbUnmapMask, 16U) == SrbDecision::SwallowSuccess);

        const uint8_t cdbNoUnmap[16] = { op, static_cast<uint8_t>(~kWriteSameUnmapBit) };
        CHECK(EvaluateScsiCommand(lun0, cdbNoUnmap, 16U) == SrbDecision::Allow);

        // Short 1-byte CDB must not read out-of-bounds Cdb[1]
        const uint8_t cdbShort[1] = { op };
        CHECK(EvaluateScsiCommand(lun0, cdbShort, 1U) == SrbDecision::Allow);
    }

    // Normal writes, reads, mode sense, format, sanitize are allowed on LUN 0
    for (uint8_t op : kMutatingOpcodes) {
        if (op == kScsiOpUnmap || op == kScsiOpWriteSame10 || op == kScsiOpWriteSame16) {
            continue;
        }
        const uint8_t cdb[16] = { op };
        CHECK(EvaluateScsiCommand(lun0, cdb, 16U) == SrbDecision::Allow);
    }
    for (uint8_t op : kBenignOpcodes) {
        const uint8_t cdb[16] = { op };
        CHECK(EvaluateScsiCommand(lun0, cdb, 16U) == SrbDecision::Allow);
    }
    const uint8_t ms6[6] = { kScsiOpModeSense6 };
    const uint8_t ms10[10] = { kScsiOpModeSense10 };
    CHECK(EvaluateScsiCommand(lun0, ms6, 6U) == SrbDecision::Allow);
    CHECK(EvaluateScsiCommand(lun0, ms10, 10U) == SrbDecision::Allow);
}

void TestProtectedLunsAndSense() {
    for (uint8_t lun = 1U; lun <= 7U; ++lun) {
        const uint32_t policy = MakePolicyWord(true, true, lun, EPIUFSGUARD_LUN_SRC_SCSI_GET);
        for (uint8_t op : kMutatingOpcodes) {
            const uint8_t cdb[16] = { op, 0x00U };
            CHECK(EvaluateScsiCommand(policy, cdb, 16U) == SrbDecision::BlockWriteProtect);
        }
        for (uint8_t op : kBenignOpcodes) {
            const uint8_t cdb[16] = { op };
            CHECK(EvaluateScsiCommand(policy, cdb, 16U) == SrbDecision::Allow);
        }
        const uint8_t ms6[6] = { kScsiOpModeSense6 };
        const uint8_t ms10[10] = { kScsiOpModeSense10 };
        CHECK(EvaluateScsiCommand(policy, ms6, 6U) == SrbDecision::AllowTrackModeSense6);
        CHECK(EvaluateScsiCommand(policy, ms10, 10U) == SrbDecision::AllowTrackModeSense10);
    }

    // Explicit audit checks for newly added mutating/fail-closed opcodes on protected LUNs
    {
        const uint32_t lun1 = MakePolicyWord(true, true, 1U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
        const uint8_t auditedOps[] = {
            kScsiOpCompareAndWrite,     // 0x89
            kScsiOpExtendedCopy,        // 0x83 (EXTENDED COPY / WRITE USING TOKEN)
            kScsiOpWriteBuffer,         // 0x3B
            kScsiOpModeSelect6,         // 0x15
            kScsiOpModeSelect10,        // 0x55
            kScsiOpSecurityProtocolOut, // 0xB5
            kScsiOpVariableLengthCdb,   // 0x7F
        };
        for (uint8_t op : auditedOps) {
            const uint8_t cdb[16] = { op, 0x00U };
            CHECK(EvaluateScsiCommand(lun1, cdb, 16U) == SrbDecision::BlockWriteProtect);
        }
    }

    // Legacy SRB with >= 18 byte sense buffer
    {
        uint8_t sense[24];
        memset(sense, 0xAA, sizeof(sense));
        const uint8_t cdb[10] = { kScsiOpWrite10 };
        auto srb = MakeLegacySrb(cdb, 10U, sense, sizeof(sense), 4096U);
        ParsedSrb parsed{};
        CHECK(InspectSrb(&srb, &parsed));
        uint32_t ntSt = 0U;
        ApplySrbAction(parsed, SrbDecision::BlockWriteProtect, &ntSt);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(srb.SrbStatus == (kSrbStatusError | kSrbStatusAutosenseValid));
        CHECK(srb.ScsiStatus == kScsiStatCheckCondition);
        CHECK(srb.DataTransferLength == 0U);
        CHECK(sense[0] == 0x70U);
        CHECK(sense[1] == 0x00U);
        CHECK(sense[2] == 0x07U);
        CHECK(sense[7] == 0x0AU);
        CHECK(sense[12] == 0x27U);
        CHECK(sense[13] == 0x00U);
        CHECK(sense[18] == 0xAAU);  // untouched beyond 18 bytes
    }

    // Legacy SRB with short (< 18 byte) sense buffer -> no autosense flag, buffer untouched
    {
        uint8_t sense[17];
        memset(sense, 0x55, sizeof(sense));
        const uint8_t cdb[10] = { kScsiOpWrite10 };
        auto srb = MakeLegacySrb(cdb, 10U, sense, sizeof(sense), 4096U);
        ParsedSrb parsed{};
        CHECK(InspectSrb(&srb, &parsed));
        uint32_t ntSt = 0U;
        ApplySrbAction(parsed, SrbDecision::BlockWriteProtect, &ntSt);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(srb.SrbStatus == kSrbStatusError);
        CHECK(srb.ScsiStatus == kScsiStatCheckCondition);
        CHECK(sense[0] == 0x55U);
    }

    // Legacy SRB with null sense buffer
    {
        const uint8_t cdb[16] = { kScsiOpWrite16 };
        auto srb = MakeLegacySrb(cdb, 16U, nullptr, 32U, 4096U);
        ParsedSrb parsed{};
        CHECK(InspectSrb(&srb, &parsed));
        uint32_t ntSt = 0U;
        ApplySrbAction(parsed, SrbDecision::BlockWriteProtect, &ntSt);
        CHECK(srb.SrbStatus == kSrbStatusError);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
    }
}

void TestSrbExVariants() {
    const uint32_t lun2 = MakePolicyWord(true, true, 2U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
    const uint32_t lun0 = MakePolicyWord(true, true, 0U, EPIUFSGUARD_LUN_SRC_SCSI_GET);

    // SRBEX CDB16 with a preceding non-CDB entry
    {
        uint8_t sense[18]{};
        const uint8_t cdb[10] = { kScsiOpWrite10 };
        auto buf = MakeSrbExCdb16(cdb, 10U, sense, sizeof(sense), true);
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        CHECK(parsed.IsExtended);
        CHECK(parsed.CdbLength == 10U);
        CHECK(EvaluateScsiCommand(lun2, parsed.Cdb, parsed.CdbLength) == SrbDecision::BlockWriteProtect);

        uint32_t ntSt = 0U;
        ApplySrbAction(parsed, SrbDecision::BlockWriteProtect, &ntSt);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        auto* d   = reinterpret_cast<SrbExDataScsiCdb16Wire*>(buf.data() + hdr->SrbExDataOffset[1]);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(hdr->SrbStatus == (kSrbStatusError | kSrbStatusAutosenseValid));
        CHECK(hdr->DataTransferLength == 0U);
        CHECK(d->ScsiStatus == kScsiStatCheckCondition);
        CHECK(sense[0] == 0x70U && sense[2] == 0x07U && sense[12] == 0x27U && sense[13] == 0x00U);
    }

    // SRBEX CDB16 UNMAP swallowed on LUN 0
    {
        const uint8_t cdb[10] = { kScsiOpUnmap };
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U, false);
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        const SrbDecision dec = EvaluateScsiCommand(lun0, parsed.Cdb, parsed.CdbLength);
        CHECK(dec == SrbDecision::SwallowSuccess);
        uint32_t ntSt = 0x1234U;
        ApplySrbAction(parsed, dec, &ntSt);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        CHECK(ntSt == kNtStatusSuccess);
        CHECK(hdr->SrbStatus == kSrbStatusSuccess);
        CHECK(hdr->DataTransferLength == 0U);
    }

    // SRBEX CDB16 MODE_SENSE(6/10) with Length = 8 and SRB_STATUS_DATA_OVERRUN
    {
        const uint8_t ms6[6] = { kScsiOpModeSense6 };
        auto buf = MakeSrbExCdb16(ms6, 6U, nullptr, 0U, false, 4U, kSrbFlagsDataIn);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        CHECK(hdr->Length == 8U);
        hdr->SrbStatus = kSrbStatusDataOverrun;
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        CHECK(EvaluateScsiCommand(lun2, parsed.Cdb, parsed.CdbLength) == SrbDecision::AllowTrackModeSense6);
        CHECK(IsModeSensePatchableStatus(parsed.SrbStatus, parsed.SrbFlags));
        uint8_t mph6[4] = { 0x03U, 0x00U, 0x00U, 0x00U };
        CHECK(PatchModeSenseWp(mph6, *parsed.DataTransferLengthPtr, false));
        CHECK(mph6[2] == kModeDspWriteProtect);
    }
    {
        const uint8_t ms10[10] = { kScsiOpModeSense10 };
        auto buf = MakeSrbExCdb16(ms10, 10U, nullptr, 0U, false, 8U, kSrbFlagsDataIn);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        CHECK(hdr->Length == 8U);
        hdr->SrbStatus = kSrbStatusDataOverrun;
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        CHECK(EvaluateScsiCommand(lun2, parsed.Cdb, parsed.CdbLength) == SrbDecision::AllowTrackModeSense10);
        CHECK(IsModeSensePatchableStatus(parsed.SrbStatus, parsed.SrbFlags));
        uint8_t mph10[8] = { 0x00U, 0x06U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        CHECK(PatchModeSenseWp(mph10, *parsed.DataTransferLengthPtr, true));
        CHECK(mph10[3] == kModeDspWriteProtect);
    }

    // SRBEX CDB16 WRITE_SAME(UNMAP) swallowed on LUN 0 (Length = 8)
    {
        const uint8_t cdb[16] = { kScsiOpWriteSame16, kWriteSameUnmapBit };
        auto buf = MakeSrbExCdb16(cdb, 16U, nullptr, 0U, false);
        CHECK(reinterpret_cast<SrbExHeaderWire*>(buf.data())->Length == 8U);
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        CHECK(EvaluateScsiCommand(lun0, parsed.Cdb, parsed.CdbLength) == SrbDecision::SwallowSuccess);
    }

    // SRBEX CDB32
    {
        uint8_t sense[18]{};
        uint8_t cdb[32]{};
        cdb[0] = kScsiOpWriteVerify16;
        auto buf = MakeSrbExCdb32(cdb, 32U, sense, sizeof(sense));
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        CHECK(parsed.CdbLength == 32U);
        CHECK(EvaluateScsiCommand(lun2, parsed.Cdb, parsed.CdbLength) == SrbDecision::BlockWriteProtect);
        uint32_t ntSt = 0U;
        ApplySrbAction(parsed, SrbDecision::BlockWriteProtect, &ntSt);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(sense[12] == 0x27U);
    }

    // SRBEX CDB_VAR (40-byte CDB)
    {
        uint8_t sense[18]{};
        uint8_t cdb[40]{};
        cdb[0] = kScsiOpSanitize;
        auto buf = MakeSrbExCdbVar(cdb, 40U, sense, sizeof(sense));
        ParsedSrb parsed{};
        CHECK(InspectSrb(buf.data(), &parsed));
        CHECK(parsed.CdbLength == 40U);
        CHECK(EvaluateScsiCommand(lun2, parsed.Cdb, parsed.CdbLength) == SrbDecision::BlockWriteProtect);
        uint32_t ntSt = 0U;
        ApplySrbAction(parsed, SrbDecision::BlockWriteProtect, &ntSt);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(sense[2] == 0x07U);
    }
}

void TestMalformedSrbs() {
    ParsedSrb parsed{};
    CHECK(!InspectSrb(nullptr, &parsed));
    CHECK(!InspectSrb(&parsed, nullptr));

    // Legacy truncated length / invalid CdbLength
    {
        const uint8_t cdb[6] = { kScsiOpWrite6 };
        auto srb = MakeLegacySrb(cdb, 6U, nullptr, 0U);
        srb.Length = 64U;
        CHECK(!InspectSrb(&srb, &parsed));
        srb.Length = sizeof(LegacySrbWire);
        srb.CdbLength = 0U;
        CHECK(!InspectSrb(&srb, &parsed));
        srb.CdbLength = 17U;
        CHECK(!InspectSrb(&srb, &parsed));
        srb.CdbLength = 6U;
        srb.Function = 0x08U; // SRB_FUNCTION_FLUSH
        CHECK(!InspectSrb(&srb, &parsed));
    }

    // SRBEX bad header Length (!= 8), SrbLength, signature, version, function, num entries, offsets, payload Length
    const uint8_t cdb[10] = { kScsiOpWrite10 };
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->Length = 128U; // fake legacy-style Length must be rejected
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->Length = 7U;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->Length = 120U;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->SrbLength = 116U; // smaller than offsetof(SrbExDataOffset)
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        hdr->NumSrbExData = 4U;
        hdr->SrbLength = 132U; // 120 + 4*4 = 136 > 132
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        auto* d = reinterpret_cast<SrbExDataScsiCdb16Wire*>(buf.data() + hdr->SrbExDataOffset[0]);
        d->Length = static_cast<uint32_t>(sizeof(SrbExDataScsiCdb16Wire)); // 40 > payloadRemain (32)
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        auto* d = reinterpret_cast<SrbExDataScsiCdb16Wire*>(buf.data() + hdr->SrbExDataOffset[0]);
        d->Length = kSrbExDataScsiCdb16Length - 1U;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        uint8_t cdb32[32]{};
        cdb32[0] = kScsiOpWriteVerify16;
        auto buf = MakeSrbExCdb32(cdb32, 32U, nullptr, 0U);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        auto* d = reinterpret_cast<SrbExDataScsiCdb32Wire*>(buf.data() + hdr->SrbExDataOffset[0]);
        d->Length = static_cast<uint32_t>(sizeof(SrbExDataScsiCdb32Wire)); // 56 > payloadRemain (48)
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->Signature = 0x58425253U; // byte-swapped must be rejected
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->Version = 2U;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->SrbFunction = 0x08U;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->NumSrbExData = 0U;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->NumSrbExData = 0xFFFFFFFFU;
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->SrbExDataOffset[0] = 124U; // misaligned / inside header
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->SrbExDataOffset[0] = 0xFFFFFFF0U; // overflow
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->SrbExDataOffset[0] = 0U; // skipped, no CDB found
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdb16(cdb, 10U, nullptr, 0U);
        reinterpret_cast<SrbExHeaderWire*>(buf.data())->SrbLength -= 4U; // truncated CDB16
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        auto buf = MakeSrbExCdbVar(cdb, 10U, nullptr, 0U);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        auto* d   = reinterpret_cast<SrbExDataScsiCdbVarWire*>(buf.data() + hdr->SrbExDataOffset[0]);
        d->CdbLength = 100U; // exceeds SrbLength
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
    {
        uint8_t cdb16[16]{};
        cdb16[0] = kScsiOpWrite16;
        auto buf = MakeSrbExCdbVar(cdb16, 16U, nullptr, 0U);
        auto* hdr = reinterpret_cast<SrbExHeaderWire*>(buf.data());
        auto* d   = reinterpret_cast<SrbExDataScsiCdbVarWire*>(buf.data() + hdr->SrbExDataOffset[0]);
        d->Length = 32U; // smaller than 24 + CdbLength (40)
        CHECK(!InspectSrb(buf.data(), &parsed));
    }
}

void TestModeSensePatch() {
    CHECK(IsModeSensePatchableStatus(kSrbStatusSuccess, kSrbFlagsDataIn));
    CHECK(IsModeSensePatchableStatus(kSrbStatusDataOverrun, kSrbFlagsDataIn));
    CHECK(IsModeSensePatchableStatus(kSrbStatusSuccess | kSrbStatusQueueFrozen, kSrbFlagsUnspecDirection));
    CHECK(!IsModeSensePatchableStatus(kSrbStatusError, kSrbFlagsDataIn));
    CHECK(!IsModeSensePatchableStatus(kSrbStatusSuccess, kSrbFlagsDataOut));
    CHECK(!IsModeSensePatchableStatus(kSrbStatusSuccess, 0U));

    uint8_t mph6[4] = { 0x03U, 0x00U, 0x10U, 0x00U };
    CHECK(!PatchModeSenseWp(nullptr, 4U, false));
    CHECK(!PatchModeSenseWp(mph6, 3U, false));
    CHECK(mph6[2] == 0x10U);
    CHECK(PatchModeSenseWp(mph6, 4U, false));
    CHECK(mph6[0] == 0x03U && mph6[1] == 0x00U && mph6[2] == 0x90U && mph6[3] == 0x00U);

    uint8_t mph10[8] = { 0x00U, 0x06U, 0x00U, 0x10U, 0x00U, 0x00U, 0x00U, 0x00U };
    CHECK(!PatchModeSenseWp(mph10, 7U, true));
    CHECK(mph10[3] == 0x10U);
    CHECK(PatchModeSenseWp(mph10, 8U, true));
    CHECK(mph10[2] == 0x00U && mph10[3] == 0x90U && mph10[4] == 0x00U);
}

void TestSptiHelpers() {
    const uint32_t lun0 = MakePolicyWord(true, true, 0U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
    const uint32_t lun3 = MakePolicyWord(true, true, 3U, EPIUFSGUARD_LUN_SRC_SCSI_GET);

    CHECK(IsScsiPassThroughIoctl(kIoctlScsiPassThrough));
    CHECK(IsScsiPassThroughIoctl(kIoctlScsiPassThroughDirect));
    CHECK(IsScsiPassThroughIoctl(kIoctlScsiPassThroughEx));
    CHECK(IsScsiPassThroughIoctl(kIoctlScsiPassThroughDirectEx));
    CHECK(!IsScsiPassThroughIoctl(0x00070004U));

    // Legacy 64-bit SPT: LUN 0 UNMAP swallowed cleanly
    {
        std::vector<uint8_t> buf(sizeof(ScsiPassThrough64Wire) + 24U, 0U);
        auto* spt = reinterpret_cast<ScsiPassThrough64Wire*>(buf.data());
        spt->Length = sizeof(ScsiPassThrough64Wire);
        spt->ScsiStatus = 0xFFU;
        spt->DataIn = kScsiIoctlDataOut;
        spt->DataTransferLength = 24U;
        spt->DataBufferOffset = sizeof(ScsiPassThrough64Wire);
        spt->CdbLength = 10U;
        spt->Cdb[0] = kScsiOpUnmap;
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThrough, buf.data(), buf.size(), false, &p));
        CHECK(p.WritebackLen == sizeof(ScsiPassThrough64Wire));
        CHECK(!p.IsEx && p.DataDirection == kScsiIoctlDataOut && p.DataOutLength == 24U);
        const SrbDecision dec = EvaluateSptiCommand(lun0, p);
        CHECK(dec == SrbDecision::SwallowSuccess);
        uint32_t ntSt = 0x1234U;
        ApplySptiAction(p, dec, &ntSt);
        CHECK(ntSt == kNtStatusSuccess);
        CHECK(spt->ScsiStatus == kScsiStatGood);
        CHECK(spt->DataTransferLength == 0U);
    }

    // Legacy 64-bit SPT DATA_IN: INQUIRY allowed on protected LUN with OutputBufferLength > InputBufferLength
    {
        ScsiPassThrough64Wire spt{};
        spt.Length = sizeof(spt);
        spt.DataIn = kScsiIoctlDataIn;
        spt.DataTransferLength = 36U;
        spt.DataBufferOffset = sizeof(spt);
        spt.SenseInfoLength = 18U;
        spt.SenseInfoOffset = sizeof(spt) + 36U;
        spt.CdbLength = 6U;
        spt.Cdb[0] = 0x12U; // INQUIRY
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p, sizeof(spt) + 36U + 18U));
        CHECK(!p.IsEx && p.DataDirection == kScsiIoctlDataIn && p.DataOutLength == 0U);
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::Allow);
    }

    // Legacy 32-bit SPTD: LUN 3 WRITE10 blocked (non-offset user pointer in DataBuffer accepted)
    {
        ScsiPassThroughDirect32Wire sptd{};
        sptd.Length = sizeof(sptd);
        sptd.DataIn = kScsiIoctlDataOut;
        sptd.DataTransferLength = 4096U;
        sptd.DataBuffer = 0x12340000U;
        sptd.CdbLength = 10U;
        sptd.Cdb[0] = kScsiOpWrite10;
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThroughDirect, &sptd, sizeof(sptd), true, &p));
        CHECK(p.WritebackLen == sizeof(sptd));
        const SrbDecision dec = EvaluateSptiCommand(lun3, p);
        CHECK(dec == SrbDecision::BlockWriteProtect);
        uint32_t ntSt = 0U;
        ApplySptiAction(p, dec, &ntSt);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(sptd.ScsiStatus == kScsiStatCheckCondition);
        CHECK(sptd.DataTransferLength == 0U);
    }

    // Write-capable SPTI with unknown/vendor opcode (0xD0) blocked on protected LUNs
    {
        // Legacy SPTD DATA_OUT
        ScsiPassThroughDirect64Wire sptd{};
        sptd.Length = sizeof(sptd);
        sptd.DataIn = kScsiIoctlDataOut;
        sptd.DataTransferLength = 0U;
        sptd.CdbLength = 6U;
        sptd.Cdb[0] = 0xD0U;
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThroughDirect, &sptd, sizeof(sptd), false, &p));
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::BlockWriteProtect);

        // Legacy SPTD UNSPECIFIED with DataTransferLength > 0 -> blocked
        sptd.DataIn = kScsiIoctlDataUnspecified;
        sptd.DataTransferLength = 512U;
        CHECK(InspectSpti(kIoctlScsiPassThroughDirect, &sptd, sizeof(sptd), false, &p));
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::BlockWriteProtect);

        // Legacy SPTD UNSPECIFIED with DataTransferLength == 0 and TEST UNIT READY -> allowed
        sptd.DataTransferLength = 0U;
        sptd.Cdb[0] = 0x00U;
        CHECK(InspectSpti(kIoctlScsiPassThroughDirect, &sptd, sizeof(sptd), false, &p));
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::Allow);

        // EX SPTD with DataOutTransferLength > 0 even when DataDirection == IN -> blocked
        const size_t cdbOff = offsetof(ScsiPassThroughDirectEx64Wire, Cdb);
        const size_t storOff = cdbOff + 16U;
        std::vector<uint8_t> exBuf(storOff + 16U, 0U);
        auto* ex = reinterpret_cast<ScsiPassThroughDirectEx64Wire*>(exBuf.data());
        ex->Version = 0U;
        ex->Length = static_cast<uint32_t>(sizeof(ScsiPassThroughDirectEx64Wire));
        ex->CdbLength = 10U;
        ex->StorAddressOffset = static_cast<uint32_t>(storOff);
        ex->StorAddressLength = 16U;
        ex->DataDirection = kScsiIoctlDataIn;
        ex->DataOutTransferLength = 512U;
        ex->Cdb[0] = 0xD0U;
        CHECK(InspectSpti(kIoctlScsiPassThroughDirectEx, exBuf.data(), exBuf.size(), false, &p));
        CHECK(p.IsEx && p.DataOutLength == 512U);
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::BlockWriteProtect);

        // EX SPTD BIDIRECTIONAL with DataOutTransferLength == 0 -> blocked
        ex->DataDirection = kScsiIoctlDataBidirectional;
        ex->DataOutTransferLength = 0U;
        CHECK(InspectSpti(kIoctlScsiPassThroughDirectEx, exBuf.data(), exBuf.size(), false, &p));
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::BlockWriteProtect);

        // EX SPTD read-only INQUIRY -> allowed
        ex->DataDirection = kScsiIoctlDataIn;
        ex->DataOutTransferLength = 0U;
        ex->DataInTransferLength = 36U;
        ex->Cdb[0] = 0x12U;
        CHECK(InspectSpti(kIoctlScsiPassThroughDirectEx, exBuf.data(), exBuf.size(), false, &p));
        CHECK(EvaluateSptiCommand(lun3, p) == SrbDecision::Allow);
    }

    // 64-bit SPT_EX: LUN 0 WRITE_SAME16(UNMAP) swallowed
    {
        const size_t cdbOff = offsetof(ScsiPassThroughEx64Wire, Cdb);
        const size_t storOff = cdbOff + 16U;
        std::vector<uint8_t> buf(storOff + 16U, 0U);
        auto* ex = reinterpret_cast<ScsiPassThroughEx64Wire*>(buf.data());
        ex->Version = 0U;
        ex->Length = static_cast<uint32_t>(sizeof(ScsiPassThroughEx64Wire));
        ex->CdbLength = 16U;
        ex->StorAddressOffset = static_cast<uint32_t>(storOff);
        ex->StorAddressLength = 16U;
        ex->ScsiStatus = 0xAAU;
        ex->DataDirection = kScsiIoctlDataOut;
        ex->DataOutTransferLength = 512U;
        ex->DataInTransferLength = 64U;
        ex->Cdb[0] = kScsiOpWriteSame16;
        ex->Cdb[1] = kWriteSameUnmapBit;
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThroughEx, buf.data(), buf.size(), false, &p));
        CHECK(p.WritebackLen == sizeof(ScsiPassThroughEx64Wire));
        CHECK(p.IsEx && p.DataDirection == kScsiIoctlDataOut && p.DataOutLength == 512U);
        const SrbDecision dec = EvaluateSptiCommand(lun0, p);
        CHECK(dec == SrbDecision::SwallowSuccess);
        uint32_t ntSt = 0x1234U;
        ApplySptiAction(p, dec, &ntSt);
        CHECK(ntSt == kNtStatusSuccess);
        CHECK(ex->ScsiStatus == kScsiStatGood);
        CHECK(ex->DataOutTransferLength == 0U);
        CHECK(ex->DataInTransferLength == 0U);
    }

    // 32-bit SPTD_EX: LUN 3 SANITIZE blocked (exact Length == sizeof(WireT))
    {
        const size_t cdbOff = offsetof(ScsiPassThroughDirectEx32Wire, Cdb);
        const size_t storOff = cdbOff + 10U;
        std::vector<uint8_t> buf(storOff + 16U, 0U);
        auto* ex = reinterpret_cast<ScsiPassThroughDirectEx32Wire*>(buf.data());
        ex->Version = 0U;
        ex->Length = static_cast<uint32_t>(sizeof(ScsiPassThroughDirectEx32Wire));
        ex->CdbLength = 10U;
        ex->StorAddressOffset = static_cast<uint32_t>(storOff);
        ex->StorAddressLength = 16U;
        ex->DataDirection = kScsiIoctlDataOut;
        ex->DataOutTransferLength = 1024U;
        ex->Cdb[0] = kScsiOpSanitize;
        ParsedSpti p{};
        CHECK(InspectSpti(kIoctlScsiPassThroughDirectEx, buf.data(), buf.size(), true, &p));
        CHECK(p.WritebackLen == sizeof(ScsiPassThroughDirectEx32Wire));
        const SrbDecision dec = EvaluateSptiCommand(lun3, p);
        CHECK(dec == SrbDecision::BlockWriteProtect);
        uint32_t ntSt = 0U;
        ApplySptiAction(p, dec, &ntSt);
        CHECK(ntSt == kNtStatusMediaWriteProtected);
        CHECK(ex->ScsiStatus == kScsiStatCheckCondition);
        CHECK(ex->DataOutTransferLength == 0U);
    }

    // Malformed SPTI rejected
    {
        ParsedSpti p{};
        ScsiPassThrough64Wire spt{};
        spt.Length = sizeof(spt);
        spt.CdbLength = 10U;
        spt.DataIn = kScsiIoctlDataIn;
        CHECK(!InspectSpti(kIoctlScsiPassThrough, nullptr, sizeof(spt), false, &p));
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt) - 1U, false, &p));
        spt.Length = 16U;
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        spt.Length = sizeof(spt) + 8U; // oversized legacy Length must be rejected
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        spt.Length = sizeof(spt);
        spt.DataIn = 3U; // BIDIRECTIONAL invalid for legacy SPTI
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        spt.DataIn = kScsiIoctlDataOut;
        spt.DataTransferLength = 16U;
        spt.DataBufferOffset = 8U; // overlaps header
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        spt.DataTransferLength = 0U;
        spt.SenseInfoLength = 18U;
        spt.SenseInfoOffset = sizeof(spt) - 4U; // overlaps header
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        spt.SenseInfoLength = 0U;
        spt.CdbLength = 0U;
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        spt.CdbLength = 17U;
        CHECK(!InspectSpti(kIoctlScsiPassThrough, &spt, sizeof(spt), false, &p));
        CHECK(!InspectSpti(0x00070004U, &spt, sizeof(spt), false, &p));

        const size_t cdbOff = offsetof(ScsiPassThroughEx64Wire, Cdb);
        const size_t storOff = cdbOff + 10U;
        std::vector<uint8_t> exBuf(storOff + 16U, 0U);
        auto* ex = reinterpret_cast<ScsiPassThroughEx64Wire*>(exBuf.data());
        ex->Version = 0U;
        ex->Length = static_cast<uint32_t>(sizeof(ScsiPassThroughEx64Wire));
        ex->CdbLength = 10U;
        ex->StorAddressOffset = static_cast<uint32_t>(storOff);
        ex->StorAddressLength = 16U;
        ex->DataDirection = kScsiIoctlDataIn;
        CHECK(InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));

        ex->Version = 1U; // wrong Version != 0
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->Version = 0U;

        ex->Length = static_cast<uint32_t>(cdbOff); // < sizeof(WireT)
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->Length = static_cast<uint32_t>(sizeof(ScsiPassThroughEx64Wire) + 8U); // > sizeof(WireT)
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->Length = static_cast<uint32_t>(sizeof(ScsiPassThroughEx64Wire));

        ex->DataDirection = 4U; // invalid DataDirection
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->DataDirection = kScsiIoctlDataIn;

        ex->StorAddressLength = 0U;
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->StorAddressLength = 16U;
        ex->StorAddressOffset = static_cast<uint32_t>(cdbOff + 4U); // overlaps CDB
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->StorAddressOffset = static_cast<uint32_t>(exBuf.size() - 8U); // StorAddressLength exceeds buffer
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->StorAddressOffset = static_cast<uint32_t>(storOff);

        ex->SenseInfoLength = 18U;
        ex->SenseInfoOffset = static_cast<uint32_t>(cdbOff + 4U); // overlaps CDB
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        ex->SenseInfoLength = 0U;

        ex->CdbLength = static_cast<uint32_t>(exBuf.size() - cdbOff + 1U); // exceeds input buffer
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), sizeof(ScsiPassThroughEx64Wire) - 1U, false, &p));
        ex->CdbLength = 0U;
        CHECK(!InspectSpti(kIoctlScsiPassThroughEx, exBuf.data(), exBuf.size(), false, &p));
    }
}

void TestNonUfsAndStrings() {
    const uint32_t nonUfs = MakePolicyWord(false, false, 0U, EPIUFSGUARD_LUN_SRC_NONE);
    const uint32_t lun8   = MakePolicyWord(true, true, 8U, EPIUFSGUARD_LUN_SRC_SCSI_GET);
    for (uint8_t op : kMutatingOpcodes) {
        const uint8_t cdb[16] = { op };
        CHECK(EvaluateScsiCommand(nonUfs, cdb, 16U) == SrbDecision::Allow);
        CHECK(EvaluateScsiCommand(lun8, cdb, 16U) == SrbDecision::Allow);
    }

    uint8_t lun = 0xFFU;
    CHECK(ParseLocationLun(L"Bus Number 0, Target Id 0, LUN 0", 40U, &lun) && lun == 0U);
    CHECK(ParseLocationLun(L"Bus Number 0, Target Id 0, LUN 5", 40U, &lun) && lun == 5U);
    CHECK(ParseLocationLun(L"lun\t7", 6U, &lun) && lun == 7U);
    CHECK(!ParseLocationLun(nullptr, 10U, &lun));
    CHECK(!ParseLocationLun(L"LUN", 4U, &lun));
    CHECK(!ParseLocationLun(L"LUN -1", 7U, &lun));
    CHECK(!ParseLocationLun(L"LUN 12a", 8U, &lun));
    CHECK(!ParseLocationLun(L"LUNA 2", 7U, &lun));
    CHECK(!ParseLocationLun(L"LUN 256", 8U, &lun));
    // Unterminated bounded buffer containing "LUN 3"
    const wchar_t rawNoNull[5] = { L'L', L'U', L'N', L' ', L'3' };
    CHECK(ParseLocationLun(rawNoNull, 5U, &lun) && lun == 3U);

    const wchar_t hwMatch[] = L"SCSI\\DiskSAMSUNG_KMAG9001PM-B814\0UFS\\LUN1\0";
    CHECK(HardwareIdMentionsUfs(hwMatch, sizeof(hwMatch) / sizeof(wchar_t)));
    const wchar_t hwLower[] = L"GEN\\disk_ufs_0\0";
    CHECK(HardwareIdMentionsUfs(hwLower, sizeof(hwLower) / sizeof(wchar_t)));
    const wchar_t hwNoMatch[] = L"USBSTOR\\DiskVendor\0STUFFS\\Disk\0";
    CHECK(!HardwareIdMentionsUfs(hwNoMatch, sizeof(hwNoMatch) / sizeof(wchar_t)));
    CHECK(!HardwareIdMentionsUfs(nullptr, 10U));
}

}  // namespace

int main() {
    TestPolicyWords();
    TestLun0Rules();
    TestProtectedLunsAndSense();
    TestSrbExVariants();
    TestMalformedSrbs();
    TestModeSensePatch();
    TestSptiHelpers();
    TestNonUfsAndStrings();

    printf("ufs_guard_test: %d checks passed, %d failures\n", g_Checks - g_Failures, g_Failures);
    return (g_Failures == 0) ? 0 : 1;
}
