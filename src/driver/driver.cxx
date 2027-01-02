// SPDX-License-Identifier: MIT
//
// EpiUfsGuard.sys — Boot-Start KMDF 1.33 Disk LowerFilter driver for Windows 11 ARM64.
// Protects UFS 3.1 LUNs on multi-LUN devices (e.g. Nothing Phone (1) / SM7325):
//   - UFS LUN 0: swallows UNMAP (0x42) and WRITE_SAME/16 (0x41/0x93) with UNMAP bit set;
//                allows all normal reads, writes, flushes, and management commands.
//   - UFS LUN 1..7: blocks all mutating SCSI opcodes with CHECK CONDITION / Data Protect
//                   (ASC=0x27, ASCQ=0x00, STATUS_MEDIA_WRITE_PROTECTED), patches MODE_SENSE
//                   (0x1A) / MODE_SENSE10 (0x5A) WP bit (0x80), and rejects IOCTL_DISK_IS_WRITABLE.
//   - Non-UFS or unconfirmed disks: strict zero-allocation SEND_AND_FORGET pass-through.
//
// Zero floating-point instructions. Zero heap allocations on the I/O hot path.

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <ntddstor.h>
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <srb.h>
#include <scsi.h>

#include "../common/epiufsguard_ioctl.h"
#include "../common/ufs_guard_logic.hxx"

namespace {

using namespace epi::ufs_guard;

// Compile-time verification that pure logic mirrors match WDK 10.0.28000.0 headers exactly.
static_assert(static_cast<uint32_t>(BusTypeUfs) == kBusTypeUfs, "BusTypeUfs mismatch");
static_assert(SRB_FUNCTION_EXECUTE_SCSI == kSrbFuncExecuteScsi, "SRB_FUNCTION_EXECUTE_SCSI mismatch");
static_assert(SRB_FUNCTION_STORAGE_REQUEST_BLOCK == kSrbFuncStorageReqBlock, "SRB_FUNCTION_STORAGE_REQUEST_BLOCK mismatch");
static_assert(SRB_SIGNATURE == kSrbSignature, "SRB_SIGNATURE mismatch");
static_assert(STORAGE_REQUEST_BLOCK_VERSION_1 == kSrbExVersion1, "STORAGE_REQUEST_BLOCK_VERSION_1 mismatch");
static_assert(static_cast<uint32_t>(SrbExDataTypeScsiCdb16) == kSrbExTypeScsiCdb16, "SrbExDataTypeScsiCdb16 mismatch");
static_assert(static_cast<uint32_t>(SrbExDataTypeScsiCdb32) == kSrbExTypeScsiCdb32, "SrbExDataTypeScsiCdb32 mismatch");
static_assert(static_cast<uint32_t>(SrbExDataTypeScsiCdbVar) == kSrbExTypeScsiCdbVar, "SrbExDataTypeScsiCdbVar mismatch");
static_assert(SRB_STATUS_SUCCESS == kSrbStatusSuccess, "SRB_STATUS_SUCCESS mismatch");
static_assert(SRB_STATUS_ERROR == kSrbStatusError, "SRB_STATUS_ERROR mismatch");
static_assert(SRB_STATUS_DATA_OVERRUN == kSrbStatusDataOverrun, "SRB_STATUS_DATA_OVERRUN mismatch");
static_assert(SRB_STATUS_QUEUE_FROZEN == kSrbStatusQueueFrozen, "SRB_STATUS_QUEUE_FROZEN mismatch");
static_assert(SRB_STATUS_AUTOSENSE_VALID == kSrbStatusAutosenseValid, "SRB_STATUS_AUTOSENSE_VALID mismatch");
static_assert(SRB_FLAGS_DATA_IN == kSrbFlagsDataIn, "SRB_FLAGS_DATA_IN mismatch");
static_assert(SRB_FLAGS_DATA_OUT == kSrbFlagsDataOut, "SRB_FLAGS_DATA_OUT mismatch");
static_assert(SCSISTAT_GOOD == kScsiStatGood, "SCSISTAT_GOOD mismatch");
static_assert(SCSISTAT_CHECK_CONDITION == kScsiStatCheckCondition, "SCSISTAT_CHECK_CONDITION mismatch");
static_assert(SCSI_SENSE_DATA_PROTECT == kSenseKeyDataProtect, "SCSI_SENSE_DATA_PROTECT mismatch");
static_assert(SCSI_ADSENSE_WRITE_PROTECT == kAscWriteProtect, "SCSI_ADSENSE_WRITE_PROTECT mismatch");
static_assert(MODE_DSP_WRITE_PROTECT == kModeDspWriteProtect, "MODE_DSP_WRITE_PROTECT mismatch");
static_assert(sizeof(MODE_PARAMETER_HEADER) == kModeParamHeader6Len, "MODE_PARAMETER_HEADER size mismatch");
static_assert(FIELD_OFFSET(MODE_PARAMETER_HEADER, DeviceSpecificParameter) == kModeParamHeader6WpOffset, "MPH6 WP offset");
static_assert(sizeof(MODE_PARAMETER_HEADER10) == kModeParamHeader10Len, "MODE_PARAMETER_HEADER10 size mismatch");
static_assert(FIELD_OFFSET(MODE_PARAMETER_HEADER10, DeviceSpecificParameter) == kModeParamHeader10WpOffset, "MPH10 WP offset");

static_assert(SCSIOP_FORMAT_UNIT == kScsiOpFormatUnit, "SCSIOP_FORMAT_UNIT mismatch");
static_assert(SCSIOP_REASSIGN_BLOCKS == kScsiOpReassignBlocks, "SCSIOP_REASSIGN_BLOCKS mismatch");
static_assert(SCSIOP_WRITE6 == kScsiOpWrite6, "SCSIOP_WRITE6 mismatch");
static_assert(SCSIOP_MODE_SELECT == kScsiOpModeSelect6, "SCSIOP_MODE_SELECT mismatch");
static_assert(SCSIOP_MODE_SENSE == kScsiOpModeSense6, "SCSIOP_MODE_SENSE mismatch");
static_assert(SCSIOP_WRITE == kScsiOpWrite10, "SCSIOP_WRITE mismatch");
static_assert(SCSIOP_WRITE_VERIFY == kScsiOpWriteVerify10, "SCSIOP_WRITE_VERIFY mismatch");
static_assert(SCSIOP_WRITE_DATA_BUFF == kScsiOpWriteBuffer, "SCSIOP_WRITE_DATA_BUFF mismatch");
static_assert(SCSIOP_WRITE_LONG == kScsiOpWriteLong10, "SCSIOP_WRITE_LONG mismatch");
static_assert(SCSIOP_WRITE_SAME == kScsiOpWriteSame10, "SCSIOP_WRITE_SAME mismatch");
static_assert(SCSIOP_UNMAP == kScsiOpUnmap, "SCSIOP_UNMAP mismatch");
static_assert(SCSIOP_SANITIZE == kScsiOpSanitize, "SCSIOP_SANITIZE mismatch");
static_assert(SCSIOP_MODE_SELECT10 == kScsiOpModeSelect10, "SCSIOP_MODE_SELECT10 mismatch");
static_assert(SCSIOP_MODE_SENSE10 == kScsiOpModeSense10, "SCSIOP_MODE_SENSE10 mismatch");
static_assert(SCSIOP_OPERATION32 == kScsiOpVariableLengthCdb, "SCSIOP_OPERATION32 mismatch");
static_assert(SCSIOP_EXTENDED_COPY == kScsiOpExtendedCopy, "SCSIOP_EXTENDED_COPY mismatch");
static_assert(SCSIOP_COMPARE_AND_WRITE == kScsiOpCompareAndWrite, "SCSIOP_COMPARE_AND_WRITE mismatch");
static_assert(SCSIOP_WRITE16 == kScsiOpWrite16, "SCSIOP_WRITE16 mismatch");
static_assert(SCSIOP_WRITE_VERIFY16 == kScsiOpWriteVerify16, "SCSIOP_WRITE_VERIFY16 mismatch");
static_assert(SCSIOP_WRITE_SAME16 == kScsiOpWriteSame16, "SCSIOP_WRITE_SAME16 mismatch");
static_assert(SCSIOP_ZBC_OUT == kScsiOpZoneManagementOut, "SCSIOP_ZBC_OUT mismatch");
static_assert(SCSIOP_SERVICE_ACTION_OUT16 == kScsiOpServiceActionOut16, "SCSIOP_SERVICE_ACTION_OUT16 mismatch");
static_assert(SCSIOP_WRITE12 == kScsiOpWrite12, "SCSIOP_WRITE12 mismatch");
static_assert(SCSIOP_WRITE_VERIFY12 == kScsiOpWriteVerify12, "SCSIOP_WRITE_VERIFY12 mismatch");
static_assert(SCSIOP_SECURITY_PROTOCOL_OUT == kScsiOpSecurityProtocolOut, "SCSIOP_SECURITY_PROTOCOL_OUT mismatch");

static_assert(SCSI_IOCTL_DATA_OUT == kScsiIoctlDataOut, "SCSI_IOCTL_DATA_OUT mismatch");
static_assert(SCSI_IOCTL_DATA_IN == kScsiIoctlDataIn, "SCSI_IOCTL_DATA_IN mismatch");
static_assert(SCSI_IOCTL_DATA_UNSPECIFIED == kScsiIoctlDataUnspecified, "SCSI_IOCTL_DATA_UNSPECIFIED mismatch");
static_assert(SCSI_IOCTL_DATA_BIDIRECTIONAL == kScsiIoctlDataBidirectional, "SCSI_IOCTL_DATA_BIDIRECTIONAL mismatch");

static_assert(static_cast<uint32_t>(STATUS_SUCCESS) == kNtStatusSuccess, "STATUS_SUCCESS mismatch");
static_assert(static_cast<uint32_t>(STATUS_BUFFER_OVERFLOW) == kNtStatusBufferOverflow, "STATUS_BUFFER_OVERFLOW mismatch");
static_assert(static_cast<uint32_t>(STATUS_DATA_OVERRUN) == kNtStatusDataOverrun, "STATUS_DATA_OVERRUN mismatch");
static_assert(static_cast<uint32_t>(STATUS_MEDIA_WRITE_PROTECTED) == kNtStatusMediaWriteProtected, "STATUS_MEDIA_WRITE_PROTECTED mismatch");

static_assert(IOCTL_SCSI_PASS_THROUGH == kIoctlScsiPassThrough, "IOCTL_SCSI_PASS_THROUGH mismatch");
static_assert(IOCTL_SCSI_PASS_THROUGH_DIRECT == kIoctlScsiPassThroughDirect, "IOCTL_SCSI_PASS_THROUGH_DIRECT mismatch");
static_assert(IOCTL_SCSI_PASS_THROUGH_EX == kIoctlScsiPassThroughEx, "IOCTL_SCSI_PASS_THROUGH_EX mismatch");
static_assert(IOCTL_SCSI_PASS_THROUGH_DIRECT_EX == kIoctlScsiPassThroughDirectEx, "IOCTL_SCSI_PASS_THROUGH_DIRECT_EX mismatch");

static_assert(sizeof(SCSI_REQUEST_BLOCK) == sizeof(LegacySrbWire), "SCSI_REQUEST_BLOCK size");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, Length) == offsetof(LegacySrbWire, Length), "SRB.Length");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, Function) == offsetof(LegacySrbWire, Function), "SRB.Function");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, SrbStatus) == offsetof(LegacySrbWire, SrbStatus), "SRB.SrbStatus");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, ScsiStatus) == offsetof(LegacySrbWire, ScsiStatus), "SRB.ScsiStatus");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, CdbLength) == offsetof(LegacySrbWire, CdbLength), "SRB.CdbLength");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, SenseInfoBufferLength) == offsetof(LegacySrbWire, SenseInfoBufferLength), "SRB.SenseInfoBufferLength");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, SrbFlags) == offsetof(LegacySrbWire, SrbFlags), "SRB.SrbFlags");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, DataTransferLength) == offsetof(LegacySrbWire, DataTransferLength), "SRB.DataTransferLength");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, DataBuffer) == offsetof(LegacySrbWire, DataBuffer), "SRB.DataBuffer");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, SenseInfoBuffer) == offsetof(LegacySrbWire, SenseInfoBuffer), "SRB.SenseInfoBuffer");
static_assert(FIELD_OFFSET(SCSI_REQUEST_BLOCK, Cdb) == offsetof(LegacySrbWire, Cdb), "SRB.Cdb");

static_assert(sizeof(STORAGE_REQUEST_BLOCK) == sizeof(SrbExHeaderWire), "SRBEX size");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, Signature) == kSrbExHeaderLength, "SRBEX.Length == 8");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, Signature) == offsetof(SrbExHeaderWire, Signature), "SRBEX.Signature");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, Version) == offsetof(SrbExHeaderWire, Version), "SRBEX.Version");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, SrbLength) == offsetof(SrbExHeaderWire, SrbLength), "SRBEX.SrbLength");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, SrbFunction) == offsetof(SrbExHeaderWire, SrbFunction), "SRBEX.SrbFunction");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, SrbFlags) == offsetof(SrbExHeaderWire, SrbFlags), "SRBEX.SrbFlags");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, NumSrbExData) == offsetof(SrbExHeaderWire, NumSrbExData), "SRBEX.NumSrbExData");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, DataTransferLength) == offsetof(SrbExHeaderWire, DataTransferLength), "SRBEX.DataTransferLength");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, DataBuffer) == offsetof(SrbExHeaderWire, DataBuffer), "SRBEX.DataBuffer");
static_assert(FIELD_OFFSET(STORAGE_REQUEST_BLOCK, SrbExDataOffset) == offsetof(SrbExHeaderWire, SrbExDataOffset), "SRBEX.SrbExDataOffset");

static_assert(SRBEX_DATA_SCSI_CDB16_LENGTH == kSrbExDataScsiCdb16Length, "SRBEX_DATA_SCSI_CDB16_LENGTH mismatch");
static_assert(SRBEX_DATA_SCSI_CDB32_LENGTH == kSrbExDataScsiCdb32Length, "SRBEX_DATA_SCSI_CDB32_LENGTH mismatch");
static_assert(SRBEX_DATA_SCSI_CDB_VAR_LENGTH_MIN == kSrbExDataScsiCdbVarLengthMin, "SRBEX_DATA_SCSI_CDB_VAR_LENGTH_MIN mismatch");

static_assert(sizeof(SRBEX_DATA_SCSI_CDB16) == sizeof(SrbExDataScsiCdb16Wire), "CDB16 size");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB16, ScsiStatus) == offsetof(SrbExDataScsiCdb16Wire, ScsiStatus), "CDB16.ScsiStatus");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB16, SenseInfoBufferLength) == offsetof(SrbExDataScsiCdb16Wire, SenseInfoBufferLength), "CDB16.SenseInfoBufferLength");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB16, CdbLength) == offsetof(SrbExDataScsiCdb16Wire, CdbLength), "CDB16.CdbLength");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB16, SenseInfoBuffer) == offsetof(SrbExDataScsiCdb16Wire, SenseInfoBuffer), "CDB16.SenseInfoBuffer");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB16, Cdb) == offsetof(SrbExDataScsiCdb16Wire, Cdb), "CDB16.Cdb");

static_assert(sizeof(SRBEX_DATA_SCSI_CDB32) == sizeof(SrbExDataScsiCdb32Wire), "CDB32 size");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB32, Cdb) == offsetof(SrbExDataScsiCdb32Wire, Cdb), "CDB32.Cdb");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB_VAR, CdbLength) == offsetof(SrbExDataScsiCdbVarWire, CdbLength), "CDBVAR.CdbLength");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB_VAR, SenseInfoBuffer) == offsetof(SrbExDataScsiCdbVarWire, SenseInfoBuffer), "CDBVAR.SenseInfoBuffer");
static_assert(FIELD_OFFSET(SRBEX_DATA_SCSI_CDB_VAR, Cdb) == offsetof(SrbExDataScsiCdbVarWire, Cdb), "CDBVAR.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH) == sizeof(ScsiPassThrough64Wire), "SPT64 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, Length) == offsetof(ScsiPassThrough64Wire, Length), "SPT64.Length");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, ScsiStatus) == offsetof(ScsiPassThrough64Wire, ScsiStatus), "SPT64.ScsiStatus");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, CdbLength) == offsetof(ScsiPassThrough64Wire, CdbLength), "SPT64.CdbLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, SenseInfoLength) == offsetof(ScsiPassThrough64Wire, SenseInfoLength), "SPT64.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, DataIn) == offsetof(ScsiPassThrough64Wire, DataIn), "SPT64.DataIn");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, DataTransferLength) == offsetof(ScsiPassThrough64Wire, DataTransferLength), "SPT64.DataTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, DataBufferOffset) == offsetof(ScsiPassThrough64Wire, DataBufferOffset), "SPT64.DataBufferOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, SenseInfoOffset) == offsetof(ScsiPassThrough64Wire, SenseInfoOffset), "SPT64.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH, Cdb) == offsetof(ScsiPassThrough64Wire, Cdb), "SPT64.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH32) == sizeof(ScsiPassThrough32Wire), "SPT32 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32, SenseInfoLength) == offsetof(ScsiPassThrough32Wire, SenseInfoLength), "SPT32.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32, DataIn) == offsetof(ScsiPassThrough32Wire, DataIn), "SPT32.DataIn");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32, DataTransferLength) == offsetof(ScsiPassThrough32Wire, DataTransferLength), "SPT32.DataTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32, DataBufferOffset) == offsetof(ScsiPassThrough32Wire, DataBufferOffset), "SPT32.DataBufferOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32, SenseInfoOffset) == offsetof(ScsiPassThrough32Wire, SenseInfoOffset), "SPT32.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32, Cdb) == offsetof(ScsiPassThrough32Wire, Cdb), "SPT32.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH_DIRECT) == sizeof(ScsiPassThroughDirect64Wire), "SPTD64 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT, SenseInfoLength) == offsetof(ScsiPassThroughDirect64Wire, SenseInfoLength), "SPTD64.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT, DataIn) == offsetof(ScsiPassThroughDirect64Wire, DataIn), "SPTD64.DataIn");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT, DataTransferLength) == offsetof(ScsiPassThroughDirect64Wire, DataTransferLength), "SPTD64.DataTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT, SenseInfoOffset) == offsetof(ScsiPassThroughDirect64Wire, SenseInfoOffset), "SPTD64.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT, Cdb) == offsetof(ScsiPassThroughDirect64Wire, Cdb), "SPTD64.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH_DIRECT32) == sizeof(ScsiPassThroughDirect32Wire), "SPTD32 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32, SenseInfoLength) == offsetof(ScsiPassThroughDirect32Wire, SenseInfoLength), "SPTD32.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32, DataIn) == offsetof(ScsiPassThroughDirect32Wire, DataIn), "SPTD32.DataIn");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32, DataTransferLength) == offsetof(ScsiPassThroughDirect32Wire, DataTransferLength), "SPTD32.DataTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32, SenseInfoOffset) == offsetof(ScsiPassThroughDirect32Wire, SenseInfoOffset), "SPTD32.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32, Cdb) == offsetof(ScsiPassThroughDirect32Wire, Cdb), "SPTD32.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH_EX) == sizeof(ScsiPassThroughEx64Wire), "SPTEX64 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, Version) == offsetof(ScsiPassThroughEx64Wire, Version), "SPTEX64.Version");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, Length) == offsetof(ScsiPassThroughEx64Wire, Length), "SPTEX64.Length");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, CdbLength) == offsetof(ScsiPassThroughEx64Wire, CdbLength), "SPTEX64.CdbLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, StorAddressLength) == offsetof(ScsiPassThroughEx64Wire, StorAddressLength), "SPTEX64.StorAddressLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, ScsiStatus) == offsetof(ScsiPassThroughEx64Wire, ScsiStatus), "SPTEX64.ScsiStatus");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, SenseInfoLength) == offsetof(ScsiPassThroughEx64Wire, SenseInfoLength), "SPTEX64.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, DataDirection) == offsetof(ScsiPassThroughEx64Wire, DataDirection), "SPTEX64.DataDirection");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, StorAddressOffset) == offsetof(ScsiPassThroughEx64Wire, StorAddressOffset), "SPTEX64.StorAddressOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, SenseInfoOffset) == offsetof(ScsiPassThroughEx64Wire, SenseInfoOffset), "SPTEX64.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, DataOutTransferLength) == offsetof(ScsiPassThroughEx64Wire, DataOutTransferLength), "SPTEX64.DataOutTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, DataInTransferLength) == offsetof(ScsiPassThroughEx64Wire, DataInTransferLength), "SPTEX64.DataInTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_EX, Cdb) == offsetof(ScsiPassThroughEx64Wire, Cdb), "SPTEX64.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH32_EX) == sizeof(ScsiPassThroughEx32Wire), "SPTEX32 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, Version) == offsetof(ScsiPassThroughEx32Wire, Version), "SPTEX32.Version");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, StorAddressLength) == offsetof(ScsiPassThroughEx32Wire, StorAddressLength), "SPTEX32.StorAddressLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, SenseInfoLength) == offsetof(ScsiPassThroughEx32Wire, SenseInfoLength), "SPTEX32.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, DataDirection) == offsetof(ScsiPassThroughEx32Wire, DataDirection), "SPTEX32.DataDirection");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, StorAddressOffset) == offsetof(ScsiPassThroughEx32Wire, StorAddressOffset), "SPTEX32.StorAddressOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, SenseInfoOffset) == offsetof(ScsiPassThroughEx32Wire, SenseInfoOffset), "SPTEX32.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, DataOutTransferLength) == offsetof(ScsiPassThroughEx32Wire, DataOutTransferLength), "SPTEX32.DataOutTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, DataInTransferLength) == offsetof(ScsiPassThroughEx32Wire, DataInTransferLength), "SPTEX32.DataInTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH32_EX, Cdb) == offsetof(ScsiPassThroughEx32Wire, Cdb), "SPTEX32.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH_DIRECT_EX) == sizeof(ScsiPassThroughDirectEx64Wire), "SPTDEX64 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, Version) == offsetof(ScsiPassThroughDirectEx64Wire, Version), "SPTDEX64.Version");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, StorAddressLength) == offsetof(ScsiPassThroughDirectEx64Wire, StorAddressLength), "SPTDEX64.StorAddressLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, SenseInfoLength) == offsetof(ScsiPassThroughDirectEx64Wire, SenseInfoLength), "SPTDEX64.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, DataDirection) == offsetof(ScsiPassThroughDirectEx64Wire, DataDirection), "SPTDEX64.DataDirection");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, StorAddressOffset) == offsetof(ScsiPassThroughDirectEx64Wire, StorAddressOffset), "SPTDEX64.StorAddressOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, SenseInfoOffset) == offsetof(ScsiPassThroughDirectEx64Wire, SenseInfoOffset), "SPTDEX64.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, DataOutTransferLength) == offsetof(ScsiPassThroughDirectEx64Wire, DataOutTransferLength), "SPTDEX64.DataOutTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, DataInTransferLength) == offsetof(ScsiPassThroughDirectEx64Wire, DataInTransferLength), "SPTDEX64.DataInTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT_EX, Cdb) == offsetof(ScsiPassThroughDirectEx64Wire, Cdb), "SPTDEX64.Cdb");

static_assert(sizeof(SCSI_PASS_THROUGH_DIRECT32_EX) == sizeof(ScsiPassThroughDirectEx32Wire), "SPTDEX32 size");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, Version) == offsetof(ScsiPassThroughDirectEx32Wire, Version), "SPTDEX32.Version");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, StorAddressLength) == offsetof(ScsiPassThroughDirectEx32Wire, StorAddressLength), "SPTDEX32.StorAddressLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, SenseInfoLength) == offsetof(ScsiPassThroughDirectEx32Wire, SenseInfoLength), "SPTDEX32.SenseInfoLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, DataDirection) == offsetof(ScsiPassThroughDirectEx32Wire, DataDirection), "SPTDEX32.DataDirection");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, StorAddressOffset) == offsetof(ScsiPassThroughDirectEx32Wire, StorAddressOffset), "SPTDEX32.StorAddressOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, SenseInfoOffset) == offsetof(ScsiPassThroughDirectEx32Wire, SenseInfoOffset), "SPTDEX32.SenseInfoOffset");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, DataOutTransferLength) == offsetof(ScsiPassThroughDirectEx32Wire, DataOutTransferLength), "SPTDEX32.DataOutTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, DataInTransferLength) == offsetof(ScsiPassThroughDirectEx32Wire, DataInTransferLength), "SPTDEX32.DataInTransferLength");
static_assert(FIELD_OFFSET(SCSI_PASS_THROUGH_DIRECT32_EX, Cdb) == offsetof(ScsiPassThroughDirectEx32Wire, Cdb), "SPTDEX32.Cdb");

constexpr ULONG kPoolTag = 'gUfE';
constexpr ULONG kQueryTimeoutSec = 2UL;

// ============================================================================
// Global lock-free statistics + single control device state
// ============================================================================
struct GLOBAL_STATS {
    volatile LONG   UfsDisksSeen;
    volatile LONG   NonUfsDisksSeen;
    volatile LONG   UfsUnresolvedSeen;
    volatile LONG   ProtectedLunMask;
    volatile LONG   ActiveFilterCount;
    volatile LONG64 UnmapSwallowed;
    volatile LONG64 WriteBlocked;
    volatile LONG64 ModeSenseWpPatched;
    volatile LONG64 IsWritableBlocked;
    struct {
        volatile LONG   Flags;
        volatile LONG   BusType;
        volatile LONG   LunSource;
        volatile LONG   AddressPacked;  // byte0=Port, byte1=Path, byte2=Target
        volatile LONG   QueryPropStatus;
        volatile LONG   ScsiAddrStatus;
        volatile LONG64 UnmapSwallowed;
        volatile LONG64 WriteBlocked;
        volatile LONG64 ModeSenseWpPatched;
        volatile LONG64 IsWritableBlocked;
    } Luns[EPIUFSGUARD_MAX_LUNS];
};

GLOBAL_STATS g_Stats{};
WDFWAITLOCK  g_ControlLock = nullptr;
WDFDEVICE    g_ControlDevice = nullptr;
ULONG        g_ControlRefCount = 0UL;

struct FILTER_CONTEXT {
    WDFDEVICE     Device;
    WDFIOTARGET   Target;
    volatile LONG PolicyWord;        // Packed via MakePolicyWord(), read lock-free on hot path
    LONG          Identified;
    LONG          PagingCount;
    LONG          HibernationCount;
    LONG          DumpCount;
    BOOLEAN       ControlRefAcquired;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(FILTER_CONTEXT, GetFilterContext)

// ============================================================================
// Atomic helpers (no locks, safe at <= DISPATCH_LEVEL)
// ============================================================================
static inline uint32_t ReadPolicyWord(_In_ const FILTER_CONTEXT* ctx) noexcept {
    return static_cast<uint32_t>(ReadAcquire(reinterpret_cast<const volatile LONG*>(&ctx->PolicyWord)));
}

static inline void PublishPolicyWord(_Inout_ FILTER_CONTEXT* ctx, uint32_t word) noexcept {
    WriteRelease(reinterpret_cast<volatile LONG*>(&ctx->PolicyWord), static_cast<LONG>(word));
}

static inline void SetLunFlag(uint8_t lun, uint32_t flag) noexcept {
    if (lun < EPIUFSGUARD_MAX_LUNS) {
        InterlockedOr(&g_Stats.Luns[lun].Flags, static_cast<LONG>(flag));
    }
}

static inline void ClearLunFlag(uint8_t lun, uint32_t flag) noexcept {
    if (lun < EPIUFSGUARD_MAX_LUNS) {
        InterlockedAnd(&g_Stats.Luns[lun].Flags, ~static_cast<LONG>(flag));
    }
}

static void SendAndForget(_In_ WDFREQUEST Request, _In_ WDFIOTARGET Target) noexcept {
    WDF_REQUEST_SEND_OPTIONS options{};
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);

    WdfRequestFormatRequestUsingCurrentType(Request);
    if (!WdfRequestSend(Request, Target, &options)) {
        WdfRequestComplete(Request, WdfRequestGetStatus(Request));
    }
}

// ============================================================================
// Control Device (\\.\EpiUfsGuard, SYSTEM/Admin read-only stats)
// ============================================================================
static void SnapshotStats(_Out_ EPIUFSGUARD_STATS* out) noexcept {
    RtlZeroMemory(out, sizeof(*out));
    out->abiVersion         = EPIUFSGUARD_ABI_VERSION;
    out->structSize         = sizeof(EPIUFSGUARD_STATS);
    out->ufsDisksSeen       = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.UfsDisksSeen, 0, 0));
    out->nonUfsDisksSeen    = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.NonUfsDisksSeen, 0, 0));
    out->ufsUnresolvedSeen  = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.UfsUnresolvedSeen, 0, 0));
    out->protectedLunMask   = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.ProtectedLunMask, 0, 0));
    out->activeFilterCount  = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.ActiveFilterCount, 0, 0));
    out->unmapSwallowed     = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.UnmapSwallowed, 0, 0));
    out->writeBlocked       = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.WriteBlocked, 0, 0));
    out->modeSenseWpPatched = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.ModeSenseWpPatched, 0, 0));
    out->isWritableBlocked  = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.IsWritableBlocked, 0, 0));

    for (uint32_t i = 0; i < EPIUFSGUARD_MAX_LUNS; ++i) {
        const uint32_t addr = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.Luns[i].AddressPacked, 0, 0));
        out->luns[i].lun                = i;
        out->luns[i].flags              = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.Luns[i].Flags, 0, 0));
        out->luns[i].busType            = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.Luns[i].BusType, 0, 0));
        out->luns[i].lunSource          = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.Luns[i].LunSource, 0, 0));
        out->luns[i].portNumber         = static_cast<uint8_t>(addr & 0xFFU);
        out->luns[i].pathId             = static_cast<uint8_t>((addr >> 8) & 0xFFU);
        out->luns[i].targetId           = static_cast<uint8_t>((addr >> 16) & 0xFFU);
        out->luns[i].queryPropStatus    = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.Luns[i].QueryPropStatus, 0, 0));
        out->luns[i].scsiAddrStatus     = static_cast<uint32_t>(InterlockedCompareExchange(&g_Stats.Luns[i].ScsiAddrStatus, 0, 0));
        out->luns[i].unmapSwallowed     = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.Luns[i].UnmapSwallowed, 0, 0));
        out->luns[i].writeBlocked       = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.Luns[i].WriteBlocked, 0, 0));
        out->luns[i].modeSenseWpPatched = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.Luns[i].ModeSenseWpPatched, 0, 0));
        out->luns[i].isWritableBlocked  = static_cast<uint64_t>(InterlockedCompareExchange64(&g_Stats.Luns[i].IsWritableBlocked, 0, 0));
    }
}

static VOID EvtControlIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode)
{
    UNREFERENCED_PARAMETER(Queue);
    UNREFERENCED_PARAMETER(InputBufferLength);

    if (IoControlCode != IOCTL_EPIUFSGUARD_STATS) {
        WdfRequestComplete(Request, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }

    if (OutputBufferLength < sizeof(EPIUFSGUARD_STATS)) {
        WdfRequestCompleteWithInformation(Request, STATUS_BUFFER_TOO_SMALL, sizeof(EPIUFSGUARD_STATS));
        return;
    }

    PVOID outBuf = nullptr;
    size_t outLen = 0;
    const NTSTATUS st = WdfRequestRetrieveOutputBuffer(Request, sizeof(EPIUFSGUARD_STATS), &outBuf, &outLen);
    if (!NT_SUCCESS(st) || outBuf == nullptr || outLen < sizeof(EPIUFSGUARD_STATS)) {
        WdfRequestComplete(Request, NT_SUCCESS(st) ? STATUS_BUFFER_TOO_SMALL : st);
        return;
    }

    SnapshotStats(static_cast<EPIUFSGUARD_STATS*>(outBuf));
    WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(EPIUFSGUARD_STATS));
}

static void EnsureControlDeviceLocked(_In_ WDFDRIVER Driver) noexcept {
    if (g_ControlDevice != nullptr) {
        return;
    }

    DECLARE_CONST_UNICODE_STRING(sddl, EPIUFSGUARD_SDDL);
    DECLARE_CONST_UNICODE_STRING(devName, EPIUFSGUARD_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dosName, EPIUFSGUARD_DOS_NAME);

    PWDFDEVICE_INIT ctrlInit = WdfControlDeviceInitAllocate(Driver, &sddl);
    if (ctrlInit == nullptr) {
        return;
    }

    WdfDeviceInitSetDeviceType(ctrlInit, FILE_DEVICE_UNKNOWN);
    WdfDeviceInitSetIoType(ctrlInit, WdfDeviceIoBuffered);
    WdfDeviceInitSetExclusive(ctrlInit, FALSE);

    NTSTATUS st = WdfDeviceInitAssignName(ctrlInit, &devName);
    if (!NT_SUCCESS(st)) {
        WdfDeviceInitFree(ctrlInit);
        return;
    }

    WDFDEVICE ctrlDev = nullptr;
    st = WdfDeviceCreate(&ctrlInit, WDF_NO_OBJECT_ATTRIBUTES, &ctrlDev);
    if (!NT_SUCCESS(st)) {
        if (ctrlInit != nullptr) {
            WdfDeviceInitFree(ctrlInit);
        }
        return;
    }

    st = WdfDeviceCreateSymbolicLink(ctrlDev, &dosName);
    if (!NT_SUCCESS(st)) {
        WdfObjectDelete(ctrlDev);
        return;
    }

    WDF_IO_QUEUE_CONFIG qCfg{};
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.EvtIoDeviceControl = EvtControlIoDeviceControl;

    WDF_OBJECT_ATTRIBUTES qAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&qAttr);
    qAttr.ExecutionLevel = WdfExecutionLevelPassive;

    WDFQUEUE queue = nullptr;
    st = WdfIoQueueCreate(ctrlDev, &qCfg, &qAttr, &queue);
    if (!NT_SUCCESS(st)) {
        WdfObjectDelete(ctrlDev);
        return;
    }

    WdfControlFinishInitializing(ctrlDev);
    g_ControlDevice = ctrlDev;
}

static void AcquireControlDeviceRef(_In_ WDFDRIVER Driver) noexcept {
    if (g_ControlLock == nullptr || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    WdfWaitLockAcquire(g_ControlLock, nullptr);
    ++g_ControlRefCount;
    EnsureControlDeviceLocked(Driver);
    WdfWaitLockRelease(g_ControlLock);
}

static void ReleaseControlDeviceRef() noexcept {
    if (g_ControlLock == nullptr || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    WDFDEVICE toDelete = nullptr;
    WdfWaitLockAcquire(g_ControlLock, nullptr);
    if (g_ControlRefCount > 0UL) {
        --g_ControlRefCount;
    }
    if (g_ControlRefCount == 0UL && g_ControlDevice != nullptr) {
        toDelete = g_ControlDevice;
        g_ControlDevice = nullptr;
    }
    WdfWaitLockRelease(g_ControlLock);

    if (toDelete != nullptr) {
        WdfObjectDelete(toDelete);
    }
}

// ============================================================================
// Safe buffer resolution for MODE_SENSE / MODE_SENSE10 completion
// ============================================================================
static uint8_t* ResolveSrbDataBuffer(
    _In_  PDEVICE_OBJECT   DeviceObject,
    _In_  PIRP             Irp,
    _In_  const ParsedSrb& Srb,
    _Out_ uint32_t*        OutAvailableLen) noexcept
{
    *OutAvailableLen = 0U;
    const uint32_t xferLen = (Srb.DataTransferLengthPtr != nullptr) ? *Srb.DataTransferLengthPtr : 0U;
    if (xferLen == 0U || DeviceObject == nullptr) {
        return nullptr;
    }

    if (Irp->MdlAddress != nullptr) {
        PMDL mdl = Irp->MdlAddress;
        auto* sysVa = static_cast<uint8_t*>(
            MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute));
        if (sysVa == nullptr) {
            return nullptr;
        }
        const ULONG mdlLen = MmGetMdlByteCount(mdl);
        if (Srb.DataBuffer == nullptr) {
            *OutAvailableLen = (xferLen < mdlLen) ? xferLen : mdlLen;
            return sysVa;
        }
        const ULONG_PTR mdlVa = reinterpret_cast<ULONG_PTR>(MmGetMdlVirtualAddress(mdl));
        const ULONG_PTR bufVa = reinterpret_cast<ULONG_PTR>(Srb.DataBuffer);
        if (bufVa >= mdlVa && (bufVa - mdlVa) <= mdlLen) {
            const ULONG offset = static_cast<ULONG>(bufVa - mdlVa);
            const ULONG avail = mdlLen - offset;
            *OutAvailableLen = (xferLen < avail) ? xferLen : avail;
            return sysVa + offset;
        }
        return nullptr;
    }

    if ((DeviceObject->Flags & DO_BUFFERED_IO) != 0UL &&
        Irp->AssociatedIrp.SystemBuffer != nullptr &&
        Srb.DataBuffer == Irp->AssociatedIrp.SystemBuffer) {
        uint32_t mappedLen = xferLen;
        if (Irp->IoStatus.Information != 0 && Irp->IoStatus.Information < mappedLen) {
            mappedLen = static_cast<uint32_t>(Irp->IoStatus.Information);
        }
        *OutAvailableLen = (mappedLen < xferLen) ? mappedLen : xferLen;
        return static_cast<uint8_t*>(Irp->AssociatedIrp.SystemBuffer);
    }

    return nullptr;
}

// ============================================================================
// Hot path: MODE_SENSE completion, EvtIoInternalDeviceControl, EvtIoDeviceControl
// ============================================================================
static VOID EvtModeSenseComplete(
    _In_ WDFREQUEST                     Request,
    _In_ WDFIOTARGET                    Target,
    _In_ PWDF_REQUEST_COMPLETION_PARAMS Params,
    _In_ WDFCONTEXT                     Context)
{
    const NTSTATUS ntStatus = Params->IoStatus.Status;
    if (NT_SUCCESS(ntStatus) ||
        ntStatus == STATUS_BUFFER_OVERFLOW ||
        ntStatus == STATUS_DATA_OVERRUN) {
        const ULONG_PTR packed = reinterpret_cast<ULONG_PTR>(Context);
        const bool isModeSense10 = ((packed & 0xFFU) == kScsiOpModeSense10);
        const uint8_t lun = static_cast<uint8_t>((packed >> 8) & 0xFFU);

        PIRP irp = WdfRequestWdmGetIrp(Request);
        PIO_STACK_LOCATION ioStack = IoGetCurrentIrpStackLocation(irp);
        if (ioStack->MajorFunction == IRP_MJ_SCSI &&
            ioStack->Parameters.DeviceIoControl.IoControlCode == 0UL &&
            ioStack->Parameters.DeviceIoControl.InputBufferLength == 0UL &&
            ioStack->Parameters.DeviceIoControl.Type3InputBuffer == nullptr &&
            ioStack->Parameters.Scsi.Srb != nullptr) {
            ParsedSrb srb{};
            if (InspectSrb(ioStack->Parameters.Scsi.Srb, &srb) &&
                IsModeSensePatchableStatus(srb.SrbStatus, srb.SrbFlags)) {
                PDEVICE_OBJECT devObj = WdfDeviceWdmGetDeviceObject(WdfIoTargetGetDevice(Target));
                uint32_t availLen = 0U;
                uint8_t* dataBuf = ResolveSrbDataBuffer(devObj, irp, srb, &availLen);
                if (PatchModeSenseWp(dataBuf, availLen, isModeSense10)) {
                    InterlockedIncrement64(&g_Stats.ModeSenseWpPatched);
                    if (lun < EPIUFSGUARD_MAX_LUNS) {
                        InterlockedIncrement64(&g_Stats.Luns[lun].ModeSenseWpPatched);
                    }
                }
            }
        }
    }

    WdfRequestCompleteWithInformation(Request, ntStatus, Params->IoStatus.Information);
}

static VOID EvtIoInternalDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode)
{
    UNREFERENCED_PARAMETER(OutputBufferLength);

    FILTER_CONTEXT* ctx = GetFilterContext(WdfIoQueueGetDevice(Queue));
    const uint32_t policy = ReadPolicyWord(ctx);

    // Fast path for non-UFS disks: zero allocations, zero locks.
    // Confirmed UFS disks with an unresolved LUN stay on the fail-closed write-protect path.
    if (!PolicyIsUfsConfirmed(policy)) {
        SendAndForget(Request, ctx->Target);
        return;
    }

    PIRP irp = WdfRequestWdmGetIrp(Request);
    PIO_STACK_LOCATION ioStack = IoGetCurrentIrpStackLocation(irp);
    if (ioStack->MajorFunction != IRP_MJ_SCSI ||
        IoControlCode != 0UL ||
        InputBufferLength != 0U ||
        ioStack->Parameters.DeviceIoControl.Type3InputBuffer != nullptr ||
        ioStack->Parameters.Scsi.Srb == nullptr) {
        SendAndForget(Request, ctx->Target);
        return;
    }
    PVOID rawSrb = ioStack->Parameters.Scsi.Srb;

    ParsedSrb srb{};
    if (!InspectSrb(rawSrb, &srb)) {
        SendAndForget(Request, ctx->Target);
        return;
    }

    const SrbDecision decision = EvaluateScsiCommand(policy, srb.Cdb, srb.CdbLength);
    const bool lunValid = PolicyIsLunValid(policy);
    const uint8_t lun = lunValid ? PolicyLun(policy) : 0xFFU;

    switch (decision) {
        case SrbDecision::SwallowSuccess: {
            uint32_t ntSt = kNtStatusSuccess;
            ApplySrbAction(srb, decision, &ntSt);
            InterlockedIncrement64(&g_Stats.UnmapSwallowed);
            if (lunValid && lun < EPIUFSGUARD_MAX_LUNS) {
                InterlockedIncrement64(&g_Stats.Luns[lun].UnmapSwallowed);
            }
            WdfRequestCompleteWithInformation(Request, static_cast<NTSTATUS>(ntSt), 0);
            return;
        }

        case SrbDecision::BlockWriteProtect: {
            uint32_t ntSt = kNtStatusMediaWriteProtected;
            ApplySrbAction(srb, decision, &ntSt);
            InterlockedIncrement64(&g_Stats.WriteBlocked);
            if (lunValid && lun < EPIUFSGUARD_MAX_LUNS) {
                InterlockedIncrement64(&g_Stats.Luns[lun].WriteBlocked);
            }
            WdfRequestCompleteWithInformation(Request, static_cast<NTSTATUS>(ntSt), 0);
            return;
        }

        case SrbDecision::AllowTrackModeSense6:
        case SrbDecision::AllowTrackModeSense10: {
            const uint8_t op = (decision == SrbDecision::AllowTrackModeSense10) ? kScsiOpModeSense10 : kScsiOpModeSense6;
            const ULONG_PTR packed = static_cast<ULONG_PTR>(op) | (static_cast<ULONG_PTR>(lun) << 8);
            WdfRequestFormatRequestUsingCurrentType(Request);
            WdfRequestSetCompletionRoutine(Request, EvtModeSenseComplete, reinterpret_cast<WDFCONTEXT>(packed));
            if (!WdfRequestSend(Request, ctx->Target, WDF_NO_SEND_OPTIONS)) {
                WdfRequestComplete(Request, WdfRequestGetStatus(Request));
            }
            return;
        }

        case SrbDecision::Allow:
        default:
            SendAndForget(Request, ctx->Target);
            return;
    }
}

static VOID EvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode)
{
    FILTER_CONTEXT* ctx = GetFilterContext(WdfIoQueueGetDevice(Queue));
    const uint32_t policy = ReadPolicyWord(ctx);

    if (!PolicyIsUfsConfirmed(policy)) {
        SendAndForget(Request, ctx->Target);
        return;
    }

    const bool lunValid = PolicyIsLunValid(policy);
    const uint8_t lun = lunValid ? PolicyLun(policy) : 0xFFU;

    if (IoControlCode == IOCTL_DISK_IS_WRITABLE) {
        if (PolicyIsWriteProtected(policy)) {
            InterlockedIncrement64(&g_Stats.IsWritableBlocked);
            if (lunValid && lun < EPIUFSGUARD_MAX_LUNS) {
                InterlockedIncrement64(&g_Stats.Luns[lun].IsWritableBlocked);
            }
            WdfRequestCompleteWithInformation(Request, STATUS_MEDIA_WRITE_PROTECTED, 0);
            return;
        }
        SendAndForget(Request, ctx->Target);
        return;
    }

    if (IsScsiPassThroughIoctl(IoControlCode)) {
        if (InputBufferLength == 0) {
            WdfRequestCompleteWithInformation(Request, STATUS_INVALID_PARAMETER, 0);
            return;
        }

        bool is32Bit = false;
        PIRP irp = WdfRequestWdmGetIrp(Request);
        if (irp->RequestorMode == UserMode) {
            if (KeGetCurrentIrql() > APC_LEVEL) {
                WdfRequestCompleteWithInformation(Request, STATUS_INVALID_DEVICE_REQUEST, 0);
                return;
            }
            is32Bit = (WdfRequestIsFrom32BitProcess(Request) != FALSE);
        }

        PVOID inBuf = nullptr;
        size_t inLen = 0;
        const NTSTATUS bufSt = WdfRequestRetrieveInputBuffer(Request, 1, &inBuf, &inLen);
        if (!NT_SUCCESS(bufSt) || inBuf == nullptr) {
            WdfRequestCompleteWithInformation(Request, NT_SUCCESS(bufSt) ? STATUS_INVALID_PARAMETER : bufSt, 0);
            return;
        }

        ParsedSpti spti{};
        if (!InspectSpti(IoControlCode, inBuf, inLen, is32Bit, &spti, OutputBufferLength)) {
            WdfRequestCompleteWithInformation(Request, STATUS_INVALID_PARAMETER, 0);
            return;
        }

        const SrbDecision decision = EvaluateSptiCommand(policy, spti);

        if (decision == SrbDecision::SwallowSuccess) {
            uint32_t ntSt = kNtStatusSuccess;
            ULONG_PTR info = 0;
            if (OutputBufferLength >= spti.WritebackLen) {
                PVOID outBuf = nullptr;
                size_t outLen = 0;
                if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, spti.WritebackLen, &outBuf, &outLen)) &&
                    outBuf == inBuf && outLen >= spti.WritebackLen) {
                    info = spti.WritebackLen;
                }
            }
            ApplySptiAction(spti, decision, &ntSt);
            InterlockedIncrement64(&g_Stats.UnmapSwallowed);
            if (lunValid && lun < EPIUFSGUARD_MAX_LUNS) {
                InterlockedIncrement64(&g_Stats.Luns[lun].UnmapSwallowed);
            }
            WdfRequestCompleteWithInformation(Request, static_cast<NTSTATUS>(ntSt), info);
            return;
        }

        if (decision == SrbDecision::BlockWriteProtect) {
            uint32_t ntSt = kNtStatusMediaWriteProtected;
            ApplySptiAction(spti, decision, &ntSt);
            InterlockedIncrement64(&g_Stats.WriteBlocked);
            if (lunValid && lun < EPIUFSGUARD_MAX_LUNS) {
                InterlockedIncrement64(&g_Stats.Luns[lun].WriteBlocked);
            }
            WdfRequestCompleteWithInformation(Request, static_cast<NTSTATUS>(ntSt), 0);
            return;
        }
    }

    SendAndForget(Request, ctx->Target);
}

// ============================================================================
// Device identification (runs once at PASSIVE_LEVEL after lower PDO START_DEVICE)
// ============================================================================
static void QueryDiagnosticProperties(
    _In_  WDFDEVICE Device,
    _Out_ bool*     OutHasLocLun,
    _Out_ uint8_t*  OutLocLun,
    _Out_ bool*     OutHwIdUfsHint) noexcept
{
    *OutHasLocLun   = false;
    *OutLocLun      = 0U;
    *OutHwIdUfsHint = false;

    WDFMEMORY mem = nullptr;
    if (NT_SUCCESS(WdfDeviceAllocAndQueryProperty(
            Device, DevicePropertyLocationInformation, PagedPool, WDF_NO_OBJECT_ATTRIBUTES, &mem)) &&
        mem != nullptr) {
        size_t bytes = 0;
        const auto* text = static_cast<const wchar_t*>(WdfMemoryGetBuffer(mem, &bytes));
        if (text != nullptr && bytes >= sizeof(wchar_t)) {
            *OutHasLocLun = ParseLocationLun(text, bytes / sizeof(wchar_t), OutLocLun);
        }
        WdfObjectDelete(mem);
    }

    mem = nullptr;
    if (NT_SUCCESS(WdfDeviceAllocAndQueryProperty(
            Device, DevicePropertyHardwareID, PagedPool, WDF_NO_OBJECT_ATTRIBUTES, &mem)) &&
        mem != nullptr) {
        size_t bytes = 0;
        const auto* text = static_cast<const wchar_t*>(WdfMemoryGetBuffer(mem, &bytes));
        if (text != nullptr && bytes >= sizeof(wchar_t)) {
            *OutHwIdUfsHint = HardwareIdMentionsUfs(text, bytes / sizeof(wchar_t));
        }
        WdfObjectDelete(mem);
    }
}

static NTSTATUS EvtDeviceSelfManagedIoInit(_In_ WDFDEVICE Device) {
    FILTER_CONTEXT* ctx = GetFilterContext(Device);
    if (InterlockedCompareExchange(&ctx->Identified, 1, 0) != 0) {
        return STATUS_SUCCESS;
    }

    bool hasLocLun = false;
    uint8_t locLun = 0U;
    bool hwIdUfsHint = false;
    QueryDiagnosticProperties(Device, &hasLocLun, &locLun, &hwIdUfsHint);

    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageAdapterProperty;
    query.QueryType  = PropertyStandardQuery;

    UCHAR descBuf[64]{};
    WDF_MEMORY_DESCRIPTOR inDesc{};
    WDF_MEMORY_DESCRIPTOR outDesc{};
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &query, sizeof(query));
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, descBuf, sizeof(descBuf));

    WDF_REQUEST_SEND_OPTIONS sendOpts{};
    WDF_REQUEST_SEND_OPTIONS_INIT(&sendOpts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&sendOpts, WDF_REL_TIMEOUT_IN_SEC(kQueryTimeoutSec));

    ULONG_PTR bytesReturned = 0;
    const NTSTATUS propSt = WdfIoTargetSendIoctlSynchronously(
        ctx->Target, nullptr, IOCTL_STORAGE_QUERY_PROPERTY, &inDesc, &outDesc, &sendOpts, &bytesReturned);

    uint32_t busType = static_cast<uint32_t>(BusTypeUnknown);
    if (NT_SUCCESS(propSt) && bytesReturned >= FIELD_OFFSET(STORAGE_ADAPTER_DESCRIPTOR, BusMajorVersion)) {
        const auto* desc = reinterpret_cast<const STORAGE_ADAPTER_DESCRIPTOR*>(descBuf);
        if (desc->Size >= FIELD_OFFSET(STORAGE_ADAPTER_DESCRIPTOR, BusMajorVersion)) {
            busType = desc->BusType;
        }
    }

    // Strict fail-open guarantee: unless BusType is positively confirmed as BusTypeUfs, stay pass-through.
    if (busType != kBusTypeUfs) {
        PublishPolicyWord(ctx, MakePolicyWord(false, false, 0U, EPIUFSGUARD_LUN_SRC_NONE));
        InterlockedIncrement(&g_Stats.NonUfsDisksSeen);
        return STATUS_SUCCESS;
    }

    SCSI_ADDRESS scsiAddr{};
    scsiAddr.Length = sizeof(scsiAddr);
    WDF_MEMORY_DESCRIPTOR addrDesc{};
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&addrDesc, &scsiAddr, sizeof(scsiAddr));

    WDF_REQUEST_SEND_OPTIONS_INIT(&sendOpts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&sendOpts, WDF_REL_TIMEOUT_IN_SEC(kQueryTimeoutSec));

    bytesReturned = 0;
    const NTSTATUS addrSt = WdfIoTargetSendIoctlSynchronously(
        ctx->Target, nullptr, IOCTL_SCSI_GET_ADDRESS, nullptr, &addrDesc, &sendOpts, &bytesReturned);

    bool lunValid = false;
    uint8_t lun = 0U;
    uint8_t lunSrc = EPIUFSGUARD_LUN_SRC_NONE;
    if (NT_SUCCESS(addrSt) && bytesReturned >= sizeof(SCSI_ADDRESS)) {
        lun      = scsiAddr.Lun;
        lunValid = true;
        lunSrc   = EPIUFSGUARD_LUN_SRC_SCSI_GET;
    } else if (hasLocLun) {
        lun      = locLun;
        lunValid = true;
        lunSrc   = EPIUFSGUARD_LUN_SRC_LOCATION;
    }

    if (!lunValid) {
        PublishPolicyWord(ctx, MakePolicyWord(true, false, 0U, EPIUFSGUARD_LUN_SRC_NONE));
        InterlockedIncrement(&g_Stats.UfsUnresolvedSeen);
        return STATUS_SUCCESS;
    }

    const uint32_t policy = MakePolicyWord(true, true, lun, lunSrc);
    PublishPolicyWord(ctx, policy);
    InterlockedIncrement(&g_Stats.UfsDisksSeen);

    if (lun >= 1U && lun <= kMaxProtectedLun) {
        InterlockedOr(&g_Stats.ProtectedLunMask, static_cast<LONG>(1U << lun));
    }

    if (lun < EPIUFSGUARD_MAX_LUNS) {
        LONG lunFlags = static_cast<LONG>(EPIUFSGUARD_LUN_FLAG_PRESENT | EPIUFSGUARD_LUN_FLAG_UFS);
        if (lun == 0U) {
            lunFlags |= static_cast<LONG>(EPIUFSGUARD_LUN_FLAG_LUN0_GUARD);
        } else if (lun <= kMaxProtectedLun) {
            lunFlags |= static_cast<LONG>(EPIUFSGUARD_LUN_FLAG_PROTECTED_RO);
        }
        if (hwIdUfsHint) {
            lunFlags |= static_cast<LONG>(EPIUFSGUARD_LUN_FLAG_HWID_UFS_HINT);
        }
        InterlockedOr(&g_Stats.Luns[lun].Flags, lunFlags);
        InterlockedExchange(&g_Stats.Luns[lun].BusType, static_cast<LONG>(busType));
        InterlockedExchange(&g_Stats.Luns[lun].LunSource, static_cast<LONG>(lunSrc));
        InterlockedExchange(&g_Stats.Luns[lun].QueryPropStatus, static_cast<LONG>(propSt));
        InterlockedExchange(&g_Stats.Luns[lun].ScsiAddrStatus, static_cast<LONG>(addrSt));
        if (lunSrc == EPIUFSGUARD_LUN_SRC_SCSI_GET) {
            const LONG packedAddr = static_cast<LONG>(
                static_cast<uint32_t>(scsiAddr.PortNumber) |
                (static_cast<uint32_t>(scsiAddr.PathId) << 8) |
                (static_cast<uint32_t>(scsiAddr.TargetId) << 16));
            InterlockedExchange(&g_Stats.Luns[lun].AddressPacked, packedAddr);
        }
    }

    return STATUS_SUCCESS;
}

// ============================================================================
// Paging / Hibernation / Crashdump path safety
// ============================================================================
static VOID EvtDeviceUsageNotification(
    _In_ WDFDEVICE                       Device,
    _In_ WDF_SPECIAL_FILE_TYPE           NotificationType,
    _In_ BOOLEAN                         IsInNotificationPath)
{
    FILTER_CONTEXT* ctx = GetFilterContext(Device);
    volatile LONG* counter = nullptr;
    uint32_t flag = 0U;

    switch (NotificationType) {
        case WdfSpecialFilePaging:
            counter = &ctx->PagingCount;
            flag = EPIUFSGUARD_LUN_FLAG_PAGING;
            break;
        case WdfSpecialFileHibernation:
            counter = &ctx->HibernationCount;
            flag = EPIUFSGUARD_LUN_FLAG_HIBERNATION;
            break;
        case WdfSpecialFileDump:
            counter = &ctx->DumpCount;
            flag = EPIUFSGUARD_LUN_FLAG_DUMP;
            break;
        default:
            return;
    }

    const LONG updated = IsInNotificationPath ? InterlockedIncrement(counter) : InterlockedDecrement(counter);
    const uint32_t policy = ReadPolicyWord(ctx);
    if (PolicyIsUfsConfirmed(policy) && PolicyIsLunValid(policy)) {
        const uint8_t lun = PolicyLun(policy);
        if (updated > 0) {
            SetLunFlag(lun, flag);
        } else {
            ClearLunFlag(lun, flag);
        }
    }

    const LONG anySpecial =
        InterlockedCompareExchange(&ctx->PagingCount, 0, 0) +
        InterlockedCompareExchange(&ctx->HibernationCount, 0, 0) +
        InterlockedCompareExchange(&ctx->DumpCount, 0, 0);

    WDF_DEVICE_STATE state{};
    WDF_DEVICE_STATE_INIT(&state);
    state.NotDisableable = (anySpecial > 0) ? WdfTrue : WdfFalse;
    WdfDeviceSetDeviceState(Device, &state);
}

static VOID EvtFilterCleanup(_In_ WDFOBJECT Object) {
    FILTER_CONTEXT* ctx = GetFilterContext(Object);
    if (ctx != nullptr && ctx->ControlRefAcquired) {
        ctx->ControlRefAcquired = FALSE;
        InterlockedDecrement(&g_Stats.ActiveFilterCount);
        ReleaseControlDeviceRef();
    }
}

static VOID EvtDriverCleanup(_In_ WDFOBJECT Object) {
    UNREFERENCED_PARAMETER(Object);
    g_ControlLock = nullptr;
}

static NTSTATUS EvtDriverDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit) {
    // Configure as a transparent disk lower filter; KMDF inherits DO_POWER_PAGABLE
    // and I/O flags safely from the next-lower driver in the storage stack.
    WdfFdoInitSetFilter(DeviceInit);
    WdfDeviceInitSetDeviceType(DeviceInit, FILE_DEVICE_DISK);

    WDF_PNPPOWER_EVENT_CALLBACKS pnp{};
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDeviceSelfManagedIoInit = EvtDeviceSelfManagedIoInit;
    pnp.EvtDeviceUsageNotification = EvtDeviceUsageNotification;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES devAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&devAttr, FILTER_CONTEXT);
    devAttr.EvtCleanupCallback = EvtFilterCleanup;

    WDFDEVICE device = nullptr;
    NTSTATUS st = WdfDeviceCreate(&DeviceInit, &devAttr, &device);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    FILTER_CONTEXT* ctx = GetFilterContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;
    ctx->Target = WdfDeviceGetIoTarget(device);

    // Parallel dispatch with inherited execution level (allows <= DISPATCH_LEVEL).
    WDF_IO_QUEUE_CONFIG qCfg{};
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.EvtIoInternalDeviceControl = EvtIoInternalDeviceControl;
    qCfg.EvtIoDeviceControl         = EvtIoDeviceControl;

    WDFQUEUE queue = nullptr;
    st = WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, &queue);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    // Reserve requests so internal paging/dump SRBs never fail under low memory.
    WDF_IO_QUEUE_FORWARD_PROGRESS_POLICY fpPolicy{};
    WDF_IO_QUEUE_FORWARD_PROGRESS_POLICY_DEFAULT_INIT(&fpPolicy, 8UL);
    st = WdfIoQueueAssignForwardProgressPolicy(queue, &fpPolicy);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    ctx->ControlRefAcquired = TRUE;
    InterlockedIncrement(&g_Stats.ActiveFilterCount);
    AcquireControlDeviceRef(Driver);
    return STATUS_SUCCESS;
}

}  // namespace

extern "C" NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    RtlZeroMemory(&g_Stats, sizeof(g_Stats));

    WDF_OBJECT_ATTRIBUTES drvAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&drvAttr);
    drvAttr.EvtCleanupCallback = EvtDriverCleanup;

    WDF_DRIVER_CONFIG cfg{};
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDriverDeviceAdd);
    cfg.DriverPoolTag = kPoolTag;

    WDFDRIVER driver = nullptr;
    const NTSTATUS st = WdfDriverCreate(DriverObject, RegistryPath, &drvAttr, &cfg, &driver);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    WDF_OBJECT_ATTRIBUTES lockAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttr);
    lockAttr.ParentObject = driver;
    // Non-fatal if control lock fails; core storage filtering must still proceed.
    (void)WdfWaitLockCreate(&lockAttr, &g_ControlLock);

    return STATUS_SUCCESS;
}
