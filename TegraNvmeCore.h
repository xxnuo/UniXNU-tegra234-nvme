// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Host-testable bare-metal NVMe 1.4, Tegra234 SMMU-500, GPT "unixnu" fence,
// and SHNGROOT manifest core for Jetson AGX Orin 64G (WD Blue SN580 500GB).
//
// No STL, exceptions, or RTTI so this header compiles identically under XNU
// kernel clang (-mgeneral-regs-only) and host clang++ -std=c++20 -Werror.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace tegra_nvme {

// Verified Jetson AGX Orin 64G hardware facts (pcie@14160000 / 0004:01:00.0).
static constexpr uint64_t kNvmeBar0Base = 0x2428000000ULL;
static constexpr uint64_t kNvmeBar0Size = 0x4000ULL;
static constexpr uint16_t kPciVendorWd = 0x15b7U;
static constexpr uint16_t kPciDeviceSn580 = 0x5041U;

// Tegra234 PCIe C4 (pcie@14160000) APPL wrapper and Root Port DBI space.
static constexpr uint64_t kPcieC4ApplBase = 0x14160000ULL;
static constexpr uint64_t kPcieC4ApplSize = 0x1000ULL;
static constexpr uint32_t kPcieApplPinmux = 0x0000U;
static constexpr uint32_t kPcieApplCtrl = 0x0004U;
static constexpr uint32_t kPcieApplDebug = 0x00d0U;
static constexpr uint32_t kPcieApplPinmuxPexRst = 1U << 0; // 1 = PERST# deasserted (high)
static constexpr uint32_t kPcieApplCtrlLtssmEn = 1U << 7;  // 1 = LTSSM enabled

static constexpr uint64_t kPcieC4DbiBase = 0x36080000ULL;
static constexpr uint64_t kPcieC4DbiSize = 0x1000ULL;
static constexpr uint32_t kPcieDbiMemoryBaseOff = 0x0020U;
static constexpr uint64_t kPcieC4MmioBusMin = 0x40000000ULL;
static constexpr uint64_t kPcieC4MmioBusMax = 0x48000000ULL;
static constexpr uint64_t kPcieC4MinCpuBar = 0x2000000000ULL;

// SMMU-500 (nvidia,tegra234-smmu,nvidia,smmu-500) smmu_niso0 owning PCIe C4 NVMe.
static constexpr uint64_t kSmmuNiso0Base = 0x12000000ULL;
static constexpr uint16_t kNvmeStreamId = 0x13U;

// Verified GPT target partition on /dev/nvme0n1 (p18, 127.0 GiB, 512 B sectors).
static constexpr const char *kUnixnuPartitionName = "unixnu";
static constexpr uint32_t kExpectedLbaBytes = 512U;
static constexpr uint64_t kExpectedUnixnuFirstLba = 710434816ULL;
static constexpr uint64_t kExpectedUnixnuLastLba = 976773119ULL;

// NVMe 1.4 / UniXNU transfer geometry.
static constexpr uint32_t kNvmePageSize = 4096U;
static constexpr uint32_t kCpuPageSize16K = 16384U;
static constexpr uint32_t kPrpEntriesPerPage = kNvmePageSize / sizeof(uint64_t); // 512
static constexpr uint32_t kMaxPrpListPages = 4U; // fits in one 16 KiB CPU page
static constexpr uint64_t kMaxTransferBytes = 4ULL << 20; // matches NativeRamBlock
static constexpr uint32_t kAdminQueueDepth = 16U;
static constexpr uint32_t kIoQueueDepth = 32U;
static constexpr uint32_t kShngRootBlockBytes = 4096U;
static constexpr uint64_t kShngRootAlignBytes = 1ULL << 20; // 1 MiB
static constexpr uint32_t kShngRootMaxWindows = 4U;
static constexpr uint32_t kShngRootMaxObjects = 4U;
static constexpr uint32_t kShngRootMaxEntries = kShngRootMaxWindows + kShngRootMaxObjects;

// NVMe 1.4 controller register offsets (BAR0).
enum NvmeReg : uint32_t {
  kRegCap = 0x0000U,
  kRegVs = 0x0008U,
  kRegIntms = 0x000cU,
  kRegIntmc = 0x0010U,
  kRegCc = 0x0014U,
  kRegCsts = 0x001cU,
  kRegNssr = 0x0020U,
  kRegAqa = 0x0024U,
  kRegAsq = 0x0028U,
  kRegAcq = 0x0030U,
  kRegDoorbellBase = 0x1000U,
};

// CC register fields (NVMe 1.4 Section 3.1.5).
static constexpr uint32_t kCcEn = 1U << 0;
static constexpr uint32_t kCcCssNvm = 0U << 4;
static constexpr uint32_t kCcMpsShift = 7U;      // 2^(12 + MPS)
static constexpr uint32_t kCcAmsRr = 0U << 11;
static constexpr uint32_t kCcShnNone = 0U << 14;
static constexpr uint32_t kCcShnNormal = 1U << 14;
static constexpr uint32_t kCcShnMask = 3U << 14;
static constexpr uint32_t kCcIosqesShift = 16U;  // 6 -> 64 B SQE
static constexpr uint32_t kCcIocqesShift = 20U;  // 4 -> 16 B CQE

// CSTS register fields (NVMe 1.4 Section 3.1.6).
static constexpr uint32_t kCstsRdy = 1U << 0;
static constexpr uint32_t kCstsCfs = 1U << 1;
static constexpr uint32_t kCstsShstMask = 3U << 2;
static constexpr uint32_t kCstsShstComplete = 2U << 2;

// NVMe 1.4 Admin and NVM opcodes.
static constexpr uint8_t kAdminCmdDeleteIoSq = 0x00U;
static constexpr uint8_t kAdminCmdCreateIoSq = 0x01U;
static constexpr uint8_t kAdminCmdDeleteIoCq = 0x04U;
static constexpr uint8_t kAdminCmdCreateIoCq = 0x05U;
static constexpr uint8_t kAdminCmdIdentify = 0x06U;
static constexpr uint8_t kAdminCmdSetFeatures = 0x09U;
static constexpr uint8_t kFeatureNumQueues = 0x07U;

static constexpr uint8_t kNvmCmdFlush = 0x00U;
static constexpr uint8_t kNvmCmdWrite = 0x01U;
static constexpr uint8_t kNvmCmdRead = 0x02U;
static constexpr uint32_t kNvmRwFua = 1U << 30;
static constexpr uint32_t kQueueFlagPc = 1U << 0; // Physically Contiguous

// SMMUv2 / ARM MMU-500 global register offsets.
enum SmmuReg : size_t {
  kSmmuScr0 = 0x0000U,
  kSmmuIdr0 = 0x0020U,
  kSmmuGfsr = 0x0048U,
  kSmmuSmrBase = 0x0800U,
  kSmmuS2crBase = 0x0c00U,
};

static constexpr uint32_t kSmmuScr0ClientPd = 1U << 0;
static constexpr uint32_t kSmmuScr0Gfre = 1U << 1;
static constexpr uint32_t kSmmuScr0Gfie = 1U << 2;
static constexpr uint32_t kSmmuScr0ExidEnable = 1U << 3;
static constexpr uint32_t kSmmuScr0Usfcfg = 1U << 10;
static constexpr uint32_t kSmmuIdr0Exids = 1U << 8;
static constexpr uint32_t kSmmuIdr0Sms = 1U << 27;
static constexpr uint32_t kSmmuSmrValid = 1U << 31;
static constexpr uint32_t kSmmuS2crExidValid = 1U << 10;
static constexpr uint32_t kSmmuS2crTypeMask = 3U << 16;
static constexpr uint32_t kSmmuS2crTypeTrans = 0U << 16;
static constexpr uint32_t kSmmuS2crTypeBypass = 1U << 16;
static constexpr uint32_t kSmmuS2crTypeFault = 2U << 16;

enum class Status : uint32_t {
  Ok = 0,
  BadArgument,
  BadAlignment,
  OutOfBounds,
  Overflow,
  ReadOnly,
  FenceDisarmed,
  BufferTooSmall,
  InvalidGpt,
  BackupMismatch,
  CrcMismatch,
  PartitionNotFound,
  AmbiguousPartition,
  InvalidManifest,
  Unsupported,
};

// Explicit little-endian helpers (no unaligned accesses or aliasing UB).
inline uint16_t readLe16(const uint8_t *p) {
  return static_cast<uint16_t>(uint32_t(p[0]) | (uint32_t(p[1]) << 8));
}

inline uint32_t readLe32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

inline uint64_t readLe64(const uint8_t *p) {
  return uint64_t(readLe32(p)) | (uint64_t(readLe32(p + 4)) << 32);
}

inline void writeLe16(uint8_t *p, uint16_t v) {
  p[0] = uint8_t(v);
  p[1] = uint8_t(v >> 8);
}

inline void writeLe32(uint8_t *p, uint32_t v) {
  p[0] = uint8_t(v);
  p[1] = uint8_t(v >> 8);
  p[2] = uint8_t(v >> 16);
  p[3] = uint8_t(v >> 24);
}

inline void writeLe64(uint8_t *p, uint64_t v) {
  writeLe32(p, uint32_t(v));
  writeLe32(p + 4, uint32_t(v >> 32));
}

inline uint32_t crc32Update(uint32_t crc, const uint8_t *data, size_t bytes) {
  for (size_t i = 0; i < bytes; ++i) {
    crc ^= data[i];
    for (unsigned bit = 0; bit < 8; ++bit) {
      crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
  }
  return crc;
}

inline uint32_t crc32(const uint8_t *data, size_t bytes) {
  return ~crc32Update(0xffffffffU, data, bytes);
}

inline bool isAligned(uint64_t value, uint64_t alignment) {
  return alignment != 0 && (alignment & (alignment - 1)) == 0 && (value & (alignment - 1)) == 0;
}

inline bool alignUpChecked(uint64_t value, uint64_t alignment, uint64_t *out) {
  if (!out || alignment == 0 || (alignment & (alignment - 1)) != 0) return false;
  const uint64_t mask = alignment - 1;
  if (value > UINT64_MAX - mask) return false;
  *out = (value + mask) & ~mask;
  return true;
}

// Barriers for ordering DMA buffers, SQEs, doorbell writes, and CQE polling.
inline void dmaFullBarrier() {
#if defined(__aarch64__)
  __asm__ volatile("dsb sy" ::: "memory");
#else
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

inline void dmaDoorbellBarrier() {
#if defined(__aarch64__)
  __asm__ volatile("dsb sy" ::: "memory");
#else
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

inline void dmaCompletionBarrier() {
#if defined(__aarch64__)
  __asm__ volatile("dsb sy" ::: "memory");
#else
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

// NVMe 1.4 Submission Queue Entry (64 bytes, little endian).
struct Sqe {
  uint8_t opcode;
  uint8_t flags;
  uint16_t cid;
  uint32_t nsid;
  uint32_t cdw2;
  uint32_t cdw3;
  uint64_t mptr;
  uint64_t prp1;
  uint64_t prp2;
  uint32_t cdw10;
  uint32_t cdw11;
  uint32_t cdw12;
  uint32_t cdw13;
  uint32_t cdw14;
  uint32_t cdw15;
};
static_assert(sizeof(Sqe) == 64, "NVMe SQE must be 64 bytes");

// NVMe 1.4 Completion Queue Entry (16 bytes, little endian).
struct Cqe {
  uint32_t result;
  uint32_t reserved;
  uint16_t sqHead;
  uint16_t sqId;
  uint16_t cid;
  uint16_t status;

  uint8_t phase() const { return uint8_t(status & 1U); }
  uint8_t statusCode() const { return uint8_t((status >> 1) & 0xffU); }
  uint8_t statusCodeType() const { return uint8_t((status >> 9) & 0x7U); }
  bool ok() const { return ((status >> 1) & 0x7ffU) == 0U; }
};
static_assert(sizeof(Cqe) == 16, "NVMe CQE must be 16 bytes");

inline uint32_t capMqes(uint64_t cap) { return uint32_t(cap & 0xffffU) + 1U; }
inline uint32_t capDstrd(uint64_t cap) { return uint32_t((cap >> 32) & 0xfU); }
inline uint32_t capMpsMin(uint64_t cap) { return uint32_t((cap >> 48) & 0xfU); }
inline uint32_t capMpsMax(uint64_t cap) { return uint32_t((cap >> 52) & 0xfU); }
inline uint32_t capTimeoutMs(uint64_t cap) {
  const uint32_t to = uint32_t((cap >> 24) & 0xffU);
  return to ? to * 500U : 500U;
}

inline bool doorbellOffset(uint16_t qid, bool isCq, uint32_t dstrd, uint64_t barSize, uint32_t *outOffset) {
  if (!outOffset || dstrd > 15U) return false;
  const uint64_t stride = 4ULL << dstrd;
  const uint64_t slot = uint64_t(qid) * 2ULL + (isCq ? 1ULL : 0ULL);
  if (slot > (UINT64_MAX - kRegDoorbellBase) / stride) return false;
  const uint64_t offset = kRegDoorbellBase + slot * stride;
  if (offset > UINT64_MAX - 4ULL || offset + 4ULL > barSize || offset > UINT32_MAX) return false;
  *outOffset = uint32_t(offset);
  return true;
}

inline uint64_t maxTransferBytesFromMdts(uint8_t mdts, uint32_t mpsMin) {
  if (mdts == 0) return kMaxTransferBytes;
  const uint32_t shift = 12U + mpsMin + uint32_t(mdts);
  if (shift >= 63U) return kMaxTransferBytes;
  const uint64_t limit = 1ULL << shift;
  return limit < kMaxTransferBytes ? limit : kMaxTransferBytes;
}

inline bool encodeAdminIdentifySqe(uint16_t cid, uint32_t nsid, uint8_t cns, uint64_t prp1, Sqe *out) {
  if (!out || !prp1 || !isAligned(prp1, kNvmePageSize)) return false;
  memset(out, 0, sizeof(*out));
  out->opcode = kAdminCmdIdentify;
  out->cid = cid;
  out->nsid = nsid;
  out->prp1 = prp1;
  out->cdw10 = uint32_t(cns);
  return true;
}

inline bool encodeCreateIoCqSqe(uint16_t cid, uint16_t qid, uint16_t depth, uint64_t cqPhys, Sqe *out) {
  if (!out || !qid || depth < 2U || !cqPhys || !isAligned(cqPhys, kNvmePageSize)) return false;
  memset(out, 0, sizeof(*out));
  out->opcode = kAdminCmdCreateIoCq;
  out->cid = cid;
  out->prp1 = cqPhys;
  out->cdw10 = (uint32_t(depth - 1U) << 16) | uint32_t(qid);
  out->cdw11 = kQueueFlagPc; // polling mode: IEN=0
  return true;
}

inline bool encodeCreateIoSqSqe(uint16_t cid, uint16_t qid, uint16_t cqid, uint16_t depth, uint64_t sqPhys, Sqe *out) {
  if (!out || !qid || !cqid || depth < 2U || !sqPhys || !isAligned(sqPhys, kNvmePageSize)) return false;
  memset(out, 0, sizeof(*out));
  out->opcode = kAdminCmdCreateIoSq;
  out->cid = cid;
  out->prp1 = sqPhys;
  out->cdw10 = (uint32_t(depth - 1U) << 16) | uint32_t(qid);
  out->cdw11 = (uint32_t(cqid) << 16) | kQueueFlagPc;
  return true;
}

inline bool encodeSetFeaturesNumQueuesSqe(uint16_t cid, uint16_t reqSqs, uint16_t reqCqs, Sqe *out) {
  if (!out || !reqSqs || !reqCqs) return false;
  memset(out, 0, sizeof(*out));
  out->opcode = kAdminCmdSetFeatures;
  out->cid = cid;
  out->cdw10 = kFeatureNumQueues;
  out->cdw11 = (uint32_t(reqCqs - 1U) << 16) | uint32_t(reqSqs - 1U);
  return true;
}

inline void decodeNumQueuesResult(uint32_t cdw0, uint16_t *outSqs, uint16_t *outCqs) {
  if (outSqs) *outSqs = uint16_t((cdw0 & 0xffffU) + 1U);
  if (outCqs) *outCqs = uint16_t(((cdw0 >> 16) & 0xffffU) + 1U);
}

inline bool encodeFlushSqe(uint16_t cid, uint32_t nsid, Sqe *out) {
  if (!out || !nsid) return false;
  memset(out, 0, sizeof(*out));
  out->opcode = kNvmCmdFlush;
  out->cid = cid;
  out->nsid = nsid;
  return true;
}

inline bool encodeReadWriteSqe(uint16_t cid, uint32_t nsid, bool isWrite, bool fua,
                               uint64_t absLba, uint32_t blockCount,
                               uint64_t prp1, uint64_t prp2, Sqe *out) {
  if (!out || !nsid || !blockCount || blockCount > 65536U || !prp1) return false;
  if (absLba > UINT64_MAX - uint64_t(blockCount - 1U)) return false;
  memset(out, 0, sizeof(*out));
  out->opcode = isWrite ? kNvmCmdWrite : kNvmCmdRead;
  out->cid = cid;
  out->nsid = nsid;
  out->prp1 = prp1;
  out->prp2 = prp2;
  out->cdw10 = uint32_t(absLba);
  out->cdw11 = uint32_t(absLba >> 32);
  out->cdw12 = (blockCount - 1U) | ((isWrite && fua) ? kNvmRwFua : 0U);
  return true;
}

// Physical DMA segment describing host memory (may span 16 KiB CPU pages).
struct PhysSegment {
  uint64_t phys;
  uint64_t bytes;
};

struct PrpResult {
  uint64_t prp1;
  uint64_t prp2;
  uint32_t totalChunks;
  uint32_t listPagesUsed;
  uint32_t bytes;
};

// Build NVMe 1.4 4 KiB PRP1/PRP2 + chained PRP list pages from physical segments.
// Handles 16 KiB CPU pages (split into four 4 KiB NVMe PRP entries), unaligned
// starting PRP1 (dword-aligned), up to maxTransferBytes (capped at 4 MiB).
//
// NVMe 1.4 Section 4.4 chaining rule:
//   - 1 chunk:  PRP1 = c[0], PRP2 = 0
//   - 2 chunks: PRP1 = c[0], PRP2 = c[1]
//   - >=3:      PRP1 = c[0], PRP2 = listPhys[0]; each list page holds up to 512
//               data pointers if it is the final page, or 511 data pointers plus
//               a chain pointer to the next 4 KiB PRP list page at index 511.
inline Status buildPrpList(const PhysSegment *segments, size_t segCount,
                           uint64_t totalBytes, uint64_t maxTransferBytes,
                           uint8_t *const *prpListVirt, const uint64_t *prpListPhys,
                           size_t listPageCount, PrpResult *out) {
  if (!out) return Status::BadArgument;
  memset(out, 0, sizeof(*out));
  if (!segments || segCount == 0 || totalBytes == 0 || maxTransferBytes == 0) {
    return Status::BadArgument;
  }
  if (maxTransferBytes > kMaxTransferBytes || totalBytes > maxTransferBytes) {
    return Status::OutOfBounds;
  }

  // Validate segments before writing any PRP list page.
  uint64_t covered = 0;
  for (size_t i = 0; i < segCount && covered < totalBytes; ++i) {
    const uint64_t phys = segments[i].phys;
    const uint64_t len = segments[i].bytes;
    if (phys == 0 || len == 0) return Status::BadArgument;
    if (phys > UINT64_MAX - len) return Status::Overflow;
    const uint64_t take = (len < (totalBytes - covered)) ? len : (totalBytes - covered);
    if (covered == 0) {
      if (!isAligned(phys, 4ULL)) return Status::BadAlignment;
    } else {
      if (!isAligned(phys, kNvmePageSize)) return Status::BadAlignment;
    }
    if (covered + take < totalBytes && !isAligned(phys + take, kNvmePageSize)) {
      return Status::BadAlignment;
    }
    covered += take;
  }
  if (covered < totalBytes) return Status::BufferTooSmall;

  uint64_t prp1 = 0;
  uint64_t prp2 = 0;
  uint32_t chunks = 0;
  size_t pageIdx = 0;
  size_t slot = 0;
  uint32_t pagesUsed = 0;

  auto validateListPage = [&](size_t idx) -> bool {
    return prpListVirt != nullptr && prpListPhys != nullptr && idx < listPageCount &&
           prpListVirt[idx] != nullptr && prpListPhys[idx] != 0 &&
           isAligned(prpListPhys[idx], kNvmePageSize);
  };

  auto emitChunk = [&](uint64_t chunkPa) -> Status {
    if (chunks == 0) {
      prp1 = chunkPa;
      chunks = 1;
      return Status::Ok;
    }
    if (!isAligned(chunkPa, kNvmePageSize)) return Status::BadAlignment;
    if (chunks == 1) {
      prp2 = chunkPa;
      chunks = 2;
      return Status::Ok;
    }
    if (chunks == 2) {
      if (!validateListPage(0)) return Status::BufferTooSmall;
      const uint64_t second = prp2;
      prp2 = prpListPhys[0];
      writeLe64(prpListVirt[0] + 0, second);
      writeLe64(prpListVirt[0] + 8, chunkPa);
      pageIdx = 0;
      slot = 2;
      pagesUsed = 1;
      chunks = 3;
      return Status::Ok;
    }
    if (slot == kPrpEntriesPerPage) {
      // More than 512 entries remain for this list page: chain slot 511 to the next page.
      if (!validateListPage(pageIdx + 1)) return Status::BufferTooSmall;
      uint8_t *curPage = prpListVirt[pageIdx];
      const uint64_t saved = readLe64(curPage + (kPrpEntriesPerPage - 1U) * 8U);
      writeLe64(curPage + (kPrpEntriesPerPage - 1U) * 8U, prpListPhys[pageIdx + 1]);
      ++pageIdx;
      ++pagesUsed;
      uint8_t *nextPage = prpListVirt[pageIdx];
      writeLe64(nextPage + 0, saved);
      writeLe64(nextPage + 8, chunkPa);
      slot = 2;
      ++chunks;
      return Status::Ok;
    }
    writeLe64(prpListVirt[pageIdx] + slot * 8U, chunkPa);
    ++slot;
    ++chunks;
    return Status::Ok;
  };

  uint64_t remaining = totalBytes;
  for (size_t i = 0; i < segCount && remaining > 0; ++i) {
    uint64_t pa = segments[i].phys;
    uint64_t segRem = (segments[i].bytes < remaining) ? segments[i].bytes : remaining;
    while (segRem > 0) {
      const uint64_t pageOff = pa & (kNvmePageSize - 1U);
      const uint64_t chunkBytes = ((kNvmePageSize - pageOff) < segRem) ? (kNvmePageSize - pageOff) : segRem;
      const Status st = emitChunk(pa);
      if (st != Status::Ok) return st;
      pa += chunkBytes;
      segRem -= chunkBytes;
      remaining -= chunkBytes;
    }
  }

  if (pagesUsed > 0 && slot < kPrpEntriesPerPage) {
    memset(prpListVirt[pageIdx] + slot * 8U, 0, (kPrpEntriesPerPage - slot) * 8U);
  }

  out->prp1 = prp1;
  out->prp2 = prp2;
  out->totalChunks = chunks;
  out->listPagesUsed = pagesUsed;
  out->bytes = uint32_t(totalBytes);
  return Status::Ok;
}

// Tegra234 SMMU-500 (iommu@12000000) stream inspection and explicit bypass helper.
// Never assume firmware left NVMe stream 0x13 bypassed; always read IDR0/sCR0/GFSR/SMR/S2CR.
struct SmmuIo {
  void *cookie;
  size_t registerBytes;
  int (*read32)(void *cookie, size_t offset, uint32_t *out);
  int (*write32)(void *cookie, size_t offset, uint32_t value);
  int (*barrier)(void *cookie);
};

enum class SmmuStreamAction : uint32_t {
  GlobalBypass = 0,
  MatchedBypass,
  UnmatchedBypass,
  NeedsTranslation,
  MatchedFault,
  UnmatchedFault,
  ConflictAmbiguous,
  FaultPending,
  IoError,
  Unsupported,
};

struct SmmuStreamReport {
  SmmuStreamAction action;
  uint32_t idr0;
  uint32_t scr0;
  uint32_t gfsr;
  uint32_t numSmrg;
  uint32_t exids;
  uint32_t matchCount;
  uint32_t matchedSlot;
  uint32_t firstFreeSlot;
  uint32_t contextBank;
  uint32_t smr;
  uint32_t s2cr;
  bool hasFreeSlot;
};

inline bool smmuExidsActive(uint32_t idr0, uint32_t scr0) {
  return (idr0 & kSmmuIdr0Exids) != 0U && (scr0 & kSmmuScr0ExidEnable) != 0U;
}

inline bool smmuSlotValid(uint32_t idr0, uint32_t scr0, uint32_t smr, uint32_t s2cr) {
  return smmuExidsActive(idr0, scr0) ? ((s2cr & kSmmuS2crExidValid) != 0U)
                                     : ((smr & kSmmuSmrValid) != 0U);
}

inline uint32_t smmuSidMask(uint32_t idr0, uint32_t scr0) {
  if (smmuExidsActive(idr0, scr0)) return 0xffffU;
  const uint32_t bits = (idr0 >> 9) & 0xfU;
  return (bits >= 16U) ? 0xffffU : ((1U << bits) - 1U);
}

inline bool smmuSmrMatches(uint32_t idr0, uint32_t scr0, uint32_t smr, uint16_t streamId) {
  const uint32_t sidMask = smmuSidMask(idr0, scr0);
  const uint32_t id = smr & 0xffffU;
  const uint32_t mask = (smr >> 16) & (smmuExidsActive(idr0, scr0) ? 0xffffU : 0x7fffU);
  return ((uint32_t(streamId) ^ id) & ~mask & sidMask) == 0U;
}

inline SmmuStreamReport inspectSmmuStream(const SmmuIo &io, uint16_t streamId) {
  SmmuStreamReport rep = {};
  rep.action = SmmuStreamAction::Unsupported;
  if (!io.read32 || io.registerBytes < kSmmuS2crBase + 4U) return rep;
  if (io.read32(io.cookie, kSmmuIdr0, &rep.idr0) ||
      io.read32(io.cookie, kSmmuScr0, &rep.scr0) ||
      io.read32(io.cookie, kSmmuGfsr, &rep.gfsr)) {
    rep.action = SmmuStreamAction::IoError;
    return rep;
  }
  rep.numSmrg = rep.idr0 & 0xffU;
  rep.exids = smmuExidsActive(rep.idr0, rep.scr0) ? 1U : 0U;
  if (rep.scr0 & kSmmuScr0ClientPd) {
    rep.action = SmmuStreamAction::GlobalBypass;
    return rep;
  }
  if (!(rep.idr0 & kSmmuIdr0Sms) || rep.numSmrg == 0U ||
      kSmmuS2crBase + size_t(rep.numSmrg) * 4U > io.registerBytes) {
    rep.action = SmmuStreamAction::Unsupported;
    return rep;
  }
  if (rep.gfsr != 0U) {
    rep.action = SmmuStreamAction::FaultPending;
    return rep;
  }
  const uint32_t sidMask = smmuSidMask(rep.idr0, rep.scr0);
  if ((uint32_t(streamId) & ~sidMask) != 0U) {
    rep.action = SmmuStreamAction::Unsupported;
    return rep;
  }
  for (uint32_t slot = 0; slot < rep.numSmrg; ++slot) {
    uint32_t smr = 0, s2cr = 0;
    if (io.read32(io.cookie, kSmmuSmrBase + size_t(slot) * 4U, &smr) ||
        io.read32(io.cookie, kSmmuS2crBase + size_t(slot) * 4U, &s2cr)) {
      rep.action = SmmuStreamAction::IoError;
      return rep;
    }
    if (!smmuSlotValid(rep.idr0, rep.scr0, smr, s2cr)) {
      if (!rep.hasFreeSlot) {
        rep.hasFreeSlot = true;
        rep.firstFreeSlot = slot;
      }
      continue;
    }
    if (smmuSmrMatches(rep.idr0, rep.scr0, smr, streamId)) {
      if (rep.matchCount == 0U) {
        rep.matchedSlot = slot;
        rep.smr = smr;
        rep.s2cr = s2cr;
        rep.contextBank = s2cr & 0xffU;
      }
      ++rep.matchCount;
    }
  }
  if (rep.matchCount > 1U) {
    rep.action = SmmuStreamAction::ConflictAmbiguous;
    return rep;
  }
  if (rep.matchCount == 0U) {
    rep.action = (rep.scr0 & kSmmuScr0Usfcfg) ? SmmuStreamAction::UnmatchedFault
                                              : SmmuStreamAction::UnmatchedBypass;
    return rep;
  }
  const uint32_t type = rep.s2cr & kSmmuS2crTypeMask;
  if (type == kSmmuS2crTypeBypass) {
    rep.action = SmmuStreamAction::MatchedBypass;
  } else if (type == kSmmuS2crTypeTrans) {
    rep.action = SmmuStreamAction::NeedsTranslation;
  } else {
    rep.action = SmmuStreamAction::MatchedFault;
  }
  return rep;
}

// Explicit opt-in bypass programming for a quiesced PCIe stream (e.g., stream 0x13).
// Preserves EXIDVALID sequencing, refuses on pending faults or ambiguous masks,
// and reads back both registers after barrier().
inline Status configureSmmuStreamBypass(const SmmuIo &io, uint16_t streamId, SmmuStreamReport *out) {
  if (!out || !io.write32 || !io.barrier) return Status::BadArgument;
  *out = inspectSmmuStream(io, streamId);
  if (out->action == SmmuStreamAction::GlobalBypass ||
      out->action == SmmuStreamAction::MatchedBypass) {
    return Status::Ok;
  }
  if (out->action == SmmuStreamAction::ConflictAmbiguous ||
      out->action == SmmuStreamAction::FaultPending ||
      out->action == SmmuStreamAction::IoError ||
      out->action == SmmuStreamAction::Unsupported) {
    return Status::Unsupported;
  }
  // Refuse to clobber a shared masked SMR entry that also matches other streams.
  if (out->matchCount == 1U) {
    const uint32_t mask = (out->smr >> 16) & (out->exids ? 0xffffU : 0x7fffU);
    if ((mask & smmuSidMask(out->idr0, out->scr0)) != 0U) return Status::AmbiguousPartition;
  }
  const uint32_t slot = (out->matchCount == 1U) ? out->matchedSlot : out->firstFreeSlot;
  if (out->matchCount == 0U && !out->hasFreeSlot) return Status::OutOfBounds;

  const size_t smrOff = kSmmuSmrBase + size_t(slot) * 4U;
  const size_t s2crOff = kSmmuS2crBase + size_t(slot) * 4U;
  const uint32_t desiredSmr = (out->exids ? 0U : kSmmuSmrValid) | uint32_t(streamId);
  const uint32_t desiredS2cr = kSmmuS2crTypeBypass | (out->exids ? kSmmuS2crExidValid : 0U);

  if (io.write32(io.cookie, s2crOff, kSmmuS2crTypeBypass) || io.barrier(io.cookie)) {
    return Status::Unsupported;
  }
  if (io.write32(io.cookie, smrOff, desiredSmr) || io.barrier(io.cookie)) {
    return Status::Unsupported;
  }
  if (out->exids) {
    if (io.write32(io.cookie, s2crOff, desiredS2cr) || io.barrier(io.cookie)) {
      return Status::Unsupported;
    }
  }
  uint32_t rbSmr = 0, rbS2cr = 0;
  if (io.read32(io.cookie, smrOff, &rbSmr) || io.read32(io.cookie, s2crOff, &rbS2cr)) {
    return Status::Unsupported;
  }
  if (rbSmr != desiredSmr || rbS2cr != desiredS2cr) return Status::Unsupported;
  *out = inspectSmmuStream(io, streamId);
  return (out->action == SmmuStreamAction::MatchedBypass) ? Status::Ok : Status::Unsupported;
}

// Strict GPT parser and hard LBA fence around the "unixnu" partition.
struct GptHeader {
  uint32_t revision;
  uint32_t headerSize;
  uint32_t headerCrc32;
  uint64_t myLba;
  uint64_t alternateLba;
  uint64_t firstUsableLba;
  uint64_t lastUsableLba;
  uint8_t diskGuid[16];
  uint64_t partEntryLba;
  uint32_t numPartEntries;
  uint32_t sizeOfPartEntry;
  uint32_t partEntryArrayCrc32;
};

struct GptPartition {
  uint32_t index;
  uint64_t firstLba;
  uint64_t lastLba;
  uint64_t attributes;
  uint8_t typeGuid[16];
  uint8_t uniqueGuid[16];
  char name[37];
};

inline Status parseGptHeader(const uint8_t *sector, uint32_t lbaBytes,
                             uint64_t expectedMyLba, uint64_t totalDiskLbas,
                             GptHeader *out) {
  if (!sector || !out || (lbaBytes != 512U && lbaBytes != 4096U) || totalDiskLbas < 6U) {
    return Status::InvalidGpt;
  }
  memset(out, 0, sizeof(*out));
  if (memcmp(sector, "EFI PART", 8) != 0) return Status::InvalidGpt;

  const uint32_t rev = readLe32(sector + 8);
  const uint32_t hdrSize = readLe32(sector + 12);
  const uint32_t storedCrc = readLe32(sector + 16);
  if (rev < 0x00010000U || hdrSize < 92U || hdrSize > lbaBytes) return Status::InvalidGpt;

  // Verify header CRC32 with bytes 16..19 treated as zero.
  uint32_t crc = 0xffffffffU;
  crc = crc32Update(crc, sector, 16);
  const uint8_t zeros[4] = {};
  crc = crc32Update(crc, zeros, 4);
  crc = crc32Update(crc, sector + 20, hdrSize - 20);
  if (~crc != storedCrc) return Status::CrcMismatch;

  const uint64_t myLba = readLe64(sector + 24);
  const uint64_t altLba = readLe64(sector + 32);
  const uint64_t firstUsable = readLe64(sector + 40);
  const uint64_t lastUsable = readLe64(sector + 48);
  const uint64_t entryLba = readLe64(sector + 72);
  const uint32_t numEntries = readLe32(sector + 80);
  const uint32_t entrySize = readLe32(sector + 84);
  const uint32_t entryCrc = readLe32(sector + 88);

  if (myLba != expectedMyLba || altLba >= totalDiskLbas || altLba == myLba) return Status::InvalidGpt;
  if (firstUsable > lastUsable || lastUsable >= totalDiskLbas) return Status::InvalidGpt;
  if (numEntries == 0U || numEntries > 1024U) return Status::InvalidGpt;
  if (entrySize < 128U || entrySize > 4096U || (entrySize & 7U) != 0U) return Status::InvalidGpt;
  if (uint64_t(numEntries) > UINT64_MAX / uint64_t(entrySize)) return Status::Overflow;
  const uint64_t arrayBytes = uint64_t(numEntries) * uint64_t(entrySize);
  uint64_t alignedArrayBytes = 0;
  if (!alignUpChecked(arrayBytes, lbaBytes, &alignedArrayBytes)) return Status::Overflow;
  const uint64_t arrayLbas = alignedArrayBytes / lbaBytes;
  if (entryLba == 0U || entryLba >= totalDiskLbas || arrayLbas > totalDiskLbas - entryLba) {
    return Status::InvalidGpt;
  }

  out->revision = rev;
  out->headerSize = hdrSize;
  out->headerCrc32 = storedCrc;
  out->myLba = myLba;
  out->alternateLba = altLba;
  out->firstUsableLba = firstUsable;
  out->lastUsableLba = lastUsable;
  memcpy(out->diskGuid, sector + 56, 16);
  out->partEntryLba = entryLba;
  out->numPartEntries = numEntries;
  out->sizeOfPartEntry = entrySize;
  out->partEntryArrayCrc32 = entryCrc;
  return Status::Ok;
}

inline bool isZeroGuid(const uint8_t guid[16]) {
  uint8_t acc = 0;
  for (int i = 0; i < 16; ++i) acc |= guid[i];
  return acc == 0U;
}

inline bool decodeUtf16LeAsciiName(const uint8_t *raw72, char out[37]) {
  bool ended = false;
  for (unsigned i = 0; i < 36U; ++i) {
    const uint16_t ch = readLe16(raw72 + i * 2U);
    if (ch == 0U) {
      out[i] = '\0';
      ended = true;
      for (unsigned j = i + 1U; j < 36U; ++j) {
        if (readLe16(raw72 + j * 2U) != 0U) return false;
      }
      break;
    }
    if (ch > 0x7fU) return false;
    out[i] = char(ch);
  }
  if (!ended) out[36] = '\0';
  return true;
}

inline Status findGptPartitionByName(const GptHeader &hdr, const uint8_t *entries,
                                     size_t entriesBytes, const char *targetName,
                                     uint64_t totalDiskLbas, GptPartition *out) {
  if (!entries || !targetName || !targetName[0] || !out) return Status::BadArgument;
  memset(out, 0, sizeof(*out));
  if (uint64_t(hdr.numPartEntries) > UINT64_MAX / uint64_t(hdr.sizeOfPartEntry)) {
    return Status::Overflow;
  }
  const uint64_t needed = uint64_t(hdr.numPartEntries) * uint64_t(hdr.sizeOfPartEntry);
  if (needed > entriesBytes) return Status::BufferTooSmall;
  if (crc32(entries, size_t(needed)) != hdr.partEntryArrayCrc32) return Status::CrcMismatch;

  bool found = false;
  for (uint32_t i = 0; i < hdr.numPartEntries; ++i) {
    const uint8_t *e = entries + size_t(i) * size_t(hdr.sizeOfPartEntry);
    if (isZeroGuid(e)) continue;
    char name[37] = {};
    if (!decodeUtf16LeAsciiName(e + 56, name)) continue;
    if (strcmp(name, targetName) != 0) continue;
    if (found) return Status::AmbiguousPartition;

    const uint64_t first = readLe64(e + 32);
    const uint64_t last = readLe64(e + 40);
    if (first > last || first < hdr.firstUsableLba || last > hdr.lastUsableLba || last >= totalDiskLbas) {
      return Status::OutOfBounds;
    }
    out->index = i;
    out->firstLba = first;
    out->lastLba = last;
    out->attributes = readLe64(e + 48);
    memcpy(out->typeGuid, e, 16);
    memcpy(out->uniqueGuid, e + 16, 16);
    memcpy(out->name, name, sizeof(name));
    found = true;
  }
  return found ? Status::Ok : Status::PartitionNotFound;
}

// Cross-check primary and backup GPT headers plus "unixnu" bounds.
// Returns 0 when intact (matching native_ufs_store_gpt_check convention).
inline unsigned verifyGptPrimaryAndBackup(const uint8_t *primaryHdrSector,
                                          const uint8_t *backupHdrSector,
                                          const uint8_t *entries, size_t entriesBytes,
                                          uint32_t lbaBytes, uint64_t totalDiskLbas,
                                          const char *targetName, GptPartition *outPart) {
  if (!primaryHdrSector || !backupHdrSector || !entries || totalDiskLbas < 6U) return 1U;
  GptHeader primary = {}, backup = {};
  Status st = parseGptHeader(primaryHdrSector, lbaBytes, 1ULL, totalDiskLbas, &primary);
  if (st != Status::Ok) return (st == Status::CrcMismatch) ? 4U : 2U;
  st = parseGptHeader(backupHdrSector, lbaBytes, totalDiskLbas - 1ULL, totalDiskLbas, &backup);
  if (st != Status::Ok) return 3U;
  if (primary.alternateLba != backup.myLba || backup.alternateLba != primary.myLba ||
      primary.firstUsableLba != backup.firstUsableLba ||
      primary.lastUsableLba != backup.lastUsableLba ||
      primary.numPartEntries != backup.numPartEntries ||
      primary.sizeOfPartEntry != backup.sizeOfPartEntry ||
      primary.partEntryArrayCrc32 != backup.partEntryArrayCrc32 ||
      memcmp(primary.diskGuid, backup.diskGuid, 16) != 0) {
    return 3U;
  }
  GptPartition part = {};
  st = findGptPartitionByName(primary, entries, entriesBytes, targetName, totalDiskLbas, &part);
  if (st == Status::CrcMismatch) return 4U;
  if (st != Status::Ok) return 5U;
  if (outPart) *outPart = part;
  return 0U;
}

// Hard LBA fence confining all reads/writes strictly within [firstLba, lastLba].
struct LbaFence {
  uint64_t firstLba = 0;
  uint64_t lastLba = 0;
  uint32_t lbaBytes = 0;
  bool armed = false;
  bool readOnly = true;

  Status arm(uint64_t first, uint64_t last, uint32_t sectorBytes, bool ro) {
    disarm();
    if (first > last || (sectorBytes != 512U && sectorBytes != 4096U)) {
      return Status::BadArgument;
    }
    const uint64_t maxRel = last - first;
    if (maxRel != UINT64_MAX && (maxRel + 1ULL) > UINT64_MAX / uint64_t(sectorBytes)) {
      return Status::Overflow;
    }
    if (maxRel == UINT64_MAX) return Status::Overflow;
    firstLba = first;
    lastLba = last;
    lbaBytes = sectorBytes;
    readOnly = ro;
    armed = true;
    return Status::Ok;
  }

  void disarm() {
    firstLba = 0;
    lastLba = 0;
    lbaBytes = 0;
    armed = false;
    readOnly = true;
  }

  uint64_t lbaCount() const {
    return armed ? (lastLba - firstLba + 1ULL) : 0ULL;
  }

  uint64_t byteSize() const {
    return armed ? (lbaCount() * uint64_t(lbaBytes)) : 0ULL;
  }

  // Overflow-free check on an absolute disk LBA range.
  Status checkAbsolute(uint64_t absLba, uint64_t count, bool isWrite) const {
    if (!armed || lbaBytes == 0U) return Status::FenceDisarmed;
    if (count == 0U) return Status::BadArgument;
    if (isWrite && readOnly) return Status::ReadOnly;
    if (absLba < firstLba || absLba > lastLba) return Status::OutOfBounds;
    if (count - 1ULL > lastLba - absLba) return Status::OutOfBounds;
    return Status::Ok;
  }

  // Overflow-free translation from partition-relative LBA to absolute disk LBA.
  Status translate(uint64_t relLba, uint64_t count, bool isWrite, uint64_t *outAbsLba) const {
    if (!outAbsLba) return Status::BadArgument;
    *outAbsLba = 0;
    if (!armed || lbaBytes == 0U) return Status::FenceDisarmed;
    if (count == 0U) return Status::BadArgument;
    if (isWrite && readOnly) return Status::ReadOnly;
    const uint64_t maxRel = lastLba - firstLba;
    if (relLba > maxRel) return Status::OutOfBounds;
    if (count - 1ULL > maxRel - relLba) return Status::OutOfBounds;
    const uint64_t absLba = firstLba + relLba;
    const Status st = checkAbsolute(absLba, count, isWrite);
    if (st != Status::Ok) return st;
    *outAbsLba = absLba;
    return Status::Ok;
  }

  // Translate a partition-relative byte range into a fenced absolute LBA range.
  Status translateBytes(uint64_t relOffset, uint64_t bytes, bool isWrite,
                        uint64_t *outAbsLba, uint64_t *outLbaCount) const {
    if (!outAbsLba || !outLbaCount) return Status::BadArgument;
    *outAbsLba = 0;
    *outLbaCount = 0;
    if (!armed || lbaBytes == 0U) return Status::FenceDisarmed;
    if (bytes == 0U) return Status::BadArgument;
    if (!isAligned(relOffset, lbaBytes) || !isAligned(bytes, lbaBytes)) {
      return Status::BadAlignment;
    }
    const uint64_t relLba = relOffset / uint64_t(lbaBytes);
    const uint64_t count = bytes / uint64_t(lbaBytes);
    uint64_t absLba = 0;
    const Status st = translate(relLba, count, isWrite, &absLba);
    if (st != Status::Ok) return st;
    *outAbsLba = absLba;
    *outLbaCount = count;
    return Status::Ok;
  }

  // Derive a stricter read-only or read-write sub-fence strictly inside this fence.
  Status subFenceBytes(uint64_t relOffset, uint64_t bytes, bool ro, LbaFence *outSub) const {
    if (!outSub) return Status::BadArgument;
    outSub->disarm();
    uint64_t absLba = 0, count = 0;
    const Status st = translateBytes(relOffset, bytes, !ro, &absLba, &count);
    if (st != Status::Ok) return st;
    return outSub->arm(absLba, absLba + (count - 1ULL), lbaBytes, ro);
  }
};

// SHNGROOT manifest (matching scripts/unixnu/userdata.py byte-for-byte).
struct ShngRootEntry {
  char name[32];
  uint64_t offset;
  uint64_t size;
  uint32_t blockSize;
  uint32_t flags;
  uint8_t sha256[32];
};

struct ShngRootManifest {
  uint32_t version;
  uint32_t count;
  uint64_t imageBytes;
  uint64_t storeBaseBytes; // 1 MiB-aligned byte offset right after imageBytes
  ShngRootEntry entries[kShngRootMaxEntries];

  const ShngRootEntry *findWindow(const char *name) const {
    if (!name) return nullptr;
    for (uint32_t i = 0; i < count; ++i) {
      if (entries[i].flags == 1U && strcmp(entries[i].name, name) == 0) {
        return &entries[i];
      }
    }
    return nullptr;
  }

  const ShngRootEntry *findObject(const char *name) const {
    if (!name) return nullptr;
    for (uint32_t i = 0; i < count; ++i) {
      if (entries[i].flags == 3U && strcmp(entries[i].name, name) == 0) {
        return &entries[i];
      }
    }
    return nullptr;
  }
};

using Sha256Fn = void (*)(const void *data, size_t len, uint8_t out[32]);

inline Status parseShngRootManifest(const uint8_t *block4096, uint64_t partitionBytes,
                                    Sha256Fn sha256, ShngRootManifest *out) {
  if (!block4096 || !sha256 || !out) return Status::BadArgument;
  memset(out, 0, sizeof(*out));
  if (partitionBytes < kShngRootAlignBytes) return Status::OutOfBounds;
  if (memcmp(block4096, "SHNGROOT", 8) != 0) return Status::InvalidManifest;

  uint8_t digest[32] = {};
  sha256(block4096, 4064U, digest);
  if (memcmp(digest, block4096 + 4064U, 32) != 0) return Status::CrcMismatch;

  const uint32_t version = readLe32(block4096 + 8);
  const uint32_t count = readLe32(block4096 + 12);
  const uint64_t imageBytes = readLe64(block4096 + 16);
  if ((version != 1U && version != 2U) || count == 0U || count > kShngRootMaxEntries) {
    return Status::InvalidManifest;
  }
  if (imageBytes < kShngRootAlignBytes || imageBytes > partitionBytes) {
    return Status::OutOfBounds;
  }

  uint32_t windows = 0, objects = 0;
  for (uint32_t i = 0; i < count; ++i) {
    const uint8_t *raw = block4096 + 24U + size_t(i) * 128U;
    ShngRootEntry &e = out->entries[i];
    memcpy(e.name, raw, 32);
    if (e.name[0] == '\0' || e.name[31] != '\0') return Status::InvalidManifest;
    for (size_t k = 0; k < 31 && e.name[k] != '\0'; ++k) {
      const unsigned char c = static_cast<unsigned char>(e.name[k]);
      if (c < 0x20U || c > 0x7eU) return Status::InvalidManifest;
    }
    e.offset = readLe64(raw + 32);
    e.size = readLe64(raw + 40);
    e.blockSize = readLe32(raw + 48);
    e.flags = readLe32(raw + 52);
    memcpy(e.sha256, raw + 56, 32);

    if (e.offset < kShngRootAlignBytes || !isAligned(e.offset, kShngRootAlignBytes)) {
      return Status::InvalidManifest;
    }
    if (e.size == 0U || e.offset > imageBytes || e.size > imageBytes - e.offset) {
      return Status::OutOfBounds;
    }
    if (e.flags == 1U && e.blockSize == 512U) {
      if (!isAligned(e.size, 512U)) return Status::BadAlignment;
      ++windows;
    } else if (version == 2U && e.flags == 3U && e.blockSize == 4096U) {
      // Data objects (e.g., OS.vroot = block_count * 32 B) are 1 MiB-padded on disk
      // by scripts/unixnu/userdata.py, so e.size need not be a multiple of 4096.
      ++objects;
    } else {
      return Status::InvalidManifest;
    }
    // Reject duplicate names and overlapping extents.
    for (uint32_t j = 0; j < i; ++j) {
      const ShngRootEntry &prev = out->entries[j];
      if (strcmp(prev.name, e.name) == 0) return Status::InvalidManifest;
      const uint64_t a0 = prev.offset, a1 = prev.offset + (prev.size - 1U);
      const uint64_t b0 = e.offset, b1 = e.offset + (e.size - 1U);
      if (a0 <= b1 && b0 <= a1) return Status::OutOfBounds;
    }
  }
  if (windows > kShngRootMaxWindows || objects > kShngRootMaxObjects) {
    return Status::InvalidManifest;
  }

  uint64_t storeBase = 0;
  if (!alignUpChecked(imageBytes, kShngRootAlignBytes, &storeBase) || storeBase > partitionBytes) {
    return Status::OutOfBounds;
  }
  out->version = version;
  out->count = count;
  out->imageBytes = imageBytes;
  out->storeBaseBytes = storeBase;
  return Status::Ok;
}

// VROOTB01 policy bundle parser (matching DarwinBoot.c:1191 and payload.py:188).
static constexpr uint64_t kVrootBundleMaxCount = 16ULL;
static constexpr uint64_t kVrootHeaderEnvelopeBytes = 544ULL; // 160 B header + 384 B RSA-3072 sig
static constexpr uint64_t kVrootBundleMaxBytes = 128ULL << 20;

struct VrootBundleEntry {
  const uint8_t *data;
  uint64_t bytes;
  uint64_t imageBytes; // header offset 24..31 (LE)
};

struct VrootBundle {
  uint32_t count;
  VrootBundleEntry entries[kVrootBundleMaxCount];
};

inline Status parseVrootBundle(const uint8_t *buf, uint64_t totalBytes, VrootBundle *out) {
  if (!buf || !out) return Status::BadArgument;
  memset(out, 0, sizeof(*out));
  if (totalBytes < 32ULL || totalBytes > kVrootBundleMaxBytes) return Status::InvalidManifest;
  if (memcmp(buf, "VROOTB01", 8) != 0) return Status::InvalidManifest;
  const uint64_t version = readLe64(buf + 8);
  const uint64_t count = readLe64(buf + 16);
  const uint64_t declaredSize = readLe64(buf + 24);
  if (version != 1ULL || count == 0ULL || count > kVrootBundleMaxCount || declaredSize != totalBytes) {
    return Status::InvalidManifest;
  }
  const uint64_t tableEnd = 32ULL + 16ULL * count;
  if (tableEnd > totalBytes) return Status::InvalidManifest;
  for (uint64_t i = 0; i < count; ++i) {
    const uint64_t off = readLe64(buf + 32ULL + i * 16ULL);
    const uint64_t len = readLe64(buf + 40ULL + i * 16ULL);
    if (len < kVrootHeaderEnvelopeBytes || off < tableEnd || off > totalBytes || len > totalBytes - off) {
      return Status::OutOfBounds;
    }
    for (uint64_t j = 0; j < i; ++j) {
      const uint64_t prevOff = uint64_t(out->entries[j].data - buf);
      const uint64_t prevEnd = prevOff + (out->entries[j].bytes - 1ULL);
      const uint64_t curEnd = off + (len - 1ULL);
      if (prevOff <= curEnd && off <= prevEnd) return Status::OutOfBounds;
    }
    out->entries[i].data = buf + off;
    out->entries[i].bytes = len;
    out->entries[i].imageBytes = readLe64(buf + off + 24ULL);
  }
  out->count = uint32_t(count);
  return Status::Ok;
}

inline void formatUuidUpper(const uint8_t uuid[16], char out[37]) {
  static const char kHex[] = "0123456789ABCDEF";
  unsigned at = 0;
  for (unsigned i = 0; i < 16U; ++i) {
    if (i == 4U || i == 6U || i == 8U || i == 10U) out[at++] = '-';
    out[at++] = kHex[uuid[i] >> 4];
    out[at++] = kHex[uuid[i] & 0x0fU];
  }
  out[at] = '\0';
}

inline void extractNvmeAscii(const uint8_t *src, size_t len, char *out, size_t outCap) {
  if (!out || outCap == 0U) return;
  out[0] = '\0';
  if (!src || len == 0U) return;
  size_t n = (len < outCap - 1U) ? len : (outCap - 1U);
  while (n > 0U && (src[n - 1U] == ' ' || src[n - 1U] == '\0')) --n;
  for (size_t i = 0; i < n; ++i) {
    const unsigned char c = src[i];
    out[i] = (c >= 0x20U && c <= 0x7eU) ? char(c) : '?';
  }
  out[n] = '\0';
}

// Carve the persistent Data overlay window strictly after SHNGROOT imageBytes,
// inside the "unixnu" fence, so overlay writes can never overlap OS/SystemOS/App.
inline Status openPersistentStoreSubFence(const ShngRootManifest &manifest,
                                          const LbaFence &unixnuFence,
                                          uint64_t storeBlocks4k,
                                          LbaFence *outStoreFence,
                                          uint64_t *outFirstAbsLba) {
  if (!outStoreFence || !outFirstAbsLba || !unixnuFence.armed) return Status::BadArgument;
  outStoreFence->disarm();
  *outFirstAbsLba = 0;
  if (unixnuFence.readOnly) return Status::ReadOnly;
  if (storeBlocks4k == 0U || storeBlocks4k > UINT64_MAX / kShngRootBlockBytes) {
    return Status::Overflow;
  }
  const uint64_t storeBytes = storeBlocks4k * kShngRootBlockBytes;
  const Status st = unixnuFence.subFenceBytes(manifest.storeBaseBytes, storeBytes,
                                              /*ro=*/false, outStoreFence);
  if (st != Status::Ok) return st;
  *outFirstAbsLba = outStoreFence->firstLba;
  return Status::Ok;
}

// Resolve persistent Data overlay mode:
// tegra-data-persist > sheng-data-persist > tegra-nvme-store > default 2 when native-ufs-root=1.
inline uint32_t resolveStoreMode(bool hasTegraPersist, uint32_t tegraPersist,
                                 bool hasShengPersist, uint32_t shengPersist,
                                 bool hasNvmeStore, uint32_t nvmeStore,
                                 bool nativeUfsRoot) {
  if (hasTegraPersist) return (tegraPersist <= 2U) ? tegraPersist : 0U;
  if (hasShengPersist) return (shengPersist <= 2U) ? shengPersist : 0U;
  if (hasNvmeStore) return (nvmeStore <= 2U) ? nvmeStore : 0U;
  return nativeUfsRoot ? 2U : 0U;
}

// Verify PCIe C4 APPL wrapper indicates PERST# is deasserted and LTSSM is enabled.
inline bool pcieC4ApplReady(uint32_t pinmux, uint32_t ctrl) {
  if (pinmux == 0xffffffffU && ctrl == 0xffffffffU) return false;
  return (pinmux & kPcieApplPinmuxPexRst) != 0U && (ctrl & kPcieApplCtrlLtssmEn) != 0U;
}

inline bool isValidNvmeCpuBar0(uint64_t bar0) {
  return bar0 >= kPcieC4MinCpuBar && bar0 <= UINT64_MAX - kNvmeBar0Size &&
         isAligned(bar0, kNvmePageSize);
}

// Translate PCI Type 1 Root Port DBI MEMORY_BASE (+0x20, low 16 bits) into CPU BAR0.
inline bool translatePcieC4DbiMemoryBase(uint16_t memBaseU16, uint64_t *outCpuBar0) {
  if (!outCpuBar0) return false;
  *outCpuBar0 = 0;
  const uint64_t busBase = uint64_t(memBaseU16 & 0xfff0U) << 16;
  if (busBase < kPcieC4MmioBusMin || busBase >= kPcieC4MmioBusMax) return false;
  const uint64_t offset = busBase - kPcieC4MmioBusMin;
  if (offset > UINT64_MAX - kNvmeBar0Base) return false;
  const uint64_t cpuBar0 = kNvmeBar0Base + offset;
  if (!isValidNvmeCpuBar0(cpuBar0)) return false;
  *outCpuBar0 = cpuBar0;
  return true;
}

// Translate UniXNU little-endian ADT /arm-io/nvme reg (<QQ) through /arm-io ranges (<QQQ).
inline bool translateAdtArmIoReg(const uint8_t *regBytes, size_t regLen,
                                 const uint8_t *rangesBytes, size_t rangesLen,
                                 uint64_t *outCpuBar0) {
  if (!outCpuBar0 || !regBytes || regLen < 16U) return false;
  *outCpuBar0 = 0;
  const uint64_t childAddr = readLe64(regBytes);
  const uint64_t size = readLe64(regBytes + 8);
  if (size < kNvmeBar0Size) return false;
  uint64_t cpuBar0 = 0;
  if (rangesBytes && rangesLen > 0U) {
    if ((rangesLen % 24U) != 0U) return false;
    bool matched = false;
    for (size_t off = 0; off < rangesLen; off += 24U) {
      const uint64_t childBase = readLe64(rangesBytes + off);
      const uint64_t parentBase = readLe64(rangesBytes + off + 8);
      const uint64_t span = readLe64(rangesBytes + off + 16);
      if (childAddr < childBase) continue;
      const uint64_t rel = childAddr - childBase;
      if (rel >= span || size > span - rel || rel > UINT64_MAX - parentBase) continue;
      cpuBar0 = parentBase + rel;
      matched = true;
      break;
    }
    if (!matched) return false;
  } else {
    cpuBar0 = childAddr;
  }
  if (!isValidNvmeCpuBar0(cpuBar0)) return false;
  *outCpuBar0 = cpuBar0;
  return true;
}

// Unified concurrent I/O slot table (shared by posted write-back writes and concurrent
// foreground reads/writes on ioQ). Tracks LBA ranges so non-overlapping reads/writes run
// concurrently in hardware (up to kIoQueueDepth), while overlapping posted writes order safely.
static constexpr uint32_t kMaxIoQueues = 4U;
static constexpr uint32_t kPostSlots = 4U; // per I/O queue (4 x 4 x 256 KiB = 4 MiB total)
static constexpr uint32_t kPostSlotBytes = 256U * 1024U;
static constexpr uint32_t kSmallDmaBytes = 16U * 1024U;
static constexpr uint32_t kStripeShift512 = 9U; // 256 KiB stripe on 512 B LBAs

inline uint32_t ioQueueForRange(uint64_t absLba, uint32_t lbaCount, uint32_t lbaBytes,
                                uint32_t numQueues, bool *outCrossStripe) {
  if (outCrossStripe) *outCrossStripe = false;
  if (numQueues <= 1U || !lbaCount) return 0U;
  const uint32_t shift = (lbaBytes == 4096U) ? 6U : kStripeShift512;
  const uint64_t b0 = absLba >> shift;
  const uint64_t b1 = (absLba + uint64_t(lbaCount - 1U)) >> shift;
  if (b0 != b1) {
    if (outCrossStripe) *outCrossStripe = true;
    return 0U;
  }
  return uint32_t(b0 % uint64_t(numQueues));
}

struct IoSlotTable {
  struct Slot {
    bool used = false;
    bool submitted = false;
    bool isPosted = false;
    bool done = false;
    bool ok = false;
    uint8_t postIdx = 0xffU;
    uint8_t stage = 0; // 1=small, 2=zc, 3=post, 4=submitted, 5=read_copy
    uint16_t cid = 0;
    uint64_t lba = 0;
    uint32_t count = 0;
  };
  Slot slots[kIoQueueDepth] = {};
  uint32_t inFlight = 0;
  uint32_t submittedCount = 0;
  uint32_t postedInFlight = 0;
  uint32_t postBufMask = 0;
  bool postFailed = false; // sticky: a posted write failed, unknown CID, or controller quiesced

  static bool rangesOverlap(uint64_t aLba, uint32_t aCnt, uint64_t bLba, uint32_t bCnt) {
    if (!aCnt || !bCnt) return false;
    const uint64_t aEnd = aLba <= UINT64_MAX - aCnt ? aLba + aCnt : UINT64_MAX;
    const uint64_t bEnd = bLba <= UINT64_MAX - bCnt ? bLba + bCnt : UINT64_MAX;
    return aLba < bEnd && bLba < aEnd;
  }

  bool overlapsPosted(uint64_t lba, uint32_t count) const {
    if (!postedInFlight || !count) return false;
    for (const Slot &s : slots) {
      if (s.used && s.isPosted && rangesOverlap(lba, count, s.lba, s.count)) return true;
    }
    return false;
  }

  bool allPostBufsUsed() const {
    return (postBufMask & ((1U << kPostSlots) - 1U)) == ((1U << kPostSlots) - 1U);
  }

  uint8_t allocPostBuf() {
    for (uint8_t i = 0; i < kPostSlots; ++i) {
      if (!(postBufMask & (1U << i))) {
        postBufMask |= (1U << i);
        return i;
      }
    }
    return 0xffU;
  }

  uint32_t allocSlot(bool isPosted, uint64_t lba, uint32_t count, uint8_t postIdx) {
    for (uint32_t i = 0; i < kIoQueueDepth; ++i) {
      Slot &s = slots[i];
      if (s.used) continue;
      s = {};
      s.used = true;
      s.isPosted = isPosted;
      s.postIdx = postIdx;
      s.lba = lba;
      s.count = count;
      ++inFlight;
      if (isPosted) ++postedInFlight;
      return i;
    }
    return kIoQueueDepth;
  }

  void markSubmitted(uint32_t idx, uint16_t cid) {
    if (idx >= kIoQueueDepth || !slots[idx].used || slots[idx].submitted) return;
    slots[idx].cid = cid;
    slots[idx].submitted = true;
    ++submittedCount;
  }

  void releaseSlot(uint32_t idx) {
    if (idx >= kIoQueueDepth || !slots[idx].used) return;
    Slot &s = slots[idx];
    if (s.submitted) --submittedCount;
    if (s.isPosted) {
      if (s.postIdx < kPostSlots) postBufMask &= ~(1U << s.postIdx);
      --postedInFlight;
    }
    s = {};
    --inFlight;
  }

  bool cidInUse(uint16_t cid) const {
    for (const Slot &s : slots) {
      if (s.used && s.submitted && s.cid == cid) return true;
    }
    return false;
  }

  bool completeCid(uint16_t cid, bool ok, uint32_t *outIdx, bool *outWasPosted) {
    if (outIdx) *outIdx = kIoQueueDepth;
    if (outWasPosted) *outWasPosted = false;
    for (uint32_t i = 0; i < kIoQueueDepth; ++i) {
      Slot &s = slots[i];
      if (!s.used || !s.submitted || s.cid != cid) continue;
      if (outIdx) *outIdx = i;
      if (outWasPosted) *outWasPosted = s.isPosted;
      if (s.isPosted) {
        if (!ok) postFailed = true;
        releaseSlot(i);
      } else {
        s.submitted = false;
        --submittedCount;
        s.ok = ok;
        __atomic_store_n(&s.done, true, __ATOMIC_RELEASE);
      }
      return true;
    }
    postFailed = true;
    return false;
  }

  uint32_t firstWaitingSubmittedSlot() const {
    for (uint32_t i = 0; i < kIoQueueDepth; ++i) {
      const Slot &s = slots[i];
      if (s.used && s.submitted && !s.isPosted && !s.done) return i;
    }
    return kIoQueueDepth;
  }

  void abandonAll() {
    for (uint32_t i = 0; i < kIoQueueDepth; ++i) {
      Slot &s = slots[i];
      if (!s.used) continue;
      if (s.isPosted) {
        if (s.postIdx < kPostSlots) postBufMask &= ~(1U << s.postIdx);
        s = {};
      } else {
        s.submitted = false;
        s.ok = false;
        __atomic_store_n(&s.done, true, __ATOMIC_RELEASE);
      }
    }
    submittedCount = 0;
    postedInFlight = 0;
    postBufMask = 0;
    uint32_t rem = 0;
    for (const Slot &s : slots) if (s.used) ++rem;
    inFlight = rem;
    postFailed = true;
  }
};

} // namespace tegra_nvme
