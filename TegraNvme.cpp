// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bare-metal NVMe 1.4 driver for Jetson AGX Orin 64G (WD Blue SN580 500GB,
// PCI 0004:01:00.0, BAR0 0x2428000000..0x2428003fff, SMMU-500 0x12000000 sid 0x13).
//
// Security/safety invariants:
//   1. Never assume SMMU-500 left stream 0x13 bypassed; inspect IDR0/sCR0/GFSR/SMR/S2CR.
//      Only opt into explicit bypass programming when boot-arg tegra-nvme-smmu-bypass=1
//      is supplied; otherwise require firmware bypass or ArmSmmu4K stage-1 translation.
//   2. Parse primary and backup GPT headers read-only, locate the unique "unixnu"
//      partition (p18, 710434816..976773119 on 512B disk), and hard-fence ALL I/O
//      within [firstLba, lastLba]. Writes to anything outside the persistent Data
//      overlay sub-fence (after SHNGROOT imageBytes inside "unixnu") fail hard.
//   3. Publish read-only IOBlockStorageDevice windows for macos-27.3-26C5035r
//      ("OS", "SystemOS", "App") and export the exact native_ufs_store_* interface
//      consumed by UniXNU RamBlock/NativeRamBlock.cpp.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOStorageDeviceCharacteristics.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/crypto/sha2.h>
#include <pexpert/pexpert.h>

#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
#include "verified_root.h"
extern "C" {
extern const struct vr_crypto vr_xnu_crypto;
extern const uint8_t verified_root_key[VR_KEY_BYTES];
}
#endif

#include "TegraNvmeCore.h"

namespace {

using namespace tegra_nvme;

inline size_t dcacheLineSize() {
#if defined(__aarch64__)
  uint64_t ctr = 0;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  const unsigned shift = static_cast<unsigned>((ctr >> 16) & 0xfU);
  return 4ULL << shift;
#else
  return 64U;
#endif
}

inline void dcacheCleanRange(const void *ptr, size_t bytes) {
  if (!ptr || !bytes) return;
#if defined(__aarch64__)
  const size_t line = dcacheLineSize();
  uintptr_t cur = reinterpret_cast<uintptr_t>(ptr) & ~(line - 1U);
  const uintptr_t end = reinterpret_cast<uintptr_t>(ptr) + bytes;
  for (; cur < end; cur += line) {
    __asm__ volatile("dc cvac, %0" : : "r"(cur) : "memory");
  }
#else
  (void)ptr;
  (void)bytes;
#endif
  dmaDoorbellBarrier();
}

inline void dcacheCleanInvalidateRange(void *ptr, size_t bytes) {
  if (!ptr || !bytes) return;
#if defined(__aarch64__)
  const size_t line = dcacheLineSize();
  uintptr_t cur = reinterpret_cast<uintptr_t>(ptr) & ~(line - 1U);
  const uintptr_t end = reinterpret_cast<uintptr_t>(ptr) + bytes;
  for (; cur < end; cur += line) {
    __asm__ volatile("dc civac, %0" : : "r"(cur) : "memory");
  }
#else
  (void)ptr;
  (void)bytes;
#endif
  dmaFullBarrier();
}

inline void xnuSha256(const void *data, size_t len, uint8_t out[32]) {
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  SHA256_Update(&ctx, data, len);
  SHA256_Final(out, &ctx);
}

struct MmIoContext {
  volatile uint8_t *base;
  size_t bytes;
};

int smmuRead32(void *cookie, size_t offset, uint32_t *out) {
  MmIoContext *ctx = static_cast<MmIoContext *>(cookie);
  if (!ctx || !ctx->base || !out || offset > ctx->bytes - 4U || (offset & 3U)) return -1;
  *out = *reinterpret_cast<volatile uint32_t *>(ctx->base + offset);
  return 0;
}

int smmuWrite32(void *cookie, size_t offset, uint32_t value) {
  MmIoContext *ctx = static_cast<MmIoContext *>(cookie);
  if (!ctx || !ctx->base || offset > ctx->bytes - 4U || (offset & 3U)) return -1;
  *reinterpret_cast<volatile uint32_t *>(ctx->base + offset) = value;
  dmaFullBarrier();
  return 0;
}

int smmuBarrier(void *) {
  dmaFullBarrier();
  return 0;
}

struct QueueState {
  IOBufferMemoryDescriptor *sqDesc = nullptr;
  IOBufferMemoryDescriptor *cqDesc = nullptr;
  uint8_t *sqVirt = nullptr;
  uint8_t *cqVirt = nullptr;
  uint64_t sqPhys = 0;
  uint64_t cqPhys = 0;
  uint16_t qid = 0;
  uint16_t depth = 0;
  uint16_t sqTail = 0;
  uint16_t cqHead = 0;
  uint8_t cqPhase = 1;
  uint16_t nextCid = 1;
  uint32_t sqDoorbellOff = 0;
  uint32_t cqDoorbellOff = 0;
};

constexpr size_t kBounceBytes = 64ULL << 10; // 64 KiB bounce buffer for unaligned I/O
constexpr uint32_t kDefaultTimeoutMs = 5000U;
constexpr size_t kSmmuMapBytes = 0x10000U;
constexpr const char *kMacOsWindows[] = {"OS", "SystemOS", "App"};

} // namespace

// Exact ABI struct shared with UniXNU/drivers/RamBlock/NativeRamBlock.cpp:46.
extern "C" {
struct NativeUfsStoreRun {
  uint64_t rel;
  uint32_t blocks;
  void *dst;
};

unsigned native_ufs_store_mode(void);
int native_ufs_store_open(uint64_t blocks, uint64_t *first_lba, const char **why);
int native_ufs_store_read(uint64_t rel, uint32_t blocks, void *dst);
int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count);
int native_ufs_store_write(uint64_t rel, uint32_t blocks, const void *src);
int native_ufs_store_write_cached(uint64_t rel, uint32_t blocks, const void *src);
int native_ufs_store_sync(void);
unsigned native_ufs_store_gpt_check(void);

volatile uint32_t tegra_nvme_ready = 0;
volatile uint32_t tegra_nvme_smmu_action = 0xffU;
volatile uint32_t tegra_nvme_lba_bytes = 0;
volatile uint64_t tegra_nvme_unixnu_first_lba = 0;
volatile uint64_t tegra_nvme_unixnu_last_lba = 0;
volatile uint64_t tegra_nvme_store_first_lba = 0;
volatile uint64_t tegra_nvme_store_blocks_4k = 0;
volatile uint64_t tegra_nvme_reads = 0;
volatile uint64_t tegra_nvme_writes = 0;
volatile uint64_t tegra_nvme_flushes = 0;
volatile uint64_t tegra_nvme_fence_rejects = 0;
volatile uint32_t tegra_nvme_windows_published = 0;
}

class TegraNvmeWindowDevice;

class TegraNvmeController : public IOService {
  OSDeclareDefaultStructors(TegraNvmeController)

  IOMemoryMap *barMap = nullptr;
  IOMemoryMap *smmuMap = nullptr;
  volatile uint8_t *regs = nullptr;
  size_t barBytes = 0;
  uint64_t cap = 0;
  uint32_t dstrd = 0;
  uint32_t mpsMin = 0;
  uint32_t timeoutMs = kDefaultTimeoutMs;
  uint64_t maxTransferBytes = kMaxTransferBytes;
  uint64_t totalDiskLbas = 0;
  uint32_t lbaBytes = 0;
  uint32_t nsid = 1;

  IOLock *ioLock = nullptr;
  QueueState adminQ;
  QueueState ioQ;
  IOBufferMemoryDescriptor *scratchDesc = nullptr;
  uint8_t *scratchVirt = nullptr;
  uint64_t scratchPhys = 0;
  IOBufferMemoryDescriptor *prpPoolDesc = nullptr;
  uint8_t *prpPoolVirt = nullptr;
  uint64_t prpPoolPhys = 0;
  IOBufferMemoryDescriptor *bounceDesc = nullptr;
  uint8_t *bounceVirt = nullptr;
  uint64_t bouncePhys = 0;

  LbaFence unixnuFence;
  LbaFence storeFence;
  GptPartition unixnuPart = {};
  ShngRootManifest manifest = {};
  bool online = false;
  bool storeOpen = false;
  unsigned storeMode = 0;
  TegraNvmeWindowDevice *windowDevices[kShngRootMaxWindows] = {};

  uint32_t readReg32(uint32_t offset) const {
    return *reinterpret_cast<volatile uint32_t *>(regs + offset);
  }
  uint64_t readReg64(uint32_t offset) const {
    const uint64_t lo = readReg32(offset);
    const uint64_t hi = readReg32(offset + 4U);
    return lo | (hi << 32);
  }
  void writeReg32(uint32_t offset, uint32_t value) const {
    *reinterpret_cast<volatile uint32_t *>(regs + offset) = value;
    dmaDoorbellBarrier();
  }
  void writeReg64(uint32_t offset, uint64_t value) const {
    writeReg32(offset, static_cast<uint32_t>(value));
    writeReg32(offset + 4U, static_cast<uint32_t>(value >> 32));
  }

  bool allocContig(size_t bytes, IOBufferMemoryDescriptor **outDesc, uint8_t **outVirt, uint64_t *outPhys);
  bool setupQueue(QueueState &q, uint16_t qid, uint16_t depth);
  void freeQueue(QueueState &q);
  bool waitReady(bool wantReady, uint32_t limitMs);
  void quiesceLocked();
  bool submitAndPollLocked(QueueState &q, const Sqe &sqe, Cqe *outCqe);
  bool submitReadRawForGptInitLocked(uint64_t absLba, uint32_t count, void *dst);
  bool submitIoLbaLocked(bool isWrite, bool fua, uint64_t absLba, uint32_t count,
                         const PhysSegment *segs, size_t segCount, uint64_t totalBytes,
                         uint32_t slotIdx, bool requireStoreFence);
  bool transferBounceLocked(const LbaFence &fence, uint64_t absLba, uint64_t bytes,
                            bool isWrite, bool fua, uint8_t *cur, bool requireStoreFence);
  bool transferFenceBytesLocked(const LbaFence &fence, uint64_t relOffset, uint64_t bytes,
                                bool isWrite, bool fua, void *buf, bool requireStoreFence);
  bool submitBatchReadLocked(const NativeUfsStoreRun *runs, uint32_t count);
  bool verifySmmu();
  bool initController();
  bool discoverGptAndFence();
  bool loadManifest();
  void publishWindows();
  unsigned checkGptIntactLocked();

public:
  bool start(IOService *provider) override;
  void stop(IOService *provider) override;
  void free() override;

  bool readWindowBytes(const ShngRootEntry &entry, uint64_t relOffset, uint64_t bytes, void *dst);
  unsigned getStoreMode() const { return online ? storeMode : 0U; }
  int openStore(uint64_t blocks4k, uint64_t *firstLba, const char **why);
  int readStore(uint64_t rel4k, uint32_t blocks4k, void *dst);
  int readStoreVector(const NativeUfsStoreRun *runs, uint32_t count);
  int writeStore(uint64_t rel4k, uint32_t blocks4k, const void *src, bool fua);
  int syncStore();
  unsigned gptCheck();
};

OSDefineMetaClassAndStructors(TegraNvmeController, IOService)

static TegraNvmeController *gController = nullptr;

class TegraNvmeWindowDevice : public IOBlockStorageDevice {
  OSDeclareDefaultStructors(TegraNvmeWindowDevice)
  TegraNvmeController *controller = nullptr;
  ShngRootEntry entry = {};
  bool online = false;

public:
  bool initWithWindow(TegraNvmeController *ctrl, const ShngRootEntry &win);
  bool start(IOService *provider) override;
  void stop(IOService *provider) override;
  const char *windowName() const { return entry.name; }

  IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
  IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
  UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
  char *getVendorString() override { return const_cast<char *>("UniXNU"); }
  char *getProductString() override { return entry.name; }
  char *getRevisionString() override { return const_cast<char *>("1.0"); }
  char *getAdditionalDeviceInfoString() override {
    return const_cast<char *>("Tegra234 NVMe fenced read-only window");
  }
  IOReturn reportBlockSize(UInt64 *value) override {
    if (!value) return kIOReturnBadArgument;
    *value = 512;
    return kIOReturnSuccess;
  }
  IOReturn reportEjectability(bool *value) override {
    if (!value) return kIOReturnBadArgument;
    *value = false;
    return kIOReturnSuccess;
  }
  IOReturn reportMaxValidBlock(UInt64 *value) override {
    if (!value || entry.size < 512) return kIOReturnNotReady;
    *value = (entry.size / 512ULL) - 1ULL;
    return kIOReturnSuccess;
  }
  IOReturn reportMediaState(bool *present, bool *changed) override {
    if (!present) return kIOReturnBadArgument;
    *present = online;
    if (changed) *changed = false;
    return kIOReturnSuccess;
  }
  IOReturn reportRemovability(bool *value) override {
    if (!value) return kIOReturnBadArgument;
    *value = false;
    return kIOReturnSuccess;
  }
  IOReturn reportWriteProtection(bool *value) override {
    if (!value) return kIOReturnBadArgument;
    *value = true;
    return kIOReturnSuccess;
  }
  IOReturn doSynchronizeCache() override { return online ? kIOReturnSuccess : kIOReturnNotReady; }
  IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return doSynchronizeCache(); }
  IOReturn getWriteCacheState(bool *value) override {
    if (!value) return kIOReturnBadArgument;
    *value = false;
    return kIOReturnSuccess;
  }
  IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
  IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                            IOStorageAttributes *, IOStorageCompletion *completion) override;
};

OSDefineMetaClassAndStructors(TegraNvmeWindowDevice, IOBlockStorageDevice)

bool TegraNvmeWindowDevice::initWithWindow(TegraNvmeController *ctrl, const ShngRootEntry &win) {
  if (!ctrl || !IOBlockStorageDevice::init()) return false;
  controller = ctrl;
  entry = win;
  return true;
}

bool TegraNvmeWindowDevice::start(IOService *provider) {
  if (!IOBlockStorageDevice::start(provider) || !controller) return false;
  setProperty("UnixnuWindow", entry.name);
  setProperty("Role", entry.name);
  OSDictionary *chars = OSDictionary::withCapacity(1);
  OSString *ssd = OSString::withCString(kIOPropertyMediumTypeSolidStateKey);
  if (chars && ssd && chars->setObject(kIOPropertyMediumTypeKey, ssd)) {
    setProperty(kIOPropertyDeviceCharacteristicsKey, chars);
  }
  OSSafeReleaseNULL(ssd);
  OSSafeReleaseNULL(chars);

  static const struct { const char *key; uint64_t value; } kLimits[] = {
    {kIOMaximumBlockCountReadKey, kMaxTransferBytes / 512ULL},
    {kIOMaximumByteCountReadKey, kMaxTransferBytes},
    {kIOMaximumSegmentCountReadKey, kMaxTransferBytes / kNvmePageSize},
  };
  for (const auto &lim : kLimits) {
    if (OSNumber *n = OSNumber::withNumber(lim.value, 64)) {
      setProperty(lim.key, n);
      n->release();
    }
  }
  online = true;
  registerService();
  return true;
}

void TegraNvmeWindowDevice::stop(IOService *provider) {
  online = false;
  IOBlockStorageDevice::stop(provider);
}

IOReturn TegraNvmeWindowDevice::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                                                 IOStorageAttributes *, IOStorageCompletion *completion) {
  if (!buffer || !completion || !completion->action || !count) return kIOReturnBadArgument;
  if (!online || !controller) return kIOReturnNotReady;
  if (buffer->getDirection() != kIODirectionIn) return kIOReturnNotWritable;
  const uint64_t totalBlocks = entry.size / 512ULL;
  if (block >= totalBlocks || count > totalBlocks - block) return kIOReturnBadArgument;
  const uint64_t bytes = count * 512ULL;
  if (buffer->getLength() < bytes) return kIOReturnBadArgument;

  uint8_t *tmp = static_cast<uint8_t *>(IOMalloc(bytes < kMaxTransferBytes ? bytes : kMaxTransferBytes));
  if (!tmp) return kIOReturnNoMemory;
  const size_t tmpCap = size_t(bytes < kMaxTransferBytes ? bytes : kMaxTransferBytes);
  uint64_t done = 0;
  IOReturn status = kIOReturnSuccess;
  while (done < bytes) {
    const uint64_t chunk = (bytes - done < tmpCap) ? (bytes - done) : tmpCap;
    if (!controller->readWindowBytes(entry, block * 512ULL + done, chunk, tmp)) {
      status = kIOReturnIOError;
      break;
    }
    const uint64_t copied = buffer->writeBytes(done, tmp, chunk);
    done += copied;
    if (copied != chunk) {
      status = kIOReturnIOError;
      break;
    }
  }
  IOFree(tmp, tmpCap);
  completion->action(completion->target, completion->parameter, status, done);
  return kIOReturnSuccess;
}

bool TegraNvmeController::allocContig(size_t bytes, IOBufferMemoryDescriptor **outDesc,
                                      uint8_t **outVirt, uint64_t *outPhys) {
  if (!outDesc || !outVirt || !outPhys) return false;
  const size_t allocBytes = (bytes + kCpuPageSize16K - 1U) & ~size_t(kCpuPageSize16K - 1U);
  const IOOptionBits opts = static_cast<IOOptionBits>(kIODirectionInOut) |
                            static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous);
  IOBufferMemoryDescriptor *desc =
      IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, opts, allocBytes, kCpuPageSize16K);
  if (!desc) return false;
  IOByteCount segLen = 0;
  const uint64_t phys = desc->getPhysicalSegment(0, &segLen);
  uint8_t *virt = static_cast<uint8_t *>(desc->getBytesNoCopy());
  if (!phys || !virt || segLen < allocBytes || !isAligned(phys, kNvmePageSize)) {
    desc->release();
    return false;
  }
  bzero(virt, allocBytes);
  dcacheCleanInvalidateRange(virt, allocBytes);
  *outDesc = desc;
  *outVirt = virt;
  *outPhys = phys;
  return true;
}

void TegraNvmeController::freeQueue(QueueState &q) {
  OSSafeReleaseNULL(q.sqDesc);
  OSSafeReleaseNULL(q.cqDesc);
  q = {};
}

bool TegraNvmeController::setupQueue(QueueState &q, uint16_t qid, uint16_t depth) {
  freeQueue(q);
  uint32_t sqDb = 0, cqDb = 0;
  if (!doorbellOffset(qid, false, dstrd, barBytes, &sqDb) ||
      !doorbellOffset(qid, true, dstrd, barBytes, &cqDb)) {
    return false;
  }
  if (!allocContig(size_t(depth) * sizeof(Sqe), &q.sqDesc, &q.sqVirt, &q.sqPhys) ||
      !allocContig(size_t(depth) * sizeof(Cqe), &q.cqDesc, &q.cqVirt, &q.cqPhys)) {
    freeQueue(q);
    return false;
  }
  q.qid = qid;
  q.depth = depth;
  q.sqTail = 0;
  q.cqHead = 0;
  q.cqPhase = 1;
  q.nextCid = 1;
  q.sqDoorbellOff = sqDb;
  q.cqDoorbellOff = cqDb;
  return true;
}

bool TegraNvmeController::waitReady(bool wantReady, uint32_t limitMs) {
  uint64_t deadline = 0;
  clock_interval_to_deadline(limitMs, kMillisecondScale, &deadline);
  for (;;) {
    const uint32_t csts = readReg32(kRegCsts);
    if (csts & kCstsCfs) return false;
    if (((csts & kCstsRdy) != 0U) == wantReady) return true;
    if (mach_absolute_time() >= deadline) return false;
    IODelay(10);
  }
}

void TegraNvmeController::quiesceLocked() {
  online = false;
  storeOpen = false;
  tegra_nvme_ready = 0;
  if (!regs) return;
  const uint32_t cc = readReg32(kRegCc);
  if (cc & kCcEn) {
    writeReg32(kRegCc, cc & ~kCcEn);
    (void)waitReady(false, timeoutMs);
  }
}

bool TegraNvmeController::submitAndPollLocked(QueueState &q, const Sqe &sqe, Cqe *outCqe) {
  const uint16_t tail = q.sqTail;
  Sqe *slot = reinterpret_cast<Sqe *>(q.sqVirt) + tail;
  *slot = sqe;
  dcacheCleanRange(slot, sizeof(Sqe));
  q.sqTail = uint16_t((tail + 1U) % q.depth);
  dmaDoorbellBarrier();
  writeReg32(q.sqDoorbellOff, q.sqTail);

  uint64_t deadline = 0;
  clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
  Cqe *cqe = reinterpret_cast<Cqe *>(q.cqVirt) + q.cqHead;
  for (;;) {
    dcacheCleanInvalidateRange(cqe, sizeof(Cqe));
    const Cqe snap = *cqe;
    if (snap.phase() == q.cqPhase) {
      dmaCompletionBarrier();
      q.cqHead = uint16_t((q.cqHead + 1U) % q.depth);
      if (q.cqHead == 0U) q.cqPhase ^= 1U;
      writeReg32(q.cqDoorbellOff, q.cqHead);
      if (outCqe) *outCqe = snap;
      return snap.cid == sqe.cid && snap.ok();
    }
    if (mach_absolute_time() >= deadline) {
      // Quiesce controller on timeout so a late completion cannot desynchronize queue state.
      quiesceLocked();
      return false;
    }
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#endif
    IODelay(2);
  }
}

// Read-only path reserved exclusively for reading GPT header/entries before the
// "unixnu" fence is armed. Never encodes or permits a write opcode.
bool TegraNvmeController::submitReadRawForGptInitLocked(uint64_t absLba, uint32_t count, void *dst) {
  if (!dst || !count || !lbaBytes) return false;
  if (totalDiskLbas && (absLba >= totalDiskLbas || uint64_t(count) > totalDiskLbas - absLba)) {
    return false;
  }
  const uint64_t bytes = uint64_t(count) * uint64_t(lbaBytes);
  if (bytes > kBounceBytes) return false;
  dcacheCleanInvalidateRange(bounceVirt, bytes);
  uint8_t *prpVirt[kMaxPrpListPages];
  uint64_t prpPhys[kMaxPrpListPages];
  for (uint32_t i = 0; i < kMaxPrpListPages; ++i) {
    prpVirt[i] = prpPoolVirt + size_t(i) * kNvmePageSize;
    prpPhys[i] = prpPoolPhys + size_t(i) * kNvmePageSize;
  }
  const PhysSegment seg = {bouncePhys, bytes};
  PrpResult prp = {};
  if (buildPrpList(&seg, 1, bytes, maxTransferBytes, prpVirt, prpPhys, kMaxPrpListPages, &prp) != Status::Ok) {
    return false;
  }
  for (uint32_t i = 0; i < prp.listPagesUsed; ++i) {
    dcacheCleanRange(prpVirt[i], kNvmePageSize);
  }
  Sqe sqe = {};
  const uint16_t cid = ioQ.nextCid++;
  if (!encodeReadWriteSqe(cid, nsid, /*isWrite=*/false, /*fua=*/false, absLba, count, prp.prp1, prp.prp2, &sqe)) {
    return false;
  }
  Cqe cqe = {};
  if (!submitAndPollLocked(ioQ, sqe, &cqe)) return false;
  dcacheCleanInvalidateRange(bounceVirt, bytes);
  memcpy(dst, bounceVirt, bytes);
  return true;
}

// Second-layer hard fence inside the SQE submission function itself.
bool TegraNvmeController::submitIoLbaLocked(bool isWrite, bool fua, uint64_t absLba, uint32_t count,
                                            const PhysSegment *segs, size_t segCount, uint64_t totalBytes,
                                            uint32_t slotIdx, bool requireStoreFence) {
  if (unixnuFence.checkAbsolute(absLba, count, isWrite) != Status::Ok) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  if (isWrite && (!requireStoreFence || storeFence.checkAbsolute(absLba, count, true) != Status::Ok)) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  if (slotIdx >= kIoQueueDepth) return false;
  uint8_t *prpVirt[kMaxPrpListPages];
  uint64_t prpPhys[kMaxPrpListPages];
  const size_t baseOff = size_t(slotIdx) * kMaxPrpListPages * kNvmePageSize;
  for (uint32_t i = 0; i < kMaxPrpListPages; ++i) {
    prpVirt[i] = prpPoolVirt + baseOff + size_t(i) * kNvmePageSize;
    prpPhys[i] = prpPoolPhys + baseOff + size_t(i) * kNvmePageSize;
  }
  PrpResult prp = {};
  if (buildPrpList(segs, segCount, totalBytes, maxTransferBytes, prpVirt, prpPhys, kMaxPrpListPages, &prp) != Status::Ok) {
    return false;
  }
  for (uint32_t i = 0; i < prp.listPagesUsed; ++i) {
    dcacheCleanRange(prpVirt[i], kNvmePageSize);
  }
  Sqe sqe = {};
  const uint16_t cid = ioQ.nextCid++;
  if (!encodeReadWriteSqe(cid, nsid, isWrite, fua, absLba, count, prp.prp1, prp.prp2, &sqe)) {
    return false;
  }
  Cqe cqe = {};
  const bool ok = submitAndPollLocked(ioQ, sqe, &cqe);
  if (ok) {
    if (isWrite) __atomic_fetch_add(&tegra_nvme_writes, 1, __ATOMIC_RELAXED);
    else __atomic_fetch_add(&tegra_nvme_reads, 1, __ATOMIC_RELAXED);
  }
  return ok;
}

bool TegraNvmeController::transferBounceLocked(const LbaFence &fence, uint64_t absLba, uint64_t bytes,
                                               bool isWrite, bool fua, uint8_t *cur, bool requireStoreFence) {
  uint64_t done = 0;
  while (done < bytes) {
    uint64_t chunk = bytes - done;
    if (chunk > kBounceBytes) chunk = kBounceBytes;
    if (chunk > maxTransferBytes) chunk = maxTransferBytes;
    const uint64_t chunkLbas = chunk / uint64_t(lbaBytes);
    if (!chunkLbas || chunkLbas > 65536ULL) return false;
    const uint64_t curLba = absLba + done / uint64_t(lbaBytes);
    if (fence.checkAbsolute(curLba, chunkLbas, isWrite) != Status::Ok) {
      __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
      return false;
    }
    if (isWrite) {
      memcpy(bounceVirt, cur + done, chunk);
      dcacheCleanRange(bounceVirt, chunk);
    } else {
      dcacheCleanInvalidateRange(bounceVirt, chunk);
    }
    const PhysSegment seg = {bouncePhys, chunk};
    if (!submitIoLbaLocked(isWrite, fua, curLba, uint32_t(chunkLbas), &seg, 1, chunk, 0, requireStoreFence)) {
      return false;
    }
    if (!isWrite) {
      dcacheCleanInvalidateRange(bounceVirt, chunk);
      memcpy(cur + done, bounceVirt, chunk);
    }
    done += chunk;
  }
  return true;
}

bool TegraNvmeController::transferFenceBytesLocked(const LbaFence &fence, uint64_t relOffset, uint64_t bytes,
                                                   bool isWrite, bool fua, void *buf, bool requireStoreFence) {
  if (!buf || !bytes) return false;
  uint64_t absLba = 0, totalLbas = 0;
  if (fence.translateBytes(relOffset, bytes, isWrite, &absLba, &totalLbas) != Status::Ok) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  uint8_t *cur = static_cast<uint8_t *>(buf);

  // Zero-copy PRP fast path for 4 KiB-aligned buffers up to maxTransferBytes (4 MiB).
  // Handles physically discontiguous 16 KiB CPU pages via buildPrpList().
  const uintptr_t addr = reinterpret_cast<uintptr_t>(cur);
  if (isAligned(addr, kNvmePageSize) && isAligned(bytes, lbaBytes)) {
    const IODirection dir = isWrite ? kIODirectionOut : kIODirectionIn;
    IOMemoryDescriptor *desc = IOMemoryDescriptor::withAddressRange(addr, bytes, dir, kernel_task);
    if (desc) {
      if (desc->prepare(dir) == kIOReturnSuccess) {
        bool ok = true;
        uint64_t done = 0;
        while (ok && done < bytes) {
          uint64_t chunk = bytes - done;
          if (chunk > maxTransferBytes) chunk = maxTransferBytes;
          const uint64_t maxByNlb = 65536ULL * uint64_t(lbaBytes);
          if (chunk > maxByNlb) chunk = maxByNlb;
          const uint64_t chunkLbas = chunk / uint64_t(lbaBytes);

          // Collect physical segments covering [done, done + chunk).
          constexpr size_t kMaxSegs = 256U; // 256 * 16 KiB = 4 MiB worst-case scatter
          PhysSegment segs[kMaxSegs];
          size_t segCount = 0;
          uint64_t gathered = 0;
          while (gathered < chunk && segCount < kMaxSegs) {
            IOByteCount segLen = 0;
            const uint64_t pa = desc->getPhysicalSegment(done + gathered, &segLen, kIOMemoryMapperNone);
            if (!pa || !segLen) break;
            const uint64_t take = (segLen < (chunk - gathered)) ? segLen : (chunk - gathered);
            segs[segCount++] = {pa, take};
            gathered += take;
          }

          if (gathered == chunk) {
            if (isWrite) dcacheCleanRange(cur + done, chunk);
            else dcacheCleanInvalidateRange(cur + done, chunk);
            if (submitIoLbaLocked(isWrite, fua, absLba + done / uint64_t(lbaBytes),
                                  uint32_t(chunkLbas), segs, segCount, chunk, 0, requireStoreFence)) {
              if (!isWrite) dcacheCleanInvalidateRange(cur + done, chunk);
            } else {
              ok = false;
            }
          } else {
            ok = transferBounceLocked(fence, absLba + done / uint64_t(lbaBytes), chunk,
                                      isWrite, fua, cur + done, requireStoreFence);
          }
          done += chunk;
        }
        (void)desc->complete(dir);
        desc->release();
        return ok;
      }
      desc->release();
    }
  }
  return transferBounceLocked(fence, absLba, bytes, isWrite, fua, cur, requireStoreFence);
}

bool TegraNvmeController::submitBatchReadLocked(const NativeUfsStoreRun *runs, uint32_t count) {
  if (!runs || !count || !storeOpen) return false;
  // Validate every run against both storeFence and unixnuFence before posting any SQE.
  for (uint32_t i = 0; i < count; ++i) {
    const NativeUfsStoreRun &r = runs[i];
    if (!r.dst || !r.blocks || r.rel > UINT64_MAX / kShngRootBlockBytes ||
        uint64_t(r.blocks) > UINT64_MAX / kShngRootBlockBytes) {
      return false;
    }
    const uint64_t bytes = uint64_t(r.blocks) * kShngRootBlockBytes;
    uint64_t absLba = 0, lbaCount = 0;
    if (storeFence.translateBytes(r.rel * kShngRootBlockBytes, bytes, false, &absLba, &lbaCount) != Status::Ok ||
        unixnuFence.checkAbsolute(absLba, lbaCount, false) != Status::Ok) {
      __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
      return false;
    }
  }
  uint32_t nextIdx = 0;
  while (nextIdx < count) {
    struct SlotReq {
      uint16_t cid;
      uint32_t runIdx;
      uint64_t bytes;
      IOMemoryDescriptor *desc;
      bool done;
      bool ok;
    } inflight[kIoQueueDepth] = {};

    const uint32_t maxBatch = uint32_t(ioQ.depth > 1U ? ioQ.depth - 1U : 1U);
    uint32_t posted = 0;
    while (nextIdx + posted < count && posted < maxBatch) {
      const NativeUfsStoreRun &r = runs[nextIdx + posted];
      const uint64_t bytes = uint64_t(r.blocks) * kShngRootBlockBytes;
      if (bytes > maxTransferBytes || !isAligned(reinterpret_cast<uintptr_t>(r.dst), kNvmePageSize)) {
        break; // fall back to single-run transfer for this run
      }
      uint64_t absLba = 0, lbaCount = 0;
      if (storeFence.translateBytes(r.rel * kShngRootBlockBytes, bytes, false, &absLba, &lbaCount) != Status::Ok ||
          lbaCount > 65536ULL) {
        break;
      }
      IOMemoryDescriptor *desc =
          IOMemoryDescriptor::withAddressRange(reinterpret_cast<uintptr_t>(r.dst), bytes, kIODirectionIn, kernel_task);
      if (!desc || desc->prepare(kIODirectionIn) != kIOReturnSuccess) {
        OSSafeReleaseNULL(desc);
        break;
      }
      constexpr size_t kMaxSegs = 256U; // covers 4 MiB of 16 KiB CPU pages; falls back if >256 4K segments
      PhysSegment segs[kMaxSegs];
      size_t segCount = 0;
      uint64_t gathered = 0;
      while (gathered < bytes && segCount < kMaxSegs) {
        IOByteCount segLen = 0;
        const uint64_t pa = desc->getPhysicalSegment(gathered, &segLen, kIOMemoryMapperNone);
        if (!pa || !segLen) break;
        const uint64_t take = (segLen < (bytes - gathered)) ? segLen : (bytes - gathered);
        segs[segCount++] = {pa, take};
        gathered += take;
      }
      if (gathered != bytes) {
        (void)desc->complete(kIODirectionIn);
        desc->release();
        break;
      }
      uint8_t *prpVirt[kMaxPrpListPages];
      uint64_t prpPhys[kMaxPrpListPages];
      const size_t baseOff = size_t(posted) * kMaxPrpListPages * kNvmePageSize;
      for (uint32_t p = 0; p < kMaxPrpListPages; ++p) {
        prpVirt[p] = prpPoolVirt + baseOff + size_t(p) * kNvmePageSize;
        prpPhys[p] = prpPoolPhys + baseOff + size_t(p) * kNvmePageSize;
      }
      PrpResult prp = {};
      if (buildPrpList(segs, segCount, bytes, maxTransferBytes, prpVirt, prpPhys, kMaxPrpListPages, &prp) != Status::Ok) {
        (void)desc->complete(kIODirectionIn);
        desc->release();
        break;
      }
      for (uint32_t p = 0; p < prp.listPagesUsed; ++p) {
        dcacheCleanRange(prpVirt[p], kNvmePageSize);
      }
      dcacheCleanInvalidateRange(r.dst, bytes);

      const uint16_t cid = ioQ.nextCid++;
      Sqe sqe = {};
      if (!encodeReadWriteSqe(cid, nsid, false, false, absLba, uint32_t(lbaCount), prp.prp1, prp.prp2, &sqe)) {
        (void)desc->complete(kIODirectionIn);
        desc->release();
        break;
      }
      Sqe *slot = reinterpret_cast<Sqe *>(ioQ.sqVirt) + ioQ.sqTail;
      *slot = sqe;
      dcacheCleanRange(slot, sizeof(Sqe));
      ioQ.sqTail = uint16_t((ioQ.sqTail + 1U) % ioQ.depth);
      inflight[posted] = {cid, nextIdx + posted, bytes, desc, false, false};
      ++posted;
    }

    if (posted > 0U) {
      dmaDoorbellBarrier();
      writeReg32(ioQ.sqDoorbellOff, ioQ.sqTail);
      uint64_t deadline = 0;
      clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
      uint32_t reaped = 0;
      bool timedOut = false;
      while (reaped < posted) {
        Cqe *cqe = reinterpret_cast<Cqe *>(ioQ.cqVirt) + ioQ.cqHead;
        dcacheCleanInvalidateRange(cqe, sizeof(Cqe));
        const Cqe snap = *cqe;
        if (snap.phase() == ioQ.cqPhase) {
          dmaCompletionBarrier();
          ioQ.cqHead = uint16_t((ioQ.cqHead + 1U) % ioQ.depth);
          if (ioQ.cqHead == 0U) ioQ.cqPhase ^= 1U;
          writeReg32(ioQ.cqDoorbellOff, ioQ.cqHead);
          for (uint32_t i = 0; i < posted; ++i) {
            if (!inflight[i].done && inflight[i].cid == snap.cid) {
              inflight[i].done = true;
              inflight[i].ok = snap.ok();
              ++reaped;
              break;
            }
          }
          continue;
        }
        if (mach_absolute_time() >= deadline) {
          timedOut = true;
          break;
        }
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
        IODelay(2);
      }
      if (timedOut) {
        // Quiesce controller before releasing descriptors so late DMA cannot hit freed memory.
        quiesceLocked();
      }
      bool batchOk = !timedOut;
      for (uint32_t i = 0; i < posted; ++i) {
        dcacheCleanInvalidateRange(runs[inflight[i].runIdx].dst, inflight[i].bytes);
        (void)inflight[i].desc->complete(kIODirectionIn);
        inflight[i].desc->release();
        if (!inflight[i].done || !inflight[i].ok) batchOk = false;
        else __atomic_fetch_add(&tegra_nvme_reads, 1, __ATOMIC_RELAXED);
      }
      if (!batchOk) return false;
      nextIdx += posted;
    }

    if (posted == 0U && nextIdx < count) {
      const NativeUfsStoreRun &r = runs[nextIdx];
      if (!transferFenceBytesLocked(storeFence, r.rel * kShngRootBlockBytes,
                                    uint64_t(r.blocks) * kShngRootBlockBytes,
                                    false, false, r.dst, false)) {
        return false;
      }
      ++nextIdx;
    }
  }
  return true;
}

bool TegraNvmeController::verifySmmu() {
  IODeviceMemory *mem = IODeviceMemory::withRange(kSmmuNiso0Base, kSmmuMapBytes);
  if (!mem) return false;
  smmuMap = mem->map(kIOMapInhibitCache);
  mem->release();
  if (!smmuMap || !smmuMap->getVirtualAddress()) return false;

  MmIoContext ctx = {reinterpret_cast<volatile uint8_t *>(smmuMap->getVirtualAddress()), smmuMap->getLength()};
  SmmuIo io = {&ctx, ctx.bytes, smmuRead32, smmuWrite32, smmuBarrier};
  SmmuStreamReport rep = inspectSmmuStream(io, kNvmeStreamId);
  tegra_nvme_smmu_action = static_cast<uint32_t>(rep.action);

  if (rep.action == SmmuStreamAction::GlobalBypass ||
      rep.action == SmmuStreamAction::MatchedBypass ||
      rep.action == SmmuStreamAction::UnmatchedBypass) {
    IOLog("TegraNvme: SMMU-500 stream 0x%x bypass active (action=%u sCR0=0x%x IDR0=0x%x)\n",
          kNvmeStreamId, static_cast<unsigned>(rep.action), rep.scr0, rep.idr0);
    return true;
  }

  uint32_t allowBypass = 0;
  PE_parse_boot_argn("tegra-nvme-smmu-bypass", &allowBypass, sizeof(allowBypass));
  if (allowBypass == 1U &&
      (rep.action == SmmuStreamAction::NeedsTranslation ||
       rep.action == SmmuStreamAction::MatchedFault ||
       rep.action == SmmuStreamAction::UnmatchedFault)) {
    const Status st = configureSmmuStreamBypass(io, kNvmeStreamId, &rep);
    tegra_nvme_smmu_action = static_cast<uint32_t>(rep.action);
    if (st == Status::Ok) {
      IOLog("TegraNvme: SMMU-500 stream 0x%x explicitly reconfigured to bypass\n", kNvmeStreamId);
      return true;
    }
    IOLog("TegraNvme: SMMU-500 bypass configuration failed (status=%u)\n", static_cast<unsigned>(st));
    return false;
  }

  IOLog("TegraNvme: refusing DMA: SMMU-500 stream 0x%x requires translation/policy (action=%u sCR0=0x%x gfsr=0x%x)\n",
        kNvmeStreamId, static_cast<unsigned>(rep.action), rep.scr0, rep.gfsr);
  return false;
}

bool TegraNvmeController::initController() {
  cap = readReg64(kRegCap);
  const uint32_t vs = readReg32(kRegVs);
  dstrd = capDstrd(cap);
  mpsMin = capMpsMin(cap);
  timeoutMs = capTimeoutMs(cap);
  if (timeoutMs < kDefaultTimeoutMs) timeoutMs = kDefaultTimeoutMs;
  if (vs < 0x00010000U || mpsMin != 0U) return false; // require NVMe >= 1.0 and 4 KiB MPS

  // Quiesce any controller state left by EDK2 before taking over queues.
  if (readReg32(kRegCc) & kCcEn) {
    writeReg32(kRegCc, 0U);
  }
  if (!waitReady(false, timeoutMs)) return false;

  if (!allocContig(kNvmePageSize, &scratchDesc, &scratchVirt, &scratchPhys) ||
      !allocContig(kBounceBytes, &bounceDesc, &bounceVirt, &bouncePhys) ||
      !allocContig(size_t(kIoQueueDepth) * kMaxPrpListPages * kNvmePageSize,
                   &prpPoolDesc, &prpPoolVirt, &prpPoolPhys)) {
    return false;
  }

  const uint32_t maxQ = capMqes(cap);
  const uint16_t aDepth = static_cast<uint16_t>(maxQ < kAdminQueueDepth ? maxQ : kAdminQueueDepth);
  const uint16_t iDepth = static_cast<uint16_t>(maxQ < kIoQueueDepth ? maxQ : kIoQueueDepth);
  if (aDepth < 2U || iDepth < 2U) return false;
  if (!setupQueue(adminQ, 0, aDepth) || !setupQueue(ioQ, 1, iDepth)) return false;

  writeReg32(kRegIntms, 0xffffffffU);
  writeReg32(kRegAqa, (uint32_t(adminQ.depth - 1U) << 16) | uint32_t(adminQ.depth - 1U));
  writeReg64(kRegAsq, adminQ.sqPhys);
  writeReg64(kRegAcq, adminQ.cqPhys);
  const uint32_t cc = kCcEn | kCcCssNvm | (0U << kCcMpsShift) | kCcAmsRr | kCcShnNone |
                      (6U << kCcIosqesShift) | (4U << kCcIocqesShift);
  writeReg32(kRegCc, cc);
  if (!waitReady(true, timeoutMs)) {
    quiesceLocked();
    return false;
  }

  // Identify Controller (CNS=1) for MDTS.
  Sqe sqe = {};
  Cqe cqe = {};
  dcacheCleanInvalidateRange(scratchVirt, kNvmePageSize);
  if (!encodeAdminIdentifySqe(adminQ.nextCid++, 0, 1, scratchPhys, &sqe) ||
      !submitAndPollLocked(adminQ, sqe, &cqe)) {
    quiesceLocked();
    return false;
  }
  dcacheCleanInvalidateRange(scratchVirt, kNvmePageSize);
  const uint8_t mdts = scratchVirt[77];
  maxTransferBytes = maxTransferBytesFromMdts(mdts, mpsMin);

  // Identify Namespace 1 (CNS=0) for NSZE and LBADS.
  dcacheCleanInvalidateRange(scratchVirt, kNvmePageSize);
  if (!encodeAdminIdentifySqe(adminQ.nextCid++, nsid, 0, scratchPhys, &sqe) ||
      !submitAndPollLocked(adminQ, sqe, &cqe)) {
    quiesceLocked();
    return false;
  }
  dcacheCleanInvalidateRange(scratchVirt, kNvmePageSize);
  totalDiskLbas = readLe64(scratchVirt + 0);
  const uint8_t flbas = scratchVirt[26] & 0x0fU;
  const uint8_t lbads = scratchVirt[128U + size_t(flbas) * 4U + 2U];
  if (lbads != 9U && lbads != 12U) {
    quiesceLocked();
    return false; // 512 B or 4096 B only
  }
  lbaBytes = 1U << lbads;
  tegra_nvme_lba_bytes = lbaBytes;

  // Create polling I/O CQ and SQ (qid=1).
  if (!encodeCreateIoCqSqe(adminQ.nextCid++, 1, ioQ.depth, ioQ.cqPhys, &sqe) ||
      !submitAndPollLocked(adminQ, sqe, &cqe)) {
    quiesceLocked();
    return false;
  }
  if (!encodeCreateIoSqSqe(adminQ.nextCid++, 1, 1, ioQ.depth, ioQ.sqPhys, &sqe) ||
      !submitAndPollLocked(adminQ, sqe, &cqe)) {
    quiesceLocked();
    return false;
  }
  return true;
}

unsigned TegraNvmeController::checkGptIntactLocked() {
  if (!lbaBytes || totalDiskLbas < 6U) return 1U;
  uint8_t primaryHdr[4096] = {};
  uint8_t backupHdr[4096] = {};
  if (!submitReadRawForGptInitLocked(1ULL, 1U, primaryHdr)) return 1U;
  if (!submitReadRawForGptInitLocked(totalDiskLbas - 1ULL, 1U, backupHdr)) return 1U;

  GptHeader parsedPrimary = {}, parsedBackup = {};
  if (parseGptHeader(primaryHdr, lbaBytes, 1ULL, totalDiskLbas, &parsedPrimary) != Status::Ok) return 2U;
  if (parseGptHeader(backupHdr, lbaBytes, totalDiskLbas - 1ULL, totalDiskLbas, &parsedBackup) != Status::Ok) return 3U;

  const uint64_t arrayBytes = uint64_t(parsedPrimary.numPartEntries) * uint64_t(parsedPrimary.sizeOfPartEntry);
  uint64_t alignedBytes = 0;
  if (!alignUpChecked(arrayBytes, lbaBytes, &alignedBytes) || alignedBytes > kBounceBytes) return 1U;
  const uint32_t arrayLbas = uint32_t(alignedBytes / uint64_t(lbaBytes));

  uint8_t *entries = static_cast<uint8_t *>(IOMalloc(alignedBytes));
  if (!entries) return 1U;
  unsigned rc = 1U;
  if (submitReadRawForGptInitLocked(parsedPrimary.partEntryLba, arrayLbas, entries)) {
    GptPartition part = {};
    rc = verifyGptPrimaryAndBackup(primaryHdr, backupHdr, entries, alignedBytes,
                                   lbaBytes, totalDiskLbas, kUnixnuPartitionName, &part);
    if (rc == 0U && unixnuFence.armed &&
        (part.firstLba != unixnuFence.firstLba || part.lastLba != unixnuFence.lastLba)) {
      rc = 5U;
    }
    if (rc == 0U) {
      // Also verify backup partition entry array CRC independently.
      if (!submitReadRawForGptInitLocked(parsedBackup.partEntryLba, arrayLbas, entries)) {
        rc = 1U;
      } else if (crc32(entries, size_t(arrayBytes)) != parsedBackup.partEntryArrayCrc32) {
        rc = 4U;
      }
    }
    if (rc == 0U && !unixnuFence.armed) unixnuPart = part;
  }
  IOFree(entries, alignedBytes);
  return rc;
}

bool TegraNvmeController::discoverGptAndFence() {
  const unsigned rc = checkGptIntactLocked();
  if (rc != 0U) {
    IOLog("TegraNvme: GPT verification failed (rc=%u); hard fence not armed\n", rc);
    return false;
  }
  uint32_t strictP18 = 0;
  PE_parse_boot_argn("tegra-nvme-strict-p18", &strictP18, sizeof(strictP18));
  if (unixnuPart.firstLba != kExpectedUnixnuFirstLba || unixnuPart.lastLba != kExpectedUnixnuLastLba) {
    IOLog("TegraNvme: unixnu LBA range %llu..%llu differs from verified p18 %llu..%llu\n",
          unixnuPart.firstLba, unixnuPart.lastLba, kExpectedUnixnuFirstLba, kExpectedUnixnuLastLba);
    if (strictP18 == 1U) return false;
  }
  if (unixnuFence.arm(unixnuPart.firstLba, unixnuPart.lastLba, lbaBytes, /*ro=*/false) != Status::Ok) {
    return false;
  }
  tegra_nvme_unixnu_first_lba = unixnuFence.firstLba;
  tegra_nvme_unixnu_last_lba = unixnuFence.lastLba;
  return true;
}

bool TegraNvmeController::loadManifest() {
  uint8_t header[kShngRootBlockBytes] = {};
  if (!transferFenceBytesLocked(unixnuFence, 0, sizeof(header), false, false, header, false)) {
    return false;
  }
  const Status st = parseShngRootManifest(header, unixnuFence.byteSize(), xnuSha256, &manifest);
  if (st != Status::Ok) {
    IOLog("TegraNvme: invalid SHNGROOT manifest (status=%u)\n", static_cast<unsigned>(st));
    return false;
  }
  return true;
}

void TegraNvmeController::publishWindows() {
  uint32_t published = 0;
  for (size_t i = 0; i < sizeof(kMacOsWindows) / sizeof(kMacOsWindows[0]); ++i) {
    const ShngRootEntry *win = manifest.findWindow(kMacOsWindows[i]);
    if (!win) continue;
    TegraNvmeWindowDevice *dev = new TegraNvmeWindowDevice;
    if (!dev) continue;
    if (!dev->initWithWindow(this, *win) || !dev->attach(this) || !dev->start(this)) {
      dev->detach(this);
      dev->release();
      continue;
    }
    windowDevices[published++] = dev;
  }
  tegra_nvme_windows_published = published;
}

bool TegraNvmeController::start(IOService *provider) {
  if (!IOService::start(provider)) return false;
  uint32_t enabled = 0;
  if (!PE_parse_boot_argn("tegra-nvme", &enabled, sizeof(enabled)) || enabled == 0U) {
    return false;
  }
  uint32_t requestedMode = 0;
  PE_parse_boot_argn("tegra-nvme-store", &requestedMode, sizeof(requestedMode));
  storeMode = (requestedMode <= 2U) ? requestedMode : 0U;

  ioLock = IOLockAlloc();
  if (!ioLock) return false;
  if (!verifySmmu()) return false;

  IODeviceMemory *bar = IODeviceMemory::withRange(kNvmeBar0Base, kNvmeBar0Size);
  if (!bar) return false;
  barMap = bar->map(kIOMapInhibitCache);
  bar->release();
  if (!barMap || !barMap->getVirtualAddress() || barMap->getLength() < kNvmeBar0Size) return false;
  regs = reinterpret_cast<volatile uint8_t *>(barMap->getVirtualAddress());
  barBytes = barMap->getLength();

  IOLockLock(ioLock);
  const bool ok = initController() && discoverGptAndFence() && loadManifest();
  if (!ok) quiesceLocked();
  IOLockUnlock(ioLock);
  if (!ok) return false;

  gController = this;
  online = true;
  tegra_nvme_ready = 1;
  publishWindows();
  registerService();
  return true;
}

void TegraNvmeController::stop(IOService *provider) {
  if (ioLock) {
    IOLockLock(ioLock);
    online = false;
    storeOpen = false;
    tegra_nvme_ready = 0;
    if (gController == this) gController = nullptr;
    for (auto &dev : windowDevices) {
      if (dev) {
        dev->terminate();
        OSSafeReleaseNULL(dev);
      }
    }
    if (regs) {
      const uint32_t cc = readReg32(kRegCc);
      if (cc & kCcEn) {
        // NVMe 1.4 Section 7.6.2: keep CC.EN set while requesting normal shutdown (SHN=01b).
        writeReg32(kRegCc, (cc & ~kCcShnMask) | kCcShnNormal);
        uint64_t deadline = 0;
        clock_interval_to_deadline(1000, kMillisecondScale, &deadline);
        while ((readReg32(kRegCsts) & kCstsShstMask) != kCstsShstComplete &&
               mach_absolute_time() < deadline) {
          IODelay(100);
        }
      }
    }
    IOLockUnlock(ioLock);
  }
  IOService::stop(provider);
}

void TegraNvmeController::free() {
  if (regs) {
    if (ioLock) IOLockLock(ioLock);
    // Ensure controller DMA is halted before freeing queue, PRP, scratch, or bounce buffers.
    quiesceLocked();
    if (ioLock) IOLockUnlock(ioLock);
  }
  freeQueue(ioQ);
  freeQueue(adminQ);
  OSSafeReleaseNULL(bounceDesc);
  OSSafeReleaseNULL(prpPoolDesc);
  OSSafeReleaseNULL(scratchDesc);
  OSSafeReleaseNULL(barMap);
  OSSafeReleaseNULL(smmuMap);
  if (ioLock) {
    IOLockFree(ioLock);
    ioLock = nullptr;
  }
  IOService::free();
}

bool TegraNvmeController::readWindowBytes(const ShngRootEntry &entry, uint64_t relOffset,
                                          uint64_t bytes, void *dst) {
  if (!online || !ioLock || !dst || !bytes) return false;
  if (relOffset > entry.size || bytes > entry.size - relOffset) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  IOLockLock(ioLock);
  const bool ok = online && transferFenceBytesLocked(unixnuFence, entry.offset + relOffset,
                                                     bytes, /*isWrite=*/false, /*fua=*/false,
                                                     dst, /*requireStoreFence=*/false);
  IOLockUnlock(ioLock);
  return ok;
}

int TegraNvmeController::openStore(uint64_t blocks4k, uint64_t *firstLba, const char **why) {
  if (why) *why = "controller not ready";
  if (firstLba) *firstLba = 0;
  if (!online || !ioLock || storeMode == 0U) return 0;

  IOLockLock(ioLock);
  LbaFence sub;
  uint64_t absFirst = 0;
  const Status st = openPersistentStoreSubFence(manifest, unixnuFence, blocks4k, &sub, &absFirst);
  if (st != Status::Ok) {
    IOLockUnlock(ioLock);
    if (why) *why = "store window exceeds unixnu fence";
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return 0;
  }
  storeFence = sub;
  storeOpen = true;
  tegra_nvme_store_first_lba = absFirst;
  tegra_nvme_store_blocks_4k = blocks4k;
  IOLockUnlock(ioLock);
  if (firstLba) *firstLba = absFirst;
  if (why) *why = "";
  return 1;
}

int TegraNvmeController::readStore(uint64_t rel4k, uint32_t blocks4k, void *dst) {
  if (!online || !storeOpen || !ioLock || !dst || !blocks4k) return 0;
  if (rel4k > UINT64_MAX / kShngRootBlockBytes || uint64_t(blocks4k) > UINT64_MAX / kShngRootBlockBytes) {
    return 0;
  }
  IOLockLock(ioLock);
  const bool ok = online && storeOpen &&
                  transferFenceBytesLocked(storeFence, rel4k * kShngRootBlockBytes,
                                           uint64_t(blocks4k) * kShngRootBlockBytes,
                                           false, false, dst, false);
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

int TegraNvmeController::readStoreVector(const NativeUfsStoreRun *runs, uint32_t count) {
  if (!online || !storeOpen || !ioLock || !runs || !count) return 0;
  IOLockLock(ioLock);
  const bool ok = online && storeOpen && submitBatchReadLocked(runs, count);
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

int TegraNvmeController::writeStore(uint64_t rel4k, uint32_t blocks4k, const void *src, bool fua) {
  if (!online || !storeOpen || !ioLock || !src || !blocks4k || storeMode != 2U) return 0;
  if (rel4k > UINT64_MAX / kShngRootBlockBytes || uint64_t(blocks4k) > UINT64_MAX / kShngRootBlockBytes) {
    return 0;
  }
  IOLockLock(ioLock);
  const bool ok = online && storeOpen &&
                  transferFenceBytesLocked(storeFence, rel4k * kShngRootBlockBytes,
                                           uint64_t(blocks4k) * kShngRootBlockBytes,
                                           /*isWrite=*/true, fua, const_cast<void *>(src),
                                           /*requireStoreFence=*/true);
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

int TegraNvmeController::syncStore() {
  if (!online || !storeOpen || !ioLock) return 0;
  IOLockLock(ioLock);
  Sqe sqe = {};
  Cqe cqe = {};
  const bool ok = online && storeOpen &&
                  encodeFlushSqe(ioQ.nextCid++, nsid, &sqe) &&
                  submitAndPollLocked(ioQ, sqe, &cqe);
  if (ok) __atomic_fetch_add(&tegra_nvme_flushes, 1, __ATOMIC_RELAXED);
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

unsigned TegraNvmeController::gptCheck() {
  if (!online || !ioLock) return 1U;
  IOLockLock(ioLock);
  const unsigned rc = checkGptIntactLocked();
  IOLockUnlock(ioLock);
  return rc;
}

// Exact native_ufs_store_* contract consumed by UniXNU/drivers/RamBlock/NativeRamBlock.cpp.
extern "C" {
unsigned native_ufs_store_mode(void) {
  return gController ? gController->getStoreMode() : 0U;
}

int native_ufs_store_open(uint64_t blocks, uint64_t *first_lba, const char **why) {
  if (!gController) {
    if (why) *why = "TegraNvmeController absent";
    return 0;
  }
  return gController->openStore(blocks, first_lba, why);
}

int native_ufs_store_read(uint64_t rel, uint32_t blocks, void *dst) {
  return gController ? gController->readStore(rel, blocks, dst) : 0;
}

int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count) {
  return gController ? gController->readStoreVector(runs, count) : 0;
}

int native_ufs_store_write(uint64_t rel, uint32_t blocks, const void *src) {
  return gController ? gController->writeStore(rel, blocks, src, /*fua=*/true) : 0;
}

int native_ufs_store_write_cached(uint64_t rel, uint32_t blocks, const void *src) {
  return gController ? gController->writeStore(rel, blocks, src, /*fua=*/false) : 0;
}

int native_ufs_store_sync(void) {
  return gController ? gController->syncStore() : 0;
}

unsigned native_ufs_store_gpt_check(void) {
  return gController ? gController->gptCheck() : 1U;
}
}
