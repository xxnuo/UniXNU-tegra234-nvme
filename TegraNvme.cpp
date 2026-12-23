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

#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOStorageDeviceCharacteristics.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/crypto/sha2.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <sys/param.h>
#include <sys/types.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
#include <vm/vm_kern_xnu.h>
#endif

extern "C" {
extern unsigned long gPhysBase, gPhysSize;
}

#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
#if !defined(kmem_free)
// xnu-12377 gates kmem_free behind !XNU_KERNEL_PRIVATE in <vm/vm_kern.h>.
extern "C" void kmem_free(vm_map_t map, vm_offset_t addr, vm_size_t size);
#endif
// xnu-12377 gates vm_map_protect behind MACH_KERNEL_PRIVATE in <vm/vm_map_internal.h>.
extern "C" kern_return_t vm_map_protect(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end,
                                        boolean_t set_max, vm_prot_t new_prot);
#endif

#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
#include "verified_root.h"
extern "C" {
extern const struct vr_crypto vr_xnu_crypto;
extern const uint8_t verified_root_key[VR_KEY_BYTES];
}
#endif

#include "TegraNvmeCore.h"

#define NVME_LOG(fmt, ...)                  \
  do {                                      \
    kprintf("TegraNvme: " fmt, ##__VA_ARGS__); \
    IOLog("TegraNvme: " fmt, ##__VA_ARGS__);   \
  } while (0)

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
volatile uint64_t tegra_nvme_bar0 = 0;
volatile uint32_t tegra_nvme_appl_pinmux = 0;
volatile uint32_t tegra_nvme_appl_ctrl = 0;
volatile uint32_t tegra_nvme_appl_debug = 0;
volatile uint32_t tegra_nvme_lba_bytes = 0;
volatile uint64_t tegra_nvme_unixnu_first_lba = 0;
volatile uint64_t tegra_nvme_unixnu_last_lba = 0;
volatile uint64_t tegra_nvme_store_first_lba = 0;
volatile uint64_t tegra_nvme_store_blocks_4k = 0;
volatile uint64_t tegra_nvme_reads = 0;
volatile uint64_t tegra_nvme_writes = 0;
volatile uint64_t tegra_nvme_flushes = 0;
volatile uint64_t tegra_nvme_posted_writes = 0;
volatile uint64_t tegra_nvme_posted_stalls = 0;
volatile uint64_t tegra_nvme_posted_overlap_waits = 0;
volatile uint64_t tegra_nvme_posted_bytes = 0;
volatile uint64_t tegra_nvme_conc_reads = 0;
volatile uint64_t tegra_nvme_conc_writes = 0;
volatile uint64_t tegra_nvme_small_fast = 0;
volatile uint64_t tegra_nvme_max_qd = 0;
volatile uint64_t tegra_nvme_fence_rejects = 0;
volatile uint32_t tegra_nvme_windows_published = 0;
volatile uint32_t tegra_nvme_probe_only = 0;

// VerifiedRoot binding symbols consumed by offline-owner-*.patch and macos-app-cryptex.patch.
int native_verified_block_root_authorized(dev_t device);
int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48]);
int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size);
int native_ufs_block_authenticates(IOService *provider, const char *uuid, uint8_t *manifestDigest);
bool tegra_nvme_bootstrap_controller(IOService *provider);

volatile uint32_t native_verified_block_root_device = 0;
volatile uint32_t native_verified_block_root_media_matches = 0;
volatile uint32_t native_verified_block_root_provider_depth = 0;
volatile uint32_t native_verified_block_root_uuid_match = 0;
volatile uint32_t native_verified_block_wrong_uuid_refused = 0;
char native_verified_block_root_uuid[37] = {};
volatile uint64_t native_tegra_verified_blocks = 0;
volatile uint32_t native_tegra_integrity_failures = 0;
}

class TegraNvmeWindowDevice;

class TegraNvmeController : public IOService {
  OSDeclareDefaultStructors(TegraNvmeController)

  IOMemoryMap *barMap = nullptr;
  IOMemoryMap *smmuMap = nullptr;
  volatile uint8_t *regs = nullptr;
  uint64_t bar0Base = kNvmeBar0Base;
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
  // Concurrent I/O + posted write-back buffers.
  IOBufferMemoryDescriptor *smallDesc = nullptr;
  uint8_t *smallVirt = nullptr;
  uint64_t smallPhys = 0;
  IOBufferMemoryDescriptor *postDesc = nullptr;
  uint8_t *postVirt = nullptr;
  uint64_t postPhys = 0;
  bool concEnabled = false;
  bool postEnabled = false;
  bool ioExclusive = false;
  bool pollerActive = false;
  uint32_t ioFreeWaiters = 0;
  uint32_t ioOverlapWaiters = 0;
  int ioFreeWait = 0;
  int ioOverlapWait = 0;
  IoSlotTable ioTable;

  LbaFence unixnuFence;
  LbaFence storeFence;
  GptPartition unixnuPart = {};
  ShngRootManifest manifest = {};
  bool manifestPresent = false;
  bool probeOnly = false;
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
  uint16_t allocIoCidLocked();
  void wakeAllIoWaitersLocked();
  void wakeNextLeaderLocked();
  void quiesceAndFailAllLocked();
  uint32_t drainReadyCqesLocked();
  bool waitProgressLocked(void *chan, uint32_t *waiterCounter, uint64_t deadline);
  bool acquireExclusiveLocked();
  void releaseExclusiveLocked();
  bool reserveSlotLocked(bool isPosted, bool requireStoreOpen, uint64_t lba, uint32_t count,
                         uint64_t deadline, uint32_t *outSlot, uint8_t *outPostIdx);
  void abortReservedSlotLocked(uint32_t slotIdx);
  void submitReservedSlotLocked(uint32_t slotIdx, bool isWrite, bool fua, uint64_t absLba,
                                uint32_t lbaCount, uint64_t prp1, uint64_t prp2);
  bool waitSlotDoneLocked(uint32_t slotIdx, uint64_t deadline, bool releaseOnExit, bool *outOk);
  void releaseSlotLocked(uint32_t slotIdx);
  bool ioConcurrentSmall(bool isWrite, bool fua, uint64_t absLba, uint32_t lbaCount,
                         uint64_t bytes, void *buf, bool requireStoreFence);
  bool ioConcurrentZeroCopy(bool isWrite, bool fua, uint64_t absLba, uint32_t lbaCount,
                            uint64_t bytes, void *buf, bool requireStoreFence);
  bool postWriteConcurrent(uint64_t absLba, uint32_t lbaCount, uint64_t bytes,
                           const void *src, bool *handled);
  bool verifySmmu();
  bool verifyPcieC4Ready();
  bool resolveNvmeBar0(IOService *provider, uint64_t *outBar0, const char **outSource);
  bool initController();
  bool discoverGptAndFence();
  bool loadManifest();
  bool loadWindowVerificationLocked(const ShngRootEntry &win, const VrootBundle *bundle,
                                      vm_offset_t *outStorage, vm_size_t *outStorageBytes,
                                      uint64_t *outEnvelopeBytes, void *outView);
  void publishWindows();
  unsigned checkGptIntactLocked();

public:
  bool start(IOService *provider) override;
  void stop(IOService *provider) override;
  void free() override;

  bool readWindowBytes(const ShngRootEntry &entry, uint64_t relOffset, uint64_t bytes, void *dst);
  bool readVerifiedWindowBytes(const ShngRootEntry &entry, const void *viewPtr,
                               uint64_t relOffset, uint64_t bytes, void *dst);
  void failIntegrityLocked();
  unsigned getStoreMode() const { return (online && !probeOnly) ? storeMode : 0U; }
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
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
  struct vr_view verified = {};
  vm_offset_t verifiedStorage = 0;
  vm_size_t verifiedStorageBytes = 0;
  uint64_t verifiedEnvelopeBytes = 0;
  bool verifiedReady = false;
#endif

public:
  bool initWithWindow(TegraNvmeController *ctrl, const ShngRootEntry &win,
                      vm_offset_t storage, vm_size_t storageBytes,
                      uint64_t envelopeBytes, const void *viewPtr);
  bool authenticatesVolume(const char *uuid, uint8_t *manifestDigest) const;
  bool start(IOService *provider) override;
  void stop(IOService *provider) override;
  void free() override;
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

bool TegraNvmeWindowDevice::initWithWindow(TegraNvmeController *ctrl, const ShngRootEntry &win,
                                           vm_offset_t storage, vm_size_t storageBytes,
                                           uint64_t envelopeBytes, const void *viewPtr) {
  if (!ctrl || !IOBlockStorageDevice::init(nullptr)) return false;
  controller = ctrl;
  entry = win;
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
  if (storage && storageBytes && envelopeBytes && viewPtr) {
    verifiedStorage = storage;
    verifiedStorageBytes = storageBytes;
    verifiedEnvelopeBytes = envelopeBytes;
    verified = *static_cast<const struct vr_view *>(viewPtr);
    verifiedReady = (verified.hashes != nullptr && verified.image_bytes == entry.size);
  }
#else
  (void)storage;
  (void)storageBytes;
  (void)envelopeBytes;
  (void)viewPtr;
#endif
  return true;
}

bool TegraNvmeWindowDevice::authenticatesVolume(const char *uuid, uint8_t *manifestDigest) const {
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
  if (!uuid || !online || !verifiedReady || !verifiedStorage || !verified.hashes) return false;
  char expected[37] = {};
  formatUuidUpper(verified.volume_uuid, expected);
  if (strcmp(uuid, expected) != 0) return false;
  if (manifestDigest) {
    const uint64_t expectedBytes = VR_HEADER_BYTES + VR_SIGNATURE_BYTES + verified.block_count * 32ULL;
    if (verifiedEnvelopeBytes != expectedBytes) return false;
    SHA384_CTX ctx;
    SHA384_Init(&ctx);
    SHA384_Update(&ctx, reinterpret_cast<const void *>(verifiedStorage), size_t(verifiedEnvelopeBytes));
    SHA384_Final(manifestDigest, &ctx);
  }
  return true;
#else
  (void)uuid;
  (void)manifestDigest;
  return false;
#endif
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

void TegraNvmeWindowDevice::free() {
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
  if (verifiedStorage && verifiedStorageBytes) {
    kmem_free(kernel_map, verifiedStorage, verifiedStorageBytes);
    verifiedStorage = 0;
    verifiedStorageBytes = 0;
    verifiedEnvelopeBytes = 0;
    verified = {};
    verifiedReady = false;
  }
#endif
  IOBlockStorageDevice::free();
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

#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
  if (!verifiedReady) {
    completion->action(completion->target, completion->parameter, kIOReturnNotPrivileged, 0);
    return kIOReturnSuccess;
  }
#endif

  const uint64_t chunkCap = (bytes < (1ULL << 20)) ? bytes : (1ULL << 20);
  uint8_t *tmp = static_cast<uint8_t *>(IOMalloc(size_t(chunkCap)));
  if (!tmp) return kIOReturnNoMemory;
  uint64_t done = 0;
  IOReturn status = kIOReturnSuccess;
  while (done < bytes) {
    const uint64_t chunk = (bytes - done < chunkCap) ? (bytes - done) : chunkCap;
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
    const bool ok = controller->readVerifiedWindowBytes(entry, &verified, block * 512ULL + done, chunk, tmp);
    if (!ok) {
      status = kIOReturnNotPrivileged;
      break;
    }
#else
    if (!controller->readWindowBytes(entry, block * 512ULL + done, chunk, tmp)) {
      status = kIOReturnIOError;
      break;
    }
#endif
    const uint64_t copied = buffer->writeBytes(done, tmp, chunk);
    done += copied;
    if (copied != chunk) {
      status = kIOReturnIOError;
      break;
    }
  }
  IOFree(tmp, size_t(chunkCap));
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

uint16_t TegraNvmeController::allocIoCidLocked() {
  for (uint32_t i = 0; i < 65536U; ++i) {
    const uint16_t cid = ioQ.nextCid++;
    if (!ioTable.cidInUse(cid)) return cid;
  }
  return ioQ.nextCid++;
}

void TegraNvmeController::wakeAllIoWaitersLocked() {
  for (uint32_t i = 0; i < kIoQueueDepth; ++i) {
    if (ioTable.slots[i].used && !ioTable.slots[i].isPosted) {
      IOLockWakeup(ioLock, &ioTable.slots[i].done, false);
    }
  }
  IOLockWakeup(ioLock, &ioOverlapWait, false);
  IOLockWakeup(ioLock, &ioFreeWait, false);
}

void TegraNvmeController::wakeNextLeaderLocked() {
  if (pollerActive) return;
  if (ioTable.submittedCount == 0U) {
    if (ioExclusive && ioTable.inFlight == 0U) IOLockWakeup(ioLock, &ioOverlapWait, false);
    else if (ioFreeWaiters) IOLockWakeup(ioLock, &ioFreeWait, true);
    else if (ioOverlapWaiters) IOLockWakeup(ioLock, &ioOverlapWait, true);
    return;
  }
  const uint32_t waitIdx = ioTable.firstWaitingSubmittedSlot();
  if (waitIdx < kIoQueueDepth) {
    IOLockWakeup(ioLock, &ioTable.slots[waitIdx].done, true);
    return;
  }
  if (ioOverlapWaiters) IOLockWakeup(ioLock, &ioOverlapWait, true);
  else if (ioFreeWaiters) IOLockWakeup(ioLock, &ioFreeWait, true);
}

void TegraNvmeController::quiesceAndFailAllLocked() {
  ioTable.abandonAll();
  quiesceLocked();
  wakeAllIoWaitersLocked();
}

uint32_t TegraNvmeController::drainReadyCqesLocked() {
  uint32_t reaped = 0;
  bool freedPosted = false;
  bool freedAny = false;
  while (ioTable.submittedCount > 0U && regs) {
    Cqe *cqe = reinterpret_cast<Cqe *>(ioQ.cqVirt) + ioQ.cqHead;
    dcacheCleanInvalidateRange(cqe, sizeof(Cqe));
    const Cqe snap = *cqe;
    if (snap.phase() != ioQ.cqPhase) break;
    dmaCompletionBarrier();
    ioQ.cqHead = uint16_t((ioQ.cqHead + 1U) % ioQ.depth);
    if (ioQ.cqHead == 0U) ioQ.cqPhase ^= 1U;
    uint32_t slotIdx = kIoQueueDepth;
    bool wasPosted = false;
    (void)ioTable.completeCid(snap.cid, snap.ok(), &slotIdx, &wasPosted);
    if (wasPosted) {
      freedPosted = true;
      freedAny = true;
    } else if (slotIdx < kIoQueueDepth) {
      IOLockWakeup(ioLock, &ioTable.slots[slotIdx].done, true);
    }
    ++reaped;
  }
  if (reaped > 0U && regs) {
    *reinterpret_cast<volatile uint32_t *>(regs + ioQ.cqDoorbellOff) = ioQ.cqHead;
  }
  if (freedPosted && ioOverlapWaiters) IOLockWakeup(ioLock, &ioOverlapWait, false);
  if (freedAny && ioFreeWaiters) IOLockWakeup(ioLock, &ioFreeWait, false);
  return reaped;
}

bool TegraNvmeController::waitProgressLocked(void *chan, uint32_t *waiterCounter, uint64_t deadline) {
  if (!pollerActive && ioTable.submittedCount > 0U) {
    if (drainReadyCqesLocked() > 0U) return online;
  }
  if (mach_absolute_time() >= deadline) {
    quiesceAndFailAllLocked();
    return false;
  }
  if (pollerActive || ioTable.submittedCount == 0U) {
    if (waiterCounter) ++(*waiterCounter);
    (void)IOLockSleepDeadline(ioLock, chan, deadline, THREAD_UNINT);
    if (waiterCounter) --(*waiterCounter);
    return online;
  }

  pollerActive = true;
  const uint16_t head = ioQ.cqHead;
  const uint8_t phase = ioQ.cqPhase;
  Cqe *cqe = reinterpret_cast<Cqe *>(ioQ.cqVirt) + head;
  IOLockUnlock(ioLock);

  uint32_t spins = 0;
  for (;;) {
    dcacheCleanInvalidateRange(cqe, sizeof(Cqe));
    if (cqe->phase() == phase) break;
    if (!__atomic_load_n(&online, __ATOMIC_RELAXED)) break;
    if (mach_absolute_time() >= deadline) break;
    if (spins < 200U) {
      ++spins;
#if defined(__aarch64__)
      __asm__ volatile("yield" ::: "memory");
#endif
    } else {
      IODelay(1);
    }
  }

  IOLockLock(ioLock);
  const uint32_t reaped = drainReadyCqesLocked();
  pollerActive = false;
  wakeNextLeaderLocked();
  if (!reaped && online && mach_absolute_time() >= deadline) {
    quiesceAndFailAllLocked();
    return false;
  }
  return online;
}

bool TegraNvmeController::acquireExclusiveLocked() {
  uint64_t deadline = 0;
  clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
  while (ioExclusive && online) {
    if (!waitProgressLocked(&ioFreeWait, &ioFreeWaiters, deadline)) return false;
  }
  if (!online) return false;
  ioExclusive = true;
  while (ioTable.inFlight > 0U && online) {
    if (!waitProgressLocked(&ioOverlapWait, &ioOverlapWaiters, deadline)) {
      ioExclusive = false;
      IOLockWakeup(ioLock, &ioFreeWait, false);
      return false;
    }
  }
  if (!online) {
    ioExclusive = false;
    IOLockWakeup(ioLock, &ioFreeWait, false);
    return false;
  }
  return true;
}

void TegraNvmeController::releaseExclusiveLocked() {
  ioExclusive = false;
  if (ioFreeWaiters) IOLockWakeup(ioLock, &ioFreeWait, false);
  if (ioOverlapWaiters) IOLockWakeup(ioLock, &ioOverlapWait, false);
}

bool TegraNvmeController::reserveSlotLocked(bool isPosted, bool requireStoreOpen, uint64_t lba,
                                            uint32_t count, uint64_t deadline,
                                            uint32_t *outSlot, uint8_t *outPostIdx) {
  *outSlot = kIoQueueDepth;
  if (outPostIdx) *outPostIdx = 0xffU;
  for (;;) {
    if (!pollerActive && ioTable.submittedCount > 0U) (void)drainReadyCqesLocked();
    if (!online || (requireStoreOpen && !storeOpen)) return false;
    if (isPosted && ioTable.postFailed) return false;
    if (ioExclusive || ioTable.inFlight >= kIoQueueDepth) {
      if (!waitProgressLocked(&ioFreeWait, &ioFreeWaiters, deadline)) return false;
      continue;
    }
    if (isPosted && ioTable.allPostBufsUsed()) {
      __atomic_fetch_add(&tegra_nvme_posted_stalls, 1, __ATOMIC_RELAXED);
      if (!waitProgressLocked(&ioFreeWait, &ioFreeWaiters, deadline)) return false;
      continue;
    }
    if (ioTable.overlapsPosted(lba, count)) {
      __atomic_fetch_add(&tegra_nvme_posted_overlap_waits, 1, __ATOMIC_RELAXED);
      if (!waitProgressLocked(&ioOverlapWait, &ioOverlapWaiters, deadline)) return false;
      continue;
    }
    const uint8_t pb = isPosted ? ioTable.allocPostBuf() : 0xffU;
    const uint32_t idx = ioTable.allocSlot(isPosted, lba, count, pb);
    if (idx >= kIoQueueDepth) continue;
    const uint64_t prev = __atomic_load_n(&tegra_nvme_max_qd, __ATOMIC_RELAXED);
    if (ioTable.inFlight > prev) __atomic_store_n(&tegra_nvme_max_qd, ioTable.inFlight, __ATOMIC_RELAXED);
    *outSlot = idx;
    if (outPostIdx) *outPostIdx = pb;
    return true;
  }
}

void TegraNvmeController::abortReservedSlotLocked(uint32_t slotIdx) {
  ioTable.releaseSlot(slotIdx);
  if (ioExclusive && ioTable.inFlight == 0U) IOLockWakeup(ioLock, &ioOverlapWait, false);
  if (ioFreeWaiters) IOLockWakeup(ioLock, &ioFreeWait, false);
  if (ioOverlapWaiters) IOLockWakeup(ioLock, &ioOverlapWait, false);
}

void TegraNvmeController::submitReservedSlotLocked(uint32_t slotIdx, bool isWrite, bool fua,
                                                   uint64_t absLba, uint32_t lbaCount,
                                                   uint64_t prp1, uint64_t prp2) {
  const uint16_t cid = allocIoCidLocked();
  Sqe sqe = {};
  if (!encodeReadWriteSqe(cid, nsid, isWrite, fua, absLba, lbaCount, prp1, prp2, &sqe)) {
    if (ioTable.slots[slotIdx].isPosted) ioTable.postFailed = true;
    abortReservedSlotLocked(slotIdx);
    return;
  }
  Sqe *sqSlot = reinterpret_cast<Sqe *>(ioQ.sqVirt) + ioQ.sqTail;
  *sqSlot = sqe;
  dcacheCleanRange(sqSlot, sizeof(Sqe));
  ioQ.sqTail = uint16_t((ioQ.sqTail + 1U) % ioQ.depth);
  *reinterpret_cast<volatile uint32_t *>(regs + ioQ.sqDoorbellOff) = ioQ.sqTail;
  ioTable.markSubmitted(slotIdx, cid);
  if (!pollerActive && (ioOverlapWaiters || ioFreeWaiters)) {
    wakeNextLeaderLocked();
  }
}

bool TegraNvmeController::waitSlotDoneLocked(uint32_t slotIdx, uint64_t deadline,
                                             bool releaseOnExit, bool *outOk) {
  while (!ioTable.slots[slotIdx].done && online) {
    if (!waitProgressLocked(&ioTable.slots[slotIdx].done, nullptr, deadline)) break;
  }
  const bool ok = ioTable.slots[slotIdx].done && ioTable.slots[slotIdx].ok;
  if (outOk) *outOk = ok;
  if (releaseOnExit) releaseSlotLocked(slotIdx);
  return ok;
}

void TegraNvmeController::releaseSlotLocked(uint32_t slotIdx) {
  ioTable.releaseSlot(slotIdx);
  if (ioExclusive && ioTable.inFlight == 0U) IOLockWakeup(ioLock, &ioOverlapWait, false);
  if (ioFreeWaiters) IOLockWakeup(ioLock, &ioFreeWait, false);
}

bool TegraNvmeController::ioConcurrentSmall(bool isWrite, bool fua, uint64_t absLba, uint32_t lbaCount,
                                            uint64_t bytes, void *buf, bool requireStoreFence) {
  if (unixnuFence.checkAbsolute(absLba, lbaCount, isWrite) != Status::Ok ||
      (isWrite && (!requireStoreFence || storeFence.checkAbsolute(absLba, lbaCount, true) != Status::Ok))) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  uint64_t deadline = 0;
  clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
  uint32_t slotIdx = kIoQueueDepth;
  IOLockLock(ioLock);
  const bool reserved = reserveSlotLocked(false, true, absLba, lbaCount, deadline, &slotIdx, nullptr);
  IOLockUnlock(ioLock);
  if (!reserved) return false;

  uint8_t *slotVirt = smallVirt + size_t(slotIdx) * kSmallDmaBytes;
  const uint64_t slotPhys = smallPhys + uint64_t(slotIdx) * kSmallDmaBytes;
  if (isWrite) {
    memcpy(slotVirt, buf, size_t(bytes));
    dcacheCleanRange(slotVirt, size_t(bytes));
  } else {
    dcacheCleanInvalidateRange(slotVirt, size_t(bytes));
  }
  uint8_t *prpVirt[kMaxPrpListPages];
  uint64_t prpPhys[kMaxPrpListPages];
  const size_t baseOff = size_t(slotIdx) * kMaxPrpListPages * kNvmePageSize;
  for (uint32_t i = 0; i < kMaxPrpListPages; ++i) {
    prpVirt[i] = prpPoolVirt + baseOff + size_t(i) * kNvmePageSize;
    prpPhys[i] = prpPoolPhys + baseOff + size_t(i) * kNvmePageSize;
  }
  const PhysSegment seg = {slotPhys, bytes};
  PrpResult prp = {};
  if (buildPrpList(&seg, 1, bytes, maxTransferBytes, prpVirt, prpPhys, kMaxPrpListPages, &prp) != Status::Ok) {
    IOLockLock(ioLock);
    abortReservedSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
    return false;
  }
  for (uint32_t i = 0; i < prp.listPagesUsed; ++i) dcacheCleanRange(prpVirt[i], kNvmePageSize);

  IOLockLock(ioLock);
  if (!online || !storeOpen) {
    abortReservedSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
    return false;
  }
  submitReservedSlotLocked(slotIdx, isWrite, fua, absLba, lbaCount, prp.prp1, prp.prp2);
  bool ok = false;
  if (ioTable.slots[slotIdx].used) {
    ok = waitSlotDoneLocked(slotIdx, deadline, /*releaseOnExit=*/isWrite, &ok);
  }
  IOLockUnlock(ioLock);

  if (!isWrite) {
    if (ok) {
      dcacheCleanInvalidateRange(slotVirt, size_t(bytes));
      memcpy(buf, slotVirt, size_t(bytes));
    }
    IOLockLock(ioLock);
    releaseSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
  }
  if (ok) {
    __atomic_fetch_add(&tegra_nvme_small_fast, 1, __ATOMIC_RELAXED);
    if (isWrite) {
      __atomic_fetch_add(&tegra_nvme_writes, 1, __ATOMIC_RELAXED);
      __atomic_fetch_add(&tegra_nvme_conc_writes, 1, __ATOMIC_RELAXED);
    } else {
      __atomic_fetch_add(&tegra_nvme_reads, 1, __ATOMIC_RELAXED);
      __atomic_fetch_add(&tegra_nvme_conc_reads, 1, __ATOMIC_RELAXED);
    }
  }
  return ok;
}

bool TegraNvmeController::ioConcurrentZeroCopy(bool isWrite, bool fua, uint64_t absLba, uint32_t lbaCount,
                                               uint64_t bytes, void *buf, bool requireStoreFence) {
  if (unixnuFence.checkAbsolute(absLba, lbaCount, isWrite) != Status::Ok ||
      (isWrite && (!requireStoreFence || storeFence.checkAbsolute(absLba, lbaCount, true) != Status::Ok))) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  const IODirection dir = isWrite ? kIODirectionOut : kIODirectionIn;
  IOMemoryDescriptor *desc = IOMemoryDescriptor::withAddressRange(reinterpret_cast<uintptr_t>(buf), bytes, dir, kernel_task);
  if (!desc) return false;
  if (desc->prepare(dir) != kIOReturnSuccess) {
    desc->release();
    return false;
  }
  constexpr size_t kMaxSegs = 256U;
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
    (void)desc->complete(dir);
    desc->release();
    return false;
  }

  uint64_t deadline = 0;
  clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
  uint32_t slotIdx = kIoQueueDepth;
  IOLockLock(ioLock);
  const bool reserved = reserveSlotLocked(false, true, absLba, lbaCount, deadline, &slotIdx, nullptr);
  IOLockUnlock(ioLock);
  if (!reserved) {
    (void)desc->complete(dir);
    desc->release();
    return false;
  }

  uint8_t *prpVirt[kMaxPrpListPages];
  uint64_t prpPhys[kMaxPrpListPages];
  const size_t baseOff = size_t(slotIdx) * kMaxPrpListPages * kNvmePageSize;
  for (uint32_t i = 0; i < kMaxPrpListPages; ++i) {
    prpVirt[i] = prpPoolVirt + baseOff + size_t(i) * kNvmePageSize;
    prpPhys[i] = prpPoolPhys + baseOff + size_t(i) * kNvmePageSize;
  }
  PrpResult prp = {};
  if (buildPrpList(segs, segCount, bytes, maxTransferBytes, prpVirt, prpPhys, kMaxPrpListPages, &prp) != Status::Ok) {
    IOLockLock(ioLock);
    abortReservedSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
    (void)desc->complete(dir);
    desc->release();
    return false;
  }
  for (uint32_t i = 0; i < prp.listPagesUsed; ++i) dcacheCleanRange(prpVirt[i], kNvmePageSize);
  if (isWrite) dcacheCleanRange(buf, size_t(bytes));
  else dcacheCleanInvalidateRange(buf, size_t(bytes));

  IOLockLock(ioLock);
  if (!online || !storeOpen) {
    abortReservedSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
    (void)desc->complete(dir);
    desc->release();
    return false;
  }
  submitReservedSlotLocked(slotIdx, isWrite, fua, absLba, lbaCount, prp.prp1, prp.prp2);
  bool ok = false;
  if (ioTable.slots[slotIdx].used) {
    ok = waitSlotDoneLocked(slotIdx, deadline, /*releaseOnExit=*/true, &ok);
  }
  IOLockUnlock(ioLock);

  if (!isWrite) dcacheCleanInvalidateRange(buf, size_t(bytes));
  (void)desc->complete(dir);
  desc->release();
  if (ok) {
    if (isWrite) {
      __atomic_fetch_add(&tegra_nvme_writes, 1, __ATOMIC_RELAXED);
      __atomic_fetch_add(&tegra_nvme_conc_writes, 1, __ATOMIC_RELAXED);
    } else {
      __atomic_fetch_add(&tegra_nvme_reads, 1, __ATOMIC_RELAXED);
      __atomic_fetch_add(&tegra_nvme_conc_reads, 1, __ATOMIC_RELAXED);
    }
  }
  return ok;
}

bool TegraNvmeController::postWriteConcurrent(uint64_t absLba, uint32_t lbaCount, uint64_t bytes,
                                              const void *src, bool *handled) {
  *handled = false;
  if (!postEnabled || !postVirt || bytes > kPostSlotBytes) return false;
  *handled = true;
  if (unixnuFence.checkAbsolute(absLba, lbaCount, true) != Status::Ok ||
      storeFence.checkAbsolute(absLba, lbaCount, true) != Status::Ok) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  uint64_t deadline = 0;
  clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
  uint32_t slotIdx = kIoQueueDepth;
  uint8_t postIdx = 0xffU;
  IOLockLock(ioLock);
  const bool reserved = reserveSlotLocked(true, true, absLba, lbaCount, deadline, &slotIdx, &postIdx);
  IOLockUnlock(ioLock);
  if (!reserved || postIdx >= kPostSlots) return false;

  uint8_t *slotVirt = postVirt + size_t(postIdx) * kPostSlotBytes;
  const uint64_t slotPhys = postPhys + uint64_t(postIdx) * kPostSlotBytes;
  memcpy(slotVirt, src, size_t(bytes));
  dcacheCleanRange(slotVirt, size_t(bytes));

  uint8_t *prpVirt[kMaxPrpListPages];
  uint64_t prpPhys[kMaxPrpListPages];
  const size_t baseOff = size_t(slotIdx) * kMaxPrpListPages * kNvmePageSize;
  for (uint32_t i = 0; i < kMaxPrpListPages; ++i) {
    prpVirt[i] = prpPoolVirt + baseOff + size_t(i) * kNvmePageSize;
    prpPhys[i] = prpPoolPhys + baseOff + size_t(i) * kNvmePageSize;
  }
  const PhysSegment seg = {slotPhys, bytes};
  PrpResult prp = {};
  if (buildPrpList(&seg, 1, bytes, maxTransferBytes, prpVirt, prpPhys, kMaxPrpListPages, &prp) != Status::Ok) {
    IOLockLock(ioLock);
    abortReservedSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
    return false;
  }
  for (uint32_t i = 0; i < prp.listPagesUsed; ++i) dcacheCleanRange(prpVirt[i], kNvmePageSize);

  IOLockLock(ioLock);
  if (!online || !storeOpen || ioTable.postFailed) {
    abortReservedSlotLocked(slotIdx);
    IOLockUnlock(ioLock);
    return false;
  }
  submitReservedSlotLocked(slotIdx, true, false, absLba, lbaCount, prp.prp1, prp.prp2);
  const bool ok = ioTable.slots[slotIdx].used && ioTable.slots[slotIdx].submitted;
  IOLockUnlock(ioLock);
  if (!ok) return false;

  __atomic_fetch_add(&tegra_nvme_writes, 1, __ATOMIC_RELAXED);
  __atomic_fetch_add(&tegra_nvme_posted_bytes, bytes, __ATOMIC_RELAXED);
  const uint64_t n = __atomic_add_fetch(&tegra_nvme_posted_writes, 1, __ATOMIC_RELAXED);
  if ((n & 0x3fffULL) == 0ULL) {
    NVME_LOG("io stats post=%llu(%lluMiB) stalls=%llu ov_waits=%llu cread=%llu cwrite=%llu small=%llu max_qd=%llu fail=%u\n",
             n, tegra_nvme_posted_bytes >> 20, tegra_nvme_posted_stalls, tegra_nvme_posted_overlap_waits,
             tegra_nvme_conc_reads, tegra_nvme_conc_writes, tegra_nvme_small_fast,
             tegra_nvme_max_qd, ioTable.postFailed ? 1U : 0U);
  }
  return true;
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
      uint32_t spins = 0;
      bool timedOut = false;
      while (reaped < posted) {
        uint32_t burst = 0;
        while (reaped < posted) {
          Cqe *cqe = reinterpret_cast<Cqe *>(ioQ.cqVirt) + ioQ.cqHead;
          dcacheCleanInvalidateRange(cqe, sizeof(Cqe));
          const Cqe snap = *cqe;
          if (snap.phase() != ioQ.cqPhase) break;
          dmaCompletionBarrier();
          ioQ.cqHead = uint16_t((ioQ.cqHead + 1U) % ioQ.depth);
          if (ioQ.cqHead == 0U) ioQ.cqPhase ^= 1U;
          for (uint32_t i = 0; i < posted; ++i) {
            if (!inflight[i].done && inflight[i].cid == snap.cid) {
              inflight[i].done = true;
              inflight[i].ok = snap.ok();
              ++reaped;
              break;
            }
          }
          ++burst;
        }
        if (burst > 0U) {
          *reinterpret_cast<volatile uint32_t *>(regs + ioQ.cqDoorbellOff) = ioQ.cqHead;
          spins = 0;
          continue;
        }
        if (mach_absolute_time() >= deadline) {
          timedOut = true;
          break;
        }
        if (spins < 200U) {
          ++spins;
#if defined(__aarch64__)
          __asm__ volatile("yield" ::: "memory");
#endif
        } else {
          IODelay(1);
        }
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
    NVME_LOG("SMMU-500 0x%llx sid=0x%x bypass active action=%u IDR0=0x%x sCR0=0x%x GFSR=0x%x slot=%u SMR=0x%x S2CR=0x%x\n",
             kSmmuNiso0Base, kNvmeStreamId, static_cast<unsigned>(rep.action),
             rep.idr0, rep.scr0, rep.gfsr, rep.matchedSlot, rep.smr, rep.s2cr);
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
      NVME_LOG("SMMU-500 0x%llx sid=0x%x reconfigured to bypass IDR0=0x%x sCR0=0x%x slot=%u SMR=0x%x S2CR=0x%x\n",
               kSmmuNiso0Base, kNvmeStreamId, rep.idr0, rep.scr0, rep.matchedSlot, rep.smr, rep.s2cr);
      return true;
    }
    NVME_LOG("SMMU-500 bypass configuration failed status=%u IDR0=0x%x sCR0=0x%x GFSR=0x%x\n",
             static_cast<unsigned>(st), rep.idr0, rep.scr0, rep.gfsr);
    return false;
  }

  NVME_LOG("refusing DMA: SMMU-500 sid=0x%x action=%u IDR0=0x%x sCR0=0x%x GFSR=0x%x SMR=0x%x S2CR=0x%x\n",
           kNvmeStreamId, static_cast<unsigned>(rep.action), rep.idr0, rep.scr0, rep.gfsr, rep.smr, rep.s2cr);
  return false;
}

bool TegraNvmeController::verifyPcieC4Ready() {
  IODeviceMemory *mem = IODeviceMemory::withRange(kPcieC4ApplBase, kPcieC4ApplSize);
  if (!mem) {
    NVME_LOG("failed to create APPL IODeviceMemory at 0x%llx\n", kPcieC4ApplBase);
    return false;
  }
  IOMemoryMap *applMap = mem->map(kIOMapInhibitCache);
  mem->release();
  if (!applMap || !applMap->getVirtualAddress() || applMap->getLength() < kPcieC4ApplSize) {
    OSSafeReleaseNULL(applMap);
    NVME_LOG("failed to map APPL at 0x%llx\n", kPcieC4ApplBase);
    return false;
  }
  volatile uint8_t *appl = reinterpret_cast<volatile uint8_t *>(applMap->getVirtualAddress());
  const uint32_t pinmux = *reinterpret_cast<volatile uint32_t *>(appl + kPcieApplPinmux);
  const uint32_t ctrl = *reinterpret_cast<volatile uint32_t *>(appl + kPcieApplCtrl);
  const uint32_t dbg = *reinterpret_cast<volatile uint32_t *>(appl + kPcieApplDebug);
  applMap->release();

  tegra_nvme_appl_pinmux = pinmux;
  tegra_nvme_appl_ctrl = ctrl;
  tegra_nvme_appl_debug = dbg;
  const bool ready = pcieC4ApplReady(pinmux, ctrl);
  NVME_LOG("PCIe C4 APPL 0x%llx PINMUX=0x%x (PEX_RST=%u) CTRL=0x%x (LTSSM_EN=%u) DEBUG=0x%x ready=%u\n",
           kPcieC4ApplBase, pinmux, (pinmux & kPcieApplPinmuxPexRst) ? 1U : 0U,
           ctrl, (ctrl & kPcieApplCtrlLtssmEn) ? 1U : 0U, dbg, ready ? 1U : 0U);
  if (!ready) {
    NVME_LOG("aborting: PCIe C4 is held in reset or LTSSM disabled; refusing DBI/BAR0 access\n");
    return false;
  }
  return true;
}

bool TegraNvmeController::resolveNvmeBar0(IOService *provider, uint64_t *outBar0, const char **outSource) {
  if (!outBar0 || !outSource) return false;
  *outBar0 = 0;
  *outSource = "";

  // 1. Explicit boot-arg override.
  uint64_t argBar0 = 0;
  if (PE_parse_boot_argn("tegra-nvme-bar0", &argBar0, sizeof(argBar0))) {
    if (!isValidNvmeCpuBar0(argBar0)) {
      NVME_LOG("rejecting invalid boot-arg tegra-nvme-bar0=0x%llx\n", argBar0);
      return false;
    }
    *outBar0 = argBar0;
    *outSource = "boot-arg";
    return true;
  }

  // 2. /chosen/tegra-nvme-bar0 u64 handoff (if populated by DarwinBoot).
  if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
    OSData *data = OSDynamicCast(OSData, chosen->getProperty("tegra-nvme-bar0"));
    if (data && data->getLength() == sizeof(uint64_t)) {
      const uint64_t val = readLe64(static_cast<const uint8_t *>(data->getBytesNoCopy()));
      if (isValidNvmeCpuBar0(val)) {
        chosen->release();
        *outBar0 = val;
        *outSource = "chosen";
        return true;
      }
      NVME_LOG("ignoring invalid /chosen/tegra-nvme-bar0=0x%llx\n", val);
    }
    chosen->release();
  }

  // 3. /arm-io/nvme reg translated through /arm-io ranges (ADT little-endian).
  IORegistryEntry *armIo = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
  IORegistryEntry *nvmeNode = IORegistryEntry::fromPath("/arm-io/nvme", gIODTPlane);
  if (nvmeNode) {
    OSData *reg = OSDynamicCast(OSData, nvmeNode->getProperty("reg"));
    OSData *ranges = armIo ? OSDynamicCast(OSData, armIo->getProperty("ranges")) : nullptr;
    uint64_t adtBar0 = 0;
    if (reg && translateAdtArmIoReg(static_cast<const uint8_t *>(reg->getBytesNoCopy()), reg->getLength(),
                                    ranges ? static_cast<const uint8_t *>(ranges->getBytesNoCopy()) : nullptr,
                                    ranges ? ranges->getLength() : 0U, &adtBar0)) {
      nvmeNode->release();
      if (armIo) armIo->release();
      *outBar0 = adtBar0;
      *outSource = "adt";
      return true;
    }
  }
  OSSafeReleaseNULL(nvmeNode);
  OSSafeReleaseNULL(armIo);

  // 4. Provider device memory if already a high CPU BAR0 address.
  if (provider) {
    if (IODeviceMemory *provMem = provider->getDeviceMemoryWithIndex(0)) {
      const uint64_t phys = provMem->getPhysicalAddress();
      if (isValidNvmeCpuBar0(phys) && provMem->getLength() >= kNvmeBar0Size) {
        *outBar0 = phys;
        *outSource = "provider";
        return true;
      }
    }
  }

  // 5. PCIe C4 Root Port DBI MEMORY_BASE (+0x20). Only safe after verifyPcieC4Ready() succeeded.
  if (IODeviceMemory *dbiMem = IODeviceMemory::withRange(kPcieC4DbiBase, kPcieC4DbiSize)) {
    IOMemoryMap *dbiMap = dbiMem->map(kIOMapInhibitCache);
    dbiMem->release();
    if (dbiMap && dbiMap->getVirtualAddress() && dbiMap->getLength() >= kPcieC4DbiSize) {
      volatile uint8_t *dbi = reinterpret_cast<volatile uint8_t *>(dbiMap->getVirtualAddress());
      const uint32_t vidDid = *reinterpret_cast<volatile uint32_t *>(dbi + 0x00U);
      const uint32_t cmd = *reinterpret_cast<volatile uint32_t *>(dbi + 0x04U);
      const uint32_t memBaseLimit = *reinterpret_cast<volatile uint32_t *>(dbi + kPcieDbiMemoryBaseOff);
      dbiMap->release();
      uint64_t dbiBar0 = 0;
      const bool translated = (vidDid != 0xffffffffU) &&
                              translatePcieC4DbiMemoryBase(static_cast<uint16_t>(memBaseLimit & 0xffffU), &dbiBar0);
      NVME_LOG("PCIe C4 DBI 0x%llx VID:DID=0x%x CMD=0x%x MEM_BASE_LIMIT=0x%x translated=0x%llx\n",
               kPcieC4DbiBase, vidDid, cmd, memBaseLimit, dbiBar0);
      if (translated) {
        *outBar0 = dbiBar0;
        *outSource = "dbi";
        return true;
      }
    } else {
      OSSafeReleaseNULL(dbiMap);
      NVME_LOG("failed to map PCIe C4 DBI at 0x%llx\n", kPcieC4DbiBase);
    }
  }

  // 6. Verified Linux hardware default fallback.
  *outBar0 = kNvmeBar0Base;
  *outSource = "default";
  return true;
}

bool TegraNvmeController::initController() {
  cap = readReg64(kRegCap);
  const uint32_t vs = readReg32(kRegVs);
  dstrd = capDstrd(cap);
  mpsMin = capMpsMin(cap);
  timeoutMs = capTimeoutMs(cap);
  if (timeoutMs < kDefaultTimeoutMs) timeoutMs = kDefaultTimeoutMs;
  if (cap == ~0ULL || vs == 0xffffffffU || vs < 0x00010000U || mpsMin != 0U) {
    NVME_LOG("invalid controller registers at BAR0=0x%llx CAP=0x%llx VS=0x%x dstrd=%u mpsMin=%u\n",
             bar0Base, cap, vs, dstrd, mpsMin);
    return false; // require NVMe >= 1.0 and 4 KiB MPS
  }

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

  uint32_t concArg = 1;
  uint32_t postArg = 1;
  PE_parse_boot_argn("tegra-nvme-conc", &concArg, sizeof(concArg));
  PE_parse_boot_argn("tegra-nvme-post", &postArg, sizeof(postArg));
  if (concArg != 0U) {
    if (!smallDesc) (void)allocContig(size_t(kIoQueueDepth) * kSmallDmaBytes, &smallDesc, &smallVirt, &smallPhys);
    concEnabled = (smallDesc != nullptr);
  }
  if (concEnabled && postArg != 0U) {
    if (!postDesc) (void)allocContig(size_t(kPostSlots) * kPostSlotBytes, &postDesc, &postVirt, &postPhys);
    postEnabled = (postDesc != nullptr);
  }
  NVME_LOG("modes conc=%u post=%u small=%uKiB postBuf=%ux%uKiB qd=%u\n",
           concEnabled ? 1U : 0U, postEnabled ? 1U : 0U, kSmallDmaBytes >> 10,
           kPostSlots, kPostSlotBytes >> 10, kIoQueueDepth);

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
  const uint16_t ctrlVid = readLe16(scratchVirt + 0);
  char ctrlSerial[24] = {};
  char ctrlModel[44] = {};
  extractNvmeAscii(scratchVirt + 4, 20, ctrlSerial, sizeof(ctrlSerial));
  extractNvmeAscii(scratchVirt + 24, 40, ctrlModel, sizeof(ctrlModel));
  const uint8_t mdts = scratchVirt[77];
  maxTransferBytes = maxTransferBytesFromMdts(mdts, mpsMin);
  NVME_LOG("CAP=0x%llx VS=0x%x dstrd=%u mpsMin=%u MDTS=%u maxXfer=%llu\n",
           cap, vs, dstrd, mpsMin, mdts, maxTransferBytes);
  NVME_LOG("Identify Controller VID=0x%04x SN='%s' MN='%s'\n", ctrlVid, ctrlSerial, ctrlModel);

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
  NVME_LOG("Identify Namespace %u NSZE=%llu lbaBytes=%u\n", nsid, totalDiskLbas, lbaBytes);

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
    NVME_LOG("GPT verification failed (rc=%u); hard fence not armed\n", rc);
    return false;
  }
  uint32_t strictP18 = 0;
  PE_parse_boot_argn("tegra-nvme-strict-p18", &strictP18, sizeof(strictP18));
  if (unixnuPart.firstLba != kExpectedUnixnuFirstLba || unixnuPart.lastLba != kExpectedUnixnuLastLba) {
    NVME_LOG("unixnu LBA range %llu..%llu differs from verified p18 %llu..%llu\n",
             unixnuPart.firstLba, unixnuPart.lastLba, kExpectedUnixnuFirstLba, kExpectedUnixnuLastLba);
    if (strictP18 == 1U) return false;
  }
  if (unixnuFence.arm(unixnuPart.firstLba, unixnuPart.lastLba, lbaBytes, /*ro=*/false) != Status::Ok) {
    return false;
  }
  tegra_nvme_unixnu_first_lba = unixnuFence.firstLba;
  tegra_nvme_unixnu_last_lba = unixnuFence.lastLba;
  NVME_LOG("GPT verified '%s' index=%u LBA %llu..%llu (lbaBytes=%u)\n",
           unixnuPart.name, unixnuPart.index, unixnuFence.firstLba, unixnuFence.lastLba, lbaBytes);
  return true;
}

bool TegraNvmeController::loadManifest() {
  manifestPresent = false;
  probeOnly = false;
  uint8_t header[kShngRootBlockBytes] = {};
  if (!transferFenceBytesLocked(unixnuFence, 0, sizeof(header), false, false, header, false)) {
    return false;
  }
  if (memcmp(header, "SHNGROOT", 8) != 0) {
    // Phase 2A probe: unixnu exists and is GPT-verified, but no SHNGROOT image flashed yet.
    // Re-arm the fence read-only so zero writes are possible, and succeed cleanly.
    if (unixnuFence.arm(unixnuPart.firstLba, unixnuPart.lastLba, lbaBytes, /*ro=*/true) != Status::Ok) {
      return false;
    }
    probeOnly = true;
    storeMode = 0U;
    tegra_nvme_probe_only = 1U;
    NVME_LOG("Phase 2A probe PASS (no SHNGROOT yet; 0 writes issued, fence read-only)\n");
    return true;
  }
  const Status st = parseShngRootManifest(header, unixnuFence.byteSize(), xnuSha256, &manifest);
  if (st != Status::Ok) {
    NVME_LOG("invalid SHNGROOT manifest (status=%u)\n", static_cast<unsigned>(st));
    return false;
  }
  manifestPresent = true;
  NVME_LOG("SHNGROOT v%u entries=%u imageBytes=%llu storeBase=%llu\n",
           manifest.version, manifest.count, manifest.imageBytes, manifest.storeBaseBytes);
  return true;
}

bool TegraNvmeController::loadWindowVerificationLocked(const ShngRootEntry &win, const VrootBundle *bundle,
                                                       vm_offset_t *outStorage, vm_size_t *outStorageBytes,
                                                       uint64_t *outEnvelopeBytes, void *outView) {
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
  if (!bundle || !outStorage || !outStorageBytes || !outEnvelopeBytes || !outView) return false;
  *outStorage = 0;
  *outStorageBytes = 0;
  *outEnvelopeBytes = 0;
  const VrootBundleEntry *matched = nullptr;
  for (uint32_t i = 0; i < bundle->count; ++i) {
    if (bundle->entries[i].imageBytes != win.size) continue;
    if (matched) {
      NVME_LOG("window %s: ambiguous VROOTB01 policy for size %llu\n", win.name, win.size);
      return false;
    }
    matched = &bundle->entries[i];
  }
  if (!matched) {
    NVME_LOG("window %s: no VROOTB01 policy for size %llu\n", win.name, win.size);
    return false;
  }

  struct vr_view hdrView = {};
  uint64_t envBytes = matched->bytes;
  const ShngRootEntry *vrootObj = nullptr;
  bool appendHashes = false;
  if (matched->bytes == kVrootHeaderEnvelopeBytes) {
    if (vr_open_header(matched->data, size_t(matched->bytes), verified_root_key, 1,
                       &vr_xnu_crypto, &hdrView) != VR_OK || hdrView.image_bytes != win.size) {
      NVME_LOG("window %s: vr_open_header failed\n", win.name);
      return false;
    }
    char objName[32] = {};
    snprintf(objName, sizeof(objName), "%s.vroot", win.name);
    vrootObj = manifest.findObject(objName);
    if (!vrootObj) {
      NVME_LOG("window %s: missing SHNGROOT object '%s'\n", win.name, objName);
      return false;
    }
    const uint64_t hashBytes = hdrView.block_count * 32ULL;
    if (vrootObj->size == hashBytes) {
      appendHashes = true;
      envBytes = kVrootHeaderEnvelopeBytes + hashBytes;
    } else if (vrootObj->size == kVrootHeaderEnvelopeBytes + hashBytes) {
      appendHashes = false;
      envBytes = vrootObj->size;
    } else {
      NVME_LOG("window %s: '%s' size %llu != expected hashBytes %llu\n", win.name, objName, vrootObj->size, hashBytes);
      return false;
    }
  }

  const vm_size_t allocBytes = round_page(static_cast<vm_size_t>(envBytes));
  if (allocBytes < envBytes) return false;
  vm_offset_t storage = 0;
  if (kmem_alloc(kernel_map, &storage, allocBytes,
                 static_cast<kma_flags_t>(KMA_KOBJECT | KMA_DATA), VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) {
    return false;
  }
  uint8_t *dst = reinterpret_cast<uint8_t *>(storage);
  if (!vrootObj) {
    memcpy(dst, matched->data, size_t(envBytes));
  } else {
    uint64_t writeAt = 0;
    if (appendHashes) {
      memcpy(dst, matched->data, size_t(kVrootHeaderEnvelopeBytes));
      writeAt = kVrootHeaderEnvelopeBytes;
    }
    // Read vroot object safely in aligned bounce-sized chunks using a distinct buffer
    // (never aliasing bounceVirt inside transferFenceBytesLocked).
    uint8_t *objBuf = static_cast<uint8_t *>(IOMalloc(kBounceBytes));
    if (!objBuf) {
      kmem_free(kernel_map, storage, allocBytes);
      return false;
    }
    uint64_t done = 0;
    while (done < vrootObj->size) {
      uint64_t copyLen = vrootObj->size - done;
      if (copyLen > kBounceBytes) copyLen = kBounceBytes;
      uint64_t readLen = 0;
      if (!alignUpChecked(copyLen, lbaBytes, &readLen) || readLen > kBounceBytes ||
          !transferFenceBytesLocked(unixnuFence, vrootObj->offset + done, readLen,
                                    false, false, objBuf, false)) {
        IOFree(objBuf, kBounceBytes);
        kmem_free(kernel_map, storage, allocBytes);
        return false;
      }
      memcpy(dst + writeAt + done, objBuf, size_t(copyLen));
      done += copyLen;
    }
    IOFree(objBuf, kBounceBytes);
  }

  if (vm_map_protect(kernel_map, storage, storage + allocBytes, TRUE, VM_PROT_READ) != KERN_SUCCESS) {
    kmem_free(kernel_map, storage, allocBytes);
    return false;
  }
  struct vr_view view = {};
  if (vr_open(reinterpret_cast<const uint8_t *>(storage), size_t(envBytes), verified_root_key, 1,
              &vr_xnu_crypto, &view) != VR_OK || view.image_bytes != win.size) {
    NVME_LOG("window %s: vr_open failed\n", win.name);
    kmem_free(kernel_map, storage, allocBytes);
    return false;
  }
  *outStorage = storage;
  *outStorageBytes = allocBytes;
  *outEnvelopeBytes = envBytes;
  *static_cast<struct vr_view *>(outView) = view;
  char uuidText[37] = {};
  formatUuidUpper(view.volume_uuid, uuidText);
  NVME_LOG("window %s: VerifiedRoot OK uuid=%s blocks=%llu\n", win.name, uuidText, view.block_count);
  return true;
#else
  (void)win;
  (void)bundle;
  if (outStorage) *outStorage = 0;
  if (outStorageBytes) *outStorageBytes = 0;
  if (outEnvelopeBytes) *outEnvelopeBytes = 0;
  (void)outView;
  return false;
#endif
}

void TegraNvmeController::publishWindows() {
  if (!manifestPresent) return;
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
  VrootBundle bundle = {};
  const VrootBundle *bundlePtr = nullptr;
  IORegistryEntry *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
  if (map) {
    OSData *range = OSDynamicCast(OSData, map->getProperty("RootPolicies"));
    uint64_t phys = 0, len = 0;
    if (range && range->getLength() == 16) {
      memcpy(&phys, range->getBytesNoCopy(), 8);
      memcpy(&len, static_cast<const uint8_t *>(range->getBytesNoCopy()) + 8, 8);
    }
    map->release();
    if (len && (phys & 4095ULL) == 0 && phys >= gPhysBase && len <= gPhysSize &&
        phys - gPhysBase <= gPhysSize - len) {
      const uint8_t *virt = reinterpret_cast<const uint8_t *>(ml_static_ptovirt(phys));
      if (virt && parseVrootBundle(virt, len, &bundle) == Status::Ok) {
        bundlePtr = &bundle;
      }
    }
  }
  if (!bundlePtr) {
    NVME_LOG("RootPolicies VROOTB01 absent or invalid; refusing unverified window publication\n");
    return;
  }
#else
  const VrootBundle *bundlePtr = nullptr;
#endif

  uint32_t published = 0;
  for (size_t i = 0; i < sizeof(kMacOsWindows) / sizeof(kMacOsWindows[0]); ++i) {
    const ShngRootEntry *win = manifest.findWindow(kMacOsWindows[i]);
    if (!win) continue;
    vm_offset_t storage = 0;
    vm_size_t storageBytes = 0;
    uint64_t envelopeBytes = 0;
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
    struct vr_view view = {};
    void *viewPtr = &view;
#else
    void *viewPtr = nullptr;
#endif
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
    IOLockLock(ioLock);
    const bool vrOk = loadWindowVerificationLocked(*win, bundlePtr, &storage, &storageBytes, &envelopeBytes, viewPtr);
    IOLockUnlock(ioLock);
    if (!vrOk) {
      NVME_LOG("window %s: verification setup failed; skipped\n", win->name);
      continue;
    }
#else
    (void)bundlePtr;
#endif
    TegraNvmeWindowDevice *dev = new TegraNvmeWindowDevice;
    if (!dev) {
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
      if (storage && storageBytes) kmem_free(kernel_map, storage, storageBytes);
#endif
      continue;
    }
    if (!dev->initWithWindow(this, *win, storage, storageBytes, envelopeBytes, viewPtr) ||
        !dev->attach(this) || !dev->start(this)) {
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
  uint32_t nvmeArg = 0, rootArg = 0;
  PE_parse_boot_argn("tegra-nvme", &nvmeArg, sizeof(nvmeArg));
  PE_parse_boot_argn("native-ufs-root", &rootArg, sizeof(rootArg));
  if (nvmeArg == 0U && rootArg == 0U) {
    return false;
  }
  uint32_t tegraPersist = 0, shengPersist = 0, nvmeStore = 0;
  const bool hasTegraPersist = PE_parse_boot_argn("tegra-data-persist", &tegraPersist, sizeof(tegraPersist));
  const bool hasShengPersist = PE_parse_boot_argn("sheng-data-persist", &shengPersist, sizeof(shengPersist));
  const bool hasNvmeStore = PE_parse_boot_argn("tegra-nvme-store", &nvmeStore, sizeof(nvmeStore));
  storeMode = resolveStoreMode(hasTegraPersist, tegraPersist,
                               hasShengPersist, shengPersist,
                               hasNvmeStore, nvmeStore,
                               rootArg != 0U);
  NVME_LOG("start tegra-nvme=%u native-ufs-root=%u storeMode=%u\n", nvmeArg, rootArg, storeMode);

  ioLock = IOLockAlloc();
  if (!ioLock) return false;
  if (!verifySmmu()) return false;
  // Never touch PCIe C4 DBI or NVMe BAR0 while APPL indicates reset or LTSSM disabled.
  if (!verifyPcieC4Ready()) return false;

  uint64_t resolvedBar0 = 0;
  const char *barSource = "";
  if (!resolveNvmeBar0(provider, &resolvedBar0, &barSource)) return false;
  bar0Base = resolvedBar0;
  tegra_nvme_bar0 = bar0Base;
  NVME_LOG("mapping NVMe BAR0=0x%llx size=0x%llx source=%s\n", bar0Base, kNvmeBar0Size, barSource);

  IODeviceMemory *bar = IODeviceMemory::withRange(bar0Base, kNvmeBar0Size);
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
    if (regs && online) (void)acquireExclusiveLocked();
    online = false;
    storeOpen = false;
    tegra_nvme_ready = 0;
    if (gController == this) gController = nullptr;
    wakeAllIoWaitersLocked();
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
  OSSafeReleaseNULL(postDesc);
  OSSafeReleaseNULL(smallDesc);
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
  const bool drained = acquireExclusiveLocked();
  const bool ok = drained && transferFenceBytesLocked(unixnuFence, entry.offset + relOffset,
                                                      bytes, /*isWrite=*/false, /*fua=*/false,
                                                      dst, /*requireStoreFence=*/false);
  if (drained) releaseExclusiveLocked();
  IOLockUnlock(ioLock);
  return ok;
}

void TegraNvmeController::failIntegrityLocked() {
  __atomic_fetch_add(&native_tegra_integrity_failures, 1, __ATOMIC_RELAXED);
  quiesceLocked();
}

bool TegraNvmeController::readVerifiedWindowBytes(const ShngRootEntry &entry, const void *viewPtr,
                                                  uint64_t relOffset, uint64_t bytes, void *dst) {
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK && !defined(TEGRA_ALLOW_EMPTY_POLICY)
  if (!online || !ioLock || !viewPtr || !dst || !bytes) return false;
  const struct vr_view *view = static_cast<const struct vr_view *>(viewPtr);
  if (!view->hashes || view->image_bytes != entry.size) return false;
  if (relOffset > entry.size || bytes > entry.size - relOffset) {
    __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
    return false;
  }
  const uint64_t begin = relOffset;
  const uint64_t end = relOffset + bytes;
  const uint64_t alignedBegin = begin & ~uint64_t(VR_BLOCK_BYTES - 1U);
  const uint64_t pad = (VR_BLOCK_BYTES - (end & (VR_BLOCK_BYTES - 1U))) & (VR_BLOCK_BYTES - 1U);
  const uint64_t clampedPad = (pad > entry.size - end) ? (entry.size - end) : pad;
  const uint64_t span = (end + clampedPad) - alignedBegin;
  uint64_t readLen = 0;
  if (!alignUpChecked(span, lbaBytes, &readLen)) return false;

  uint8_t *snapshot = static_cast<uint8_t *>(IOMalloc(size_t(readLen)));
  if (!snapshot) return false;
  IOLockLock(ioLock);
  const bool drained = acquireExclusiveLocked();
  bool ok = drained && transferFenceBytesLocked(unixnuFence, entry.offset + alignedBegin,
                                                readLen, false, false, snapshot, false);
  if (drained) releaseExclusiveLocked();
  IOLockUnlock(ioLock);
  if (ok) {
    for (uint64_t off = 0; off < span; off += VR_BLOCK_BYTES) {
      const uint64_t blkLen = (span - off < VR_BLOCK_BYTES) ? (span - off) : VR_BLOCK_BYTES;
      const uint64_t blkIdx = (alignedBegin + off) / VR_BLOCK_BYTES;
      if (vr_verify_block(view, blkIdx, snapshot + off, size_t(blkLen), &vr_xnu_crypto) != VR_OK) {
        IOLockLock(ioLock);
        failIntegrityLocked();
        IOLockUnlock(ioLock);
        ok = false;
        break;
      }
      __atomic_fetch_add(&native_tegra_verified_blocks, 1, __ATOMIC_RELAXED);
    }
  }
  if (ok) memcpy(dst, snapshot + (begin - alignedBegin), size_t(bytes));
  IOFree(snapshot, size_t(readLen));
  return ok;
#else
  (void)entry;
  (void)viewPtr;
  (void)relOffset;
  (void)bytes;
  (void)dst;
  return false;
#endif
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
  const uint64_t bytes = uint64_t(blocks4k) * kShngRootBlockBytes;
  if (concEnabled && bytes <= maxTransferBytes) {
    uint64_t absLba = 0, lbaCount = 0;
    if (storeFence.translateBytes(rel4k * kShngRootBlockBytes, bytes, false, &absLba, &lbaCount) != Status::Ok ||
        lbaCount > 65536ULL) {
      __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
      return 0;
    }
    if (bytes <= kSmallDmaBytes) {
      return ioConcurrentSmall(false, false, absLba, uint32_t(lbaCount), bytes, dst, false) ? 1 : 0;
    }
    if (isAligned(reinterpret_cast<uintptr_t>(dst), kNvmePageSize)) {
      return ioConcurrentZeroCopy(false, false, absLba, uint32_t(lbaCount), bytes, dst, false) ? 1 : 0;
    }
  }
  IOLockLock(ioLock);
  const bool drained = acquireExclusiveLocked();
  const bool ok = drained && storeOpen &&
                  transferFenceBytesLocked(storeFence, rel4k * kShngRootBlockBytes,
                                           bytes, false, false, dst, false);
  if (drained) releaseExclusiveLocked();
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

int TegraNvmeController::readStoreVector(const NativeUfsStoreRun *runs, uint32_t count) {
  if (!online || !storeOpen || !ioLock || !runs || !count) return 0;
  IOLockLock(ioLock);
  const bool drained = acquireExclusiveLocked();
  const bool ok = drained && storeOpen && submitBatchReadLocked(runs, count);
  if (drained) releaseExclusiveLocked();
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

int TegraNvmeController::writeStore(uint64_t rel4k, uint32_t blocks4k, const void *src, bool fua) {
  if (!online || !storeOpen || !ioLock || !src || !blocks4k || storeMode != 2U) return 0;
  if (rel4k > UINT64_MAX / kShngRootBlockBytes || uint64_t(blocks4k) > UINT64_MAX / kShngRootBlockBytes) {
    return 0;
  }
  const uint64_t bytes = uint64_t(blocks4k) * kShngRootBlockBytes;
  if (concEnabled && bytes <= maxTransferBytes) {
    uint64_t absLba = 0, lbaCount = 0;
    if (storeFence.translateBytes(rel4k * kShngRootBlockBytes, bytes, true, &absLba, &lbaCount) != Status::Ok ||
        lbaCount > 65536ULL) {
      __atomic_fetch_add(&tegra_nvme_fence_rejects, 1, __ATOMIC_RELAXED);
      return 0;
    }
    if (!fua && postEnabled && bytes <= kPostSlotBytes) {
      bool handled = false;
      const bool ok = postWriteConcurrent(absLba, uint32_t(lbaCount), bytes, src, &handled);
      if (handled) return ok ? 1 : 0;
    }
    if (bytes <= kSmallDmaBytes) {
      return ioConcurrentSmall(true, fua, absLba, uint32_t(lbaCount), bytes, const_cast<void *>(src), true) ? 1 : 0;
    }
    if (isAligned(reinterpret_cast<uintptr_t>(src), kNvmePageSize)) {
      return ioConcurrentZeroCopy(true, fua, absLba, uint32_t(lbaCount), bytes, const_cast<void *>(src), true) ? 1 : 0;
    }
  }
  IOLockLock(ioLock);
  const bool drained = acquireExclusiveLocked();
  const bool ok = drained && storeOpen &&
                  transferFenceBytesLocked(storeFence, rel4k * kShngRootBlockBytes,
                                           bytes, /*isWrite=*/true, fua, const_cast<void *>(src),
                                           /*requireStoreFence=*/true);
  if (drained) releaseExclusiveLocked();
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

int TegraNvmeController::syncStore() {
  if (!online || !storeOpen || !ioLock) return 0;
  IOLockLock(ioLock);
  Sqe sqe = {};
  Cqe cqe = {};
  const bool drained = acquireExclusiveLocked();
  const bool ok = drained && storeOpen && !ioTable.postFailed &&
                  encodeFlushSqe(ioQ.nextCid++, nsid, &sqe) &&
                  submitAndPollLocked(ioQ, sqe, &cqe);
  if (drained) releaseExclusiveLocked();
  if (ok) __atomic_fetch_add(&tegra_nvme_flushes, 1, __ATOMIC_RELAXED);
  IOLockUnlock(ioLock);
  return ok ? 1 : 0;
}

unsigned TegraNvmeController::gptCheck() {
  if (!online || !ioLock) return 1U;
  IOLockLock(ioLock);
  const bool drained = acquireExclusiveLocked();
  const unsigned rc = drained ? checkGptIntactLocked() : 1U;
  if (drained) releaseExclusiveLocked();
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

int native_ufs_block_authenticates(IOService *provider, const char *uuid, uint8_t *manifestDigest) {
  TegraNvmeWindowDevice *win = OSDynamicCast(TegraNvmeWindowDevice, provider);
  if (!win) return -1;
  return win->authenticatesVolume(uuid, manifestDigest) ? 1 : 0;
}

static int verifiedVolumeQuery(dev_t device, const char *expectedUUID, uint8_t *manifestDigest) {
  native_verified_block_root_device = static_cast<uint32_t>(device);
  native_verified_block_root_media_matches = 0;
  native_verified_block_root_provider_depth = 0;
  native_verified_block_root_uuid_match = 0;
  native_verified_block_wrong_uuid_refused = 0;
  bzero(native_verified_block_root_uuid, sizeof(native_verified_block_root_uuid));

  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSDictionary *properties = OSDictionary::withCapacity(2);
  OSNumber *mjr = OSNumber::withNumber(static_cast<unsigned>(major(static_cast<uint32_t>(device))), 32);
  OSNumber *mnr = OSNumber::withNumber(static_cast<unsigned>(minor(static_cast<uint32_t>(device))), 32);
  if (!matching || !properties || !mjr || !mnr) {
    OSSafeReleaseNULL(mnr);
    OSSafeReleaseNULL(mjr);
    OSSafeReleaseNULL(properties);
    OSSafeReleaseNULL(matching);
    return 0;
  }
  const bool ready = properties->setObject(kIOBSDMajorKey, mjr) &&
                     properties->setObject(kIOBSDMinorKey, mnr) &&
                     matching->setObject("IOPropertyMatch", properties);
  mnr->release();
  mjr->release();
  properties->release();
  OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
  matching->release();
  if (!iterator) return 0;

  bool authenticated = false;
  unsigned matches = 0, depth = 0;
  while (OSObject *object = iterator->getNextObject()) {
    IOService *media = OSDynamicCast(IOService, object);
    if (!media) continue;
    if (++matches != 1) {
      authenticated = false;
      break;
    }
    OSString *uuid = OSDynamicCast(OSString, media->getProperty("UUID"));
    if (!uuid || uuid->getLength() != 36 ||
        (expectedUUID && strcmp(expectedUUID, uuid->getCStringNoCopy()) != 0)) {
      continue;
    }
    strlcpy(native_verified_block_root_uuid, uuid->getCStringNoCopy(),
            sizeof(native_verified_block_root_uuid));
    for (IOService *provider = media; provider && depth < 64; provider = provider->getProvider()) {
      ++depth;
      TegraNvmeWindowDevice *win = OSDynamicCast(TegraNvmeWindowDevice, provider);
      if (!win) continue;
      authenticated = win->authenticatesVolume(uuid->getCStringNoCopy(), manifestDigest);
      native_verified_block_root_uuid_match = authenticated ? 1U : 0U;
      char wrong[37];
      strlcpy(wrong, uuid->getCStringNoCopy(), sizeof(wrong));
      wrong[0] ^= 1;
      native_verified_block_wrong_uuid_refused = win->authenticatesVolume(wrong, nullptr) ? 0U : 1U;
      break;
    }
  }
  iterator->release();
  native_verified_block_root_media_matches = matches;
  native_verified_block_root_provider_depth = depth;
  if (!authenticated || matches != 1) {
    if (manifestDigest) bzero(manifestDigest, SHA384_DIGEST_LENGTH);
    return 0;
  }
  return 1;
}

int native_verified_block_root_authorized(dev_t device) {
  return verifiedVolumeQuery(device, nullptr, nullptr);
}

int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48]) {
  if (!digest) return 0;
  bzero(digest, SHA384_DIGEST_LENGTH);
  if (!uuid || strlen(uuid) != 36) return 0;
  return verifiedVolumeQuery(device, uuid, digest);
}

int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size) {
  if (!uuid || !device || !path || size < 6 || strlen(uuid) != 36) return 0;
  *device = NODEV;
  path[0] = '\0';
  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSDictionary *properties = OSDictionary::withCapacity(1);
  OSString *wanted = OSString::withCString(uuid);
  if (!matching || !properties || !wanted) {
    OSSafeReleaseNULL(wanted);
    OSSafeReleaseNULL(properties);
    OSSafeReleaseNULL(matching);
    return 0;
  }
  const bool ready = properties->setObject("UUID", wanted) &&
                     matching->setObject("IOPropertyMatch", properties);
  wanted->release();
  properties->release();
  OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
  matching->release();
  if (!iterator) return 0;

  unsigned matches = 0;
  bool authenticated = false;
  dev_t candidate = NODEV;
  char candidatePath[64] = {};
  while (OSObject *object = iterator->getNextObject()) {
    IOService *media = OSDynamicCast(IOService, object);
    if (!media) continue;
    if (++matches != 1) {
      authenticated = false;
      break;
    }
    OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
    OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
    OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (!identity || strcmp(identity->getCStringNoCopy(), uuid) != 0 || !name || !mjr || !mnr ||
        !name->getLength() || name->getLength() >= sizeof(candidatePath) - 6 ||
        name->getLength() >= size - 6 || mjr->unsigned64BitValue() > 255 ||
        mnr->unsigned64BitValue() > 0xffffff) {
      continue;
    }
    candidate = static_cast<dev_t>(makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue()));
    if (!native_verified_block_root_authorized(candidate)) continue;
    snprintf(candidatePath, sizeof(candidatePath), "/dev/%s", name->getCStringNoCopy());
    authenticated = true;
  }
  iterator->release();
  if (!authenticated || matches != 1) return 0;
  *device = candidate;
  strlcpy(path, candidatePath, size);
  return 1;
}

bool tegra_nvme_bootstrap_controller(IOService *provider) {
  if (!provider) return false;
  if (gController) return true;
  TegraNvmeController *ctrl = new TegraNvmeController;
  if (!ctrl) return false;
  if (!ctrl->init() || !ctrl->attach(provider) || !ctrl->start(provider)) {
    ctrl->detach(provider);
    ctrl->release();
    return false;
  }
  ctrl->release(); // retained by provider attachment
  return true;
}
}
