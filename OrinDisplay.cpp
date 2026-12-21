// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bare-metal Jetson AGX Orin 64G DisplayPort scanout driver (ported from xnulinux
// kexts/XnuDisplay/XnuDisplay.cpp / DroidVMDisplay).
//
// Bare-metal adaptations vs xnulinux:
//   1. Inline no-op VirtioGpu stub (no DroidVMVirtioGpu.h / virtio-gpu hardware).
//   2. DisplayDriverMeta parent is &IOMobileFramebufferLegacy::gMetaClass.
//   3. Default refresh rate is 60 Hz (boot-arg droidvm-display-hz overrides 30..240).
//   4. Scanout at 0x1035E00000 is mapped with kIOMapAnywhere | kIOMapWriteCombineCache
//      (Normal-NC once /memory spans 0x1035E00000). All scanout writes use aligned
//      volatile uint64_t/uint32_t stores + dsb ishst; never bzero/memset/memcpy to WC.
//   5. Periodic pixel log: OrinDisplay: frame=%llu fmt=%#x lit=%llu center=%#llx
//      on frames 1, 10, 60, and every 300 frames. Omits native_kext_start/stop.

#include "IOMobileFramebufferABI.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/clock.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <pexpert/device_tree.h>

extern "C" task_t kernel_task;

// IOMobileFramebufferLegacy / IOMFBSwapIORequest / IOMFBNotifyRequest offsets (26C5035r,
// verified from kernelcache.decompressed; IOMobileFramebufferLegacy sizeof = 0x23a0).
static constexpr size_t kCurrentSwap = 8192;
static constexpr size_t kSwapQueueFirst = 8200;
static constexpr size_t kSwapQueueLast = 8208;
static constexpr size_t kDisplayWidth = 8624;
static constexpr size_t kDisplayHeight = 8628;
static constexpr size_t kLastCompletedSwapId = 8636;
static constexpr size_t kSystemPowerState = 8652;
static constexpr size_t kAPIPowerState = 8656;
static constexpr size_t kHardwarePowered = 8660;
static constexpr size_t kSwapInfoHeld = 9106; // 1-byte uint8_t in 26C5035r
static constexpr size_t kHardwareStarted = 140;

static constexpr size_t kSwapId = 1140;
static constexpr size_t kSwapLayers = 1144;
static constexpr size_t kSwapUnblocked = 1148;
static constexpr size_t kSwapInfoA = 1064;
static constexpr size_t kSwapInfoB = 1152;
static constexpr size_t kSwapKind = 1164;
static constexpr size_t kSwapMainSurface = 3336;
static constexpr unsigned kSwapLayerCount = 4;
static constexpr size_t kSwapNext = 4040;
static constexpr size_t kSwapPrev = 4048;

static constexpr size_t kNotifyAsyncReference = 24;
static constexpr size_t kNotifyMask = 120;
static constexpr size_t kNotifyLastTime = 128;

static constexpr size_t kElementID = 16;
static constexpr size_t kElementScore = 24;

template <typename T>
static T &at(void *base, size_t offset) {
  return *reinterpret_cast<T *>(static_cast<uint8_t *>(base) + offset);
}

static inline void scanoutStoreBarrier() {
#if defined(__aarch64__)
  __asm__ volatile("dsb ishst" ::: "memory");
#else
  __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
}

// Write solid 32-bit ARGB pixels to WC scanout using aligned volatile 64/32-bit stores only.
static inline void fillScanoutRow(uint8_t *dst, uint32_t argb, uint64_t pixels) {
  const uintptr_t addr = reinterpret_cast<uintptr_t>(dst);
  if (!pixels || (addr & 3U)) return;
  uint64_t i = 0;
  if (addr & 4U) {
    *reinterpret_cast<volatile uint32_t *>(dst) = argb;
    dst += 4;
    ++i;
  }
  const uint64_t pair = (uint64_t(argb) << 32) | uint64_t(argb);
  volatile uint64_t *dst64 = reinterpret_cast<volatile uint64_t *>(dst);
  for (; i + 1 < pixels; i += 2) {
    *dst64++ = pair;
  }
  if (i < pixels) {
    *reinterpret_cast<volatile uint32_t *>(dst64) = argb;
  }
}

// Copy pixels from cacheable source DRAM to WC scanout using aligned volatile 64/32-bit stores only.
static inline void writeScanoutRow(uint8_t *dst, const uint8_t *src, uint64_t pixels) {
  const uintptr_t addr = reinterpret_cast<uintptr_t>(dst);
  if (!pixels || (addr & 3U)) return;
  uint64_t i = 0;
  if (addr & 4U) {
    uint32_t v = 0;
    memcpy(&v, src, sizeof(v));
    *reinterpret_cast<volatile uint32_t *>(dst) = v;
    dst += 4;
    src += 4;
    ++i;
  }
  volatile uint64_t *dst64 = reinterpret_cast<volatile uint64_t *>(dst);
  for (; i + 1 < pixels; i += 2) {
    uint64_t v = 0;
    memcpy(&v, src, sizeof(v));
    *dst64++ = v;
    src += 8;
  }
  if (i < pixels) {
    uint32_t v = 0;
    memcpy(&v, src, sizeof(v));
    *reinterpret_cast<volatile uint32_t *>(dst64) = v;
  }
}

// Kernel interfaces resolved against 26C5035r embedded kexts.
void iomfbUpdateSwapInfoState(IOMobileFramebufferLegacy *, IOMFBSwapIORequest *, uint32_t)
    __asm("__ZN25IOMobileFramebufferLegacy28update_swap_info_state_gatedEP18IOMFBSwapIORequest24IOMFBSwapCompletionState");
void iomfbSwapInfoDispatch(IOMobileFramebufferLegacy *, void *)
    __asm("__ZN25IOMobileFramebufferLegacy31swap_info_notify_dispatch_gatedEPNS_12SwapInfoBlobE");
IOReturn userClientSendAsyncResult(io_user_reference_t *reference, IOReturn,
                                   io_user_reference_t *args, UInt32 count, IOOptionBits)
    __asm("__ZN12IOUserClient28sendAsyncResult64WithOptionsEPyiS0_jj");
uint64_t ioSurfaceWidth(const IOSurface *) __asm("__ZNK9IOSurface8getWidthEv");
uint64_t ioSurfaceHeight(const IOSurface *) __asm("__ZNK9IOSurface9getHeightEv");
uint64_t ioSurfaceBytesPerRow(const IOSurface *) __asm("__ZNK9IOSurface14getBytesPerRowEv");
uint64_t ioSurfaceBaseOffset(const IOSurface *) __asm("__ZNK9IOSurface13getBaseOffsetEv");
uint32_t ioSurfacePixelFormat(const IOSurface *) __asm("__ZNK9IOSurface14getPixelFormatEv");
OSObject *ioSurfaceCopyValue(const IOSurface *, const char *, uint32_t *)
    __asm("__ZNK9IOSurface9copyValueEPKcPj");
int ioSurfaceSetValue(IOSurface *, const char *, const OSMetaClassBase *, uint32_t *)
    __asm("__ZN9IOSurface8setValueEPKcPK15OSMetaClassBasePj");
IOMemoryDescriptor *ioSurfaceMemory(const IOSurface *)
    __asm("__ZNK9IOSurface19getMemoryDescriptorEv");
uint32_t ioSurfacePlaneCount(const IOSurface *) __asm("__ZNK9IOSurface13getPlaneCountEv");
uint64_t ioSurfacePlaneOffset(const IOSurface *, uint32_t)
    __asm("__ZNK9IOSurface14getPlaneOffsetEj");
uint64_t ioSurfacePlaneBytesPerRow(const IOSurface *, uint32_t)
    __asm("__ZNK9IOSurface19getPlaneBytesPerRowEj");
uint64_t ioSurfacePlaneBytesPerElement(const IOSurface *, uint32_t)
    __asm("__ZNK9IOSurface23getPlaneBytesPerElementEj");
uint64_t ioSurfacePlaneWidth(const IOSurface *, uint32_t)
    __asm("__ZNK9IOSurface13getPlaneWidthEj");
uint64_t ioSurfacePlaneHeight(const IOSurface *, uint32_t)
    __asm("__ZNK9IOSurface14getPlaneHeightEj");
OSObject *ioavTimingWithData(const void *data, uint32_t standardType, uint32_t timingStandard)
    __asm("__ZN22IOAVVideoTimingElement8withDataEPK19IOAVVideoTimingData16IOAVStandardType23IOAVVideoTimingStandard");
void ioavTimingSetColorElements(OSObject *, OSArray *)
    __asm("__ZN22IOAVVideoTimingElement16setColorElementsEP7OSArray");
OSObject *ioavColorWithCapabilities(uint32_t standardType, uint32_t depth, uint32_t encoding,
                                    uint32_t range, uint32_t eotf, uint32_t colorimetry, bool,
                                    const OSDictionary *, const OSDictionary *,
                                    const OSDictionary *, const OSSet *)
    __asm("__ZN21IOAVVideoColorElement16withCapabilitiesE16IOAVStandardTypej22IOAVVideoPixelEncoding26IOAVVideoColorDynamicRange"
          "18IOAVVideoColorEOTF20IOAVVideoColorimetrybPK12OSDictionaryS7_S7_PK5OSSet");

// Inline no-op VirtioGpu stub (bare-metal Orin always uses CPU scanout stage 1).
namespace {
class VirtioGpu {
public:
  const char *start() { return "not present"; }
  bool ready() const { return false; }
};
} // namespace

class AppleParavirtGPU : public IOService {
  OSDeclareDefaultStructors(AppleParavirtGPU)
public:
  bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(AppleParavirtGPU, IOService)

bool AppleParavirtGPU::start(IOService *provider) {
  if (!IOService::start(provider)) return false;
  setProperty("DisplayPortCount", 1ULL, 32);
  registerService();
  IOLog("OrinDisplay: AppleParavirtGPU on %s, 1 display port\n",
        provider ? provider->getName() : "(null)");
  return true;
}

class OrinDisplay : public IOMobileFramebufferLegacy {
  OSDeclareDefaultStructors(OrinDisplay)
public:
  bool start(IOService *) override;
  void stop(IOService *) override;
  bool start_hardware() override;
  IOReturn stop_hardware_gated() override;
  IOReturn swap_begin_gated() override;
  IOReturn swap_wait(IOMobileFramebufferUserClient *, unsigned int, unsigned int,
                     unsigned int) override;
  IOReturn swap_submit(IOMFBSwapRec *, IOUserClient *, unsigned int *) override;
  IOReturn verify_swap(IOMFBSwapIORequest *) override;
  IOReturn swap_layer_map(IOMFBSwapIORequest *, unsigned int) override;
  IOReturn surface_layer_map(IOMFB::AP::DisplayedData *, unsigned int, IOSurface *) override;
  IOReturn surface_layer_unmap(IOMFB::AP::DisplayedData *, unsigned int) override;
  IOReturn set_display_device(unsigned int) override;
  IOReturn set_digital_out_mode(unsigned int, unsigned int) override;
  IOReturn get_dot_pitch(unsigned int *) override;
  IOReturn get_gamma_table(IOMFBGammaTable *) override;
  IOReturn set_gamma_table(IOMFBGammaTable *) override;
  IOReturn set_color_remap_mode(DisplayColorRemapMode) override;
  IOReturn get_color_remap_mode(DisplayColorRemapMode *) const override;
  IOReturn swap_set_color_matrix(IOMFBColorFixedMatrix *, IOMFBColorMatrixFunction,
                                 unsigned int) override;
  IOReturn set_notify_tag_mask_gated(IOMFB_NotificationType, IOMFBNotifyRequest *,
                                     unsigned int) override;
  IOReturn supported_frame_info(unsigned int, unsigned int *, char (*)[64],
                                unsigned int *) override;
  IOReturn factory_portal(void *, task *) override;
  IOReturn executeFactoryConfigurations_gated() override;
  IOReturn set_frame_info_notification_state_gated(IOMFBNotifyRequest *, bool) override;
  IOReturn do_swap_info_notify_gated(IOMFBNotifyRequest *, const SwapInfoBlob *) override;
  IOReturn notify_swap_done_gated(unsigned int, ::SwapInfoBlob *, unsigned int *,
                                  unsigned int) override;
  IOReturn notify_crc_ready_gated(unsigned int) override;
  bool are_timings_enabled() const override;
  IOReturn do_power_state_change_gated() override;
  IOReturn set_parameter(IOMFBParameterName, const unsigned long long *, unsigned int) override;

private:
  uint32_t fRefreshHz = 60;
  bool fHiDPI = false;
  uint32_t fWidthMM = 0, fHeightMM = 0;
  static constexpr uint32_t kColorID = 100, kTimingID = 1000;

  bool clean_queue_gated();
  void program_hardware_gated();
  void copySurface(IOSurface *, bool refresh = false);
  void requestCopy(IOSurface *, bool refresh);
  bool awaitFrame(IOSurface *);
  void copyLoop();
  static void copyThreadMain(void *, wait_result_t);
  const uint8_t *surfaceBytes(IOSurface *, IOMemoryDescriptor *);
  void releaseSurfaceMaps();
  void stopCopies();
  bool createDisplayAttributes();
  static void vblFired(OSObject *, IOTimerEventSource *);

  struct SwapInfo {
    uint32_t swapID;
    uint64_t words[5];
  };
  static_assert(sizeof(SwapInfo) == 48, "IOMobileFramebufferLegacy::SwapInfoBlob");
  static constexpr unsigned kSwapInfoRing = 6;

  VirtioGpu fGpu;
  PE_Video fVideo = {};
  IOMemoryMap *fScanoutMap = nullptr;
  uint8_t *fHalfToByte = nullptr;
  uint16_t *fRow = nullptr;
  uint32_t *fLine = nullptr;
  uint8_t fXr10ToByte[1024] = {};
  uint64_t fRowBytes = 0;
  uint8_t *fScanout = nullptr;
  IOTimerEventSource *fVBL = nullptr;
  DisplayColorRemapMode fColorRemapMode = static_cast<DisplayColorRemapMode>(0);
  uint32_t fSurfaceFormat = 0;
  bool fDisplayOn = false;
  uint64_t fFrames = 0;
  uint64_t fMainLayerShape = 0;
  uint64_t fTicks = 0, fDropped = 0, fReported = 0, fSwapLogs = 0;
  uint64_t fWaitFailures = 0, fWaitReleased = 0;
  uint64_t fCopies = 0, fCopyNs = 0, fCopyMaxNs = 0;
  uint64_t fDirtyRowsTotal = 0, fTotalRowsTotal = 0;
  uint64_t *fRowHash = nullptr;
  uint64_t fRowHashCap = 0;
  uint64_t fScanoutWidth = 0, fScanoutHeight = 0;
  bool fScanoutSynced = false;

  struct SurfaceMap {
    IOSurface *surface = nullptr;
    IOMemoryDescriptor *memory = nullptr;
    IOMemoryMap *map = nullptr;
    uint64_t used = 0;
  };
  static constexpr unsigned kSurfaceMaps = 4;
  SurfaceMap fSurfaceMaps[kSurfaceMaps];
  uint64_t fSurfaceMapClock = 0;

  IOLock *fCopyLock = nullptr;
  IOSurface *fCopyNext = nullptr;
  IOSurface *fCopyingSurface = nullptr;
  bool fCopyRefresh = false, fCopyingRefresh = false, fCopyStop = false, fCopyThreadDone = false;
  bool isShownSurfaceBusy();
  uint64_t fCopiesSkipped = 0;
  uint32_t fSeedFence = 1;
  uint32_t fAwaitAborts = 0;
  uint64_t fLastCopyDone = 0;
  volatile bool fLastFrameLate = false, fSeenPending = false;
  bool framePending(IOSurface *);
  uint64_t fSubmitted = 0, fStalled = 0;
  SwapInfo fSwapInfo[kSwapInfoRing] = {};
  static constexpr unsigned kRefreshTicks = 30;
  IOSurface *fShown = nullptr;
  unsigned fRefreshLeft = 0;
  unsigned fSwapInfoRead = 0, fSwapInfoWrite = 0;
};

static struct DisplayDriverMeta : OSMetaClass {
  DisplayDriverMeta()
      : OSMetaClass("AppleCLCD2", &IOMobileFramebufferLegacy::gMetaClass,
                    sizeof(IOMobileFramebufferLegacy)) {}
  OSObject *alloc() const override { return nullptr; }
} gDisplayDriverMeta;

OSDefineMetaClassWithInit(OrinDisplay, IOMobileFramebufferLegacy, )
OrinDisplay::MetaClass::MetaClass()
    : OSMetaClass("AppleParavirtDisplay", &gDisplayDriverMeta, sizeof(OrinDisplay)) {}
OSDefineDefaultStructors(OrinDisplay, IOMobileFramebufferLegacy)

static IOPMPowerState gPowerStates[2] = {
    {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {1, kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0},
};

bool OrinDisplay::start(IOService *provider) {
  fRefreshHz = 60;
  PE_parse_boot_argn("droidvm-display-hz", &fRefreshHz, sizeof(fRefreshHz));
  if (fRefreshHz < 30 || fRefreshHz > 240) fRefreshHz = 60;
  fSeedFence = 1;
  PE_parse_boot_argn("xnudisplay-fence", &fSeedFence, sizeof(fSeedFence));
  fAwaitAborts = 0;
  fLastCopyDone = 0;

  if (getPlatform()->getConsoleInfo(&fVideo) != kIOReturnSuccess || !fVideo.v_baseAddr ||
      fVideo.v_depth != 32) {
    IOLog("OrinDisplay: no 32-bit boot framebuffer (base %#lx depth %lu)\n",
          fVideo.v_baseAddr, fVideo.v_depth);
    return false;
  }
  unsigned hidpi = (fVideo.v_width >= 2560 && fVideo.v_height >= 1600) ? 1U : 0U;
  PE_parse_boot_argn("xnu-hidpi", &hidpi, sizeof(hidpi));
  fHiDPI = (hidpi != 0U);
  if (fHiDPI) {
    fWidthMM = static_cast<uint32_t>((fVideo.v_width * 254ULL + 1200ULL) / 2400ULL);
    fHeightMM = static_cast<uint32_t>((fVideo.v_height * 254ULL + 1200ULL) / 2400ULL);
  } else {
    fWidthMM = static_cast<uint32_t>((fVideo.v_width * 254ULL + 570ULL) / 1140ULL);
    fHeightMM = static_cast<uint32_t>((fVideo.v_height * 254ULL + 570ULL) / 1140ULL);
  }
  if (fWidthMM < 10U) fWidthMM = 10U;
  if (fHeightMM < 10U) fHeightMM = 10U;

  const uint64_t fbBytes = uint64_t(fVideo.v_rowBytes) * uint64_t(fVideo.v_height);
  if (!fbBytes || (fVideo.v_rowBytes & 3U)) {
    IOLog("OrinDisplay: invalid framebuffer geometry row=%lu height=%lu\n",
          fVideo.v_rowBytes, fVideo.v_height);
    return false;
  }

  IOMemoryDescriptor *memory = IOMemoryDescriptor::withPhysicalAddress(
      fVideo.v_baseAddr & ~3UL, fbBytes, kIODirectionInOut);
  if (memory) {
    // Normal-NC (write-combining) mapping for Orin DisplayPort scanout (0x1035E00000).
    fScanoutMap = memory->createMappingInTask(kernel_task, 0,
                                              kIOMapAnywhere | kIOMapWriteCombineCache);
    memory->release();
  }
  if (!fScanoutMap || !fScanoutMap->getVirtualAddress()) {
    OSSafeReleaseNULL(fScanoutMap);
    IOLog("OrinDisplay: cannot map framebuffer at %#lx\n", fVideo.v_baseAddr);
    return false;
  }
  fScanout = reinterpret_cast<uint8_t *>(fScanoutMap->getVirtualAddress());
  kprintf("OrinDisplay: scanout %#lx %lux%lu row %lu (WC)\n",
          fVideo.v_baseAddr, fVideo.v_width, fVideo.v_height, fVideo.v_rowBytes);
  IOLog("OrinDisplay: scanout %#lx %lux%lu row %lu (WC)\n",
        fVideo.v_baseAddr, fVideo.v_width, fVideo.v_height, fVideo.v_rowBytes);

  // Clear scanout to solid slate blue with aligned volatile 64/32-bit stores only.
  for (uint64_t y = 0; y < fVideo.v_height; ++y) {
    fillScanoutRow(fScanout + y * fVideo.v_rowBytes, 0xff203050U, fVideo.v_width);
  }
  scanoutStoreBarrier();

  (void)fGpu.start();

  fCopyLock = IOLockAlloc();
  thread_t copier = nullptr;
  if (!fCopyLock || kernel_thread_start(copyThreadMain, this, &copier) != KERN_SUCCESS) {
    IOLog("OrinDisplay: failed to start copy thread\n");
    if (fCopyLock) IOLockFree(fCopyLock);
    fCopyLock = nullptr;
    OSSafeReleaseNULL(fScanoutMap);
    fScanout = nullptr;
    return false;
  }
  thread_deallocate(copier);

  if (!IOMobileFramebufferLegacy::start(provider)) {
    IOLog("OrinDisplay: IOMobileFramebufferLegacy::start failed\n");
    stopCopies();
    OSSafeReleaseNULL(fScanoutMap);
    fScanout = nullptr;
    return false;
  }
  kprintf("OrinDisplay: started %ux%u @ %u Hz (%s, %ux%u mm)\n",
          display_width(), display_height(), fRefreshHz, fHiDPI ? "HiDPI" : "1x",
          fWidthMM, fHeightMM);
  IOLog("OrinDisplay: started %ux%u @ %u Hz (%s, %ux%u mm)\n",
        display_width(), display_height(), fRefreshHz, fHiDPI ? "HiDPI" : "1x",
        fWidthMM, fHeightMM);
  return true;
}

void OrinDisplay::stop(IOService *provider) {
  IOMobileFramebufferLegacy::stop(provider);
  stopCopies();
  releaseSurfaceMaps();
  if (fHalfToByte) IOFree(fHalfToByte, 16384);
  if (fRow) IOFree(fRow, fRowBytes);
  if (fLine) IOFree(fLine, fVideo.v_width * 4);
  fHalfToByte = nullptr;
  fRow = nullptr;
  fLine = nullptr;
  if (fShown) {
    IOSurface *prev = fShown;
    __atomic_store_n(&fShown, static_cast<IOSurface *>(nullptr), __ATOMIC_RELEASE);
    reinterpret_cast<OSObject *>(prev)->release();
  }
  OSSafeReleaseNULL(fScanoutMap);
  fScanout = nullptr;
  if (fRowHash) IOFree(fRowHash, fRowHashCap * sizeof(uint64_t));
  fRowHash = nullptr;
  fRowHashCap = 0;
  fScanoutSynced = false;
  fScanoutWidth = 0;
  fScanoutHeight = 0;
}

bool OrinDisplay::start_hardware() {
  if (!createDisplayAttributes()) return false;
  fVBL = IOTimerEventSource::timerEventSource(this, vblFired);
  if (!fVBL || getWorkLoop()->addEventSource(fVBL) != kIOReturnSuccess) {
    IOLog("OrinDisplay: failed to create VBL timer\n");
    OSSafeReleaseNULL(fVBL);
    return false;
  }
  fVBL->enable();
  at<uint8_t>(this, kHardwareStarted) = 1;
  PMinit();
  getPlatform()->PMRegisterDevice(getProvider(), this);
  registerPowerDriver(this, gPowerStates, 2);
  hotPlug_notify(1);
  IOLog("OrinDisplay: hardware started\n");
  return true;
}

IOReturn OrinDisplay::stop_hardware_gated() {
  if (fVBL) {
    fVBL->cancelTimeout();
    getWorkLoop()->removeEventSource(fVBL);
    OSSafeReleaseNULL(fVBL);
  }
  return kIOReturnSuccess;
}

void OrinDisplay::vblFired(OSObject *owner, IOTimerEventSource *) {
  static_cast<OrinDisplay *>(owner)->swap_begin_gated();
}

bool OrinDisplay::clean_queue_gated() {
  if (at<IOMFBSwapIORequest *>(this, kCurrentSwap) ||
      !at<IOMFBSwapIORequest *>(this, kSwapQueueFirst)) {
    return false;
  }
  if (dropObsoleteSwaps_gated()) return false;
  dropNoOpSwaps_gated();
  dropAbortedSwaps_gated(false);
  dropDummySwaps_gated();
  return at<IOMFBSwapIORequest *>(this, kSwapQueueFirst) != nullptr;
}

IOReturn OrinDisplay::swap_begin_gated() {
  if (!fVBL) return kIOReturnNotReady;
  fVBL->cancelTimeout();
  const uint64_t frames = fFrames;
  while (clean_queue_gated()) {
    IOMFBSwapIORequest *swap = at<IOMFBSwapIORequest *>(this, kSwapQueueFirst);
    at<IOMFBSwapIORequest *>(this, kCurrentSwap) = swap;
    iomfbUpdateSwapInfoState(this, swap, 2);
    IOMFBSwapIORequest *next = at<IOMFBSwapIORequest *>(swap, kSwapNext);
    IOMFBSwapIORequest **prev = at<IOMFBSwapIORequest **>(swap, kSwapPrev);
    if (next) at<IOMFBSwapIORequest **>(next, kSwapPrev) = prev;
    else at<IOMFBSwapIORequest **>(this, kSwapQueueLast) = prev;
    *prev = next;
    // clean_queue_gated() already ran dropObsolete/NoOp/Aborted/DummySwaps; in 26C5035r
    // req+1164 is a 0..8 swap kind enum rather than the 26.5 drop-reasons bitmask.
    program_hardware_gated();
  }
  if (fFrames == frames && fShown && fRefreshLeft) {
    const unsigned elapsed = kRefreshTicks - --fRefreshLeft;
    if (!(elapsed & (elapsed - 1)) || !fRefreshLeft) requestCopy(fShown, true);
  }
  if (at<IOMFBSwapIORequest *>(this, kSwapQueueFirst)) fStalled++;
  if (++fTicks % (60 * fRefreshHz) == 0 &&
      fSubmitted + fFrames + fDropped + fStalled != fReported) {
    fReported = fSubmitted + fFrames + fDropped + fStalled;
    IOLog("OrinDisplay: %llu swaps (%llu shown %llu drop %llu stall), %llu copies mean %llu us max %llu us (dirty %llu/%llu rows), %llu skipped, %llu waits rel\n",
          fSubmitted, fFrames, fDropped, fStalled, fCopies,
          fCopies ? fCopyNs / fCopies / 1000 : 0, fCopyMaxNs / 1000,
          fDirtyRowsTotal, fTotalRowsTotal, fCopiesSkipped, fWaitReleased);
    fCopies = fCopyNs = fCopyMaxNs = fDirtyRowsTotal = fTotalRowsTotal = 0;
  }
  return fVBL->setTimeoutUS(1000000 / fRefreshHz);
}

bool OrinDisplay::isShownSurfaceBusy() {
  IOSurface *shown = __atomic_load_n(&fShown, __ATOMIC_ACQUIRE);
  if (!shown || !fCopyLock) return false;
  IOLockLock(fCopyLock);
  const bool busy = (fCopyNext == shown && !fCopyRefresh) ||
                    (fCopyingSurface == shown && !fCopyingRefresh);
  IOLockUnlock(fCopyLock);
  return busy ? true : framePending(shown);
}

IOReturn OrinDisplay::swap_wait(IOMobileFramebufferUserClient *client, unsigned int swapID,
                                unsigned int options, unsigned int timeout) {
  const IOReturn result = IOMobileFramebufferLegacy::swap_wait(client, swapID, options, timeout);
  if (result == kIOReturnBusy && (options & 0x7fffffffu) == 0 &&
      swapID == at<uint32_t>(this, kLastCompletedSwapId)) {
    if (!isShownSurfaceBusy()) {
      fWaitReleased++;
      return kIOReturnSuccess;
    }
    return kIOReturnBusy;
  }
  if (result != kIOReturnSuccess && (++fWaitFailures <= 20 || fWaitFailures % 1000 == 0)) {
    IOLog("OrinDisplay: swap_wait(%u, %#x, %u) = %#x (%llu fail)\n",
          swapID, options, timeout, result, fWaitFailures);
  }
  return result;
}

IOReturn OrinDisplay::swap_submit(IOMFBSwapRec *rec, IOUserClient *client, unsigned int *out) {
  return IOMobileFramebufferLegacy::swap_submit(rec, client, out);
}

IOReturn OrinDisplay::do_power_state_change_gated() {
  const bool on = at<uint32_t>(this, kSystemPowerState) && at<uint32_t>(this, kAPIPowerState);
  if (on == fDisplayOn) return kIOReturnSuccess;
  fDisplayOn = on;
  at<uint32_t>(this, kHardwarePowered) = on;
  IOLog("OrinDisplay: display %s\n", on ? "on" : "off");
  powerstate_notify(true, on);
  return kIOReturnSuccess;
}

IOReturn OrinDisplay::set_parameter(IOMFBParameterName name, const unsigned long long *values,
                                    unsigned int count) {
  if (static_cast<uint32_t>(name) != UINT32_MAX) {
    return IOMobileFramebufferLegacy::set_parameter(name, values, count);
  }
  if (count != 4 || !values) return kIOReturnBadArgument;
  return kIOReturnSuccess;
}

void OrinDisplay::program_hardware_gated() {
  IOMFBSwapIORequest *swap = at<IOMFBSwapIORequest *>(this, kCurrentSwap);
  const uint32_t swapId = at<uint32_t>(swap, kSwapId);
  const uint32_t layers = at<uint32_t>(swap, kSwapLayers);
  const uint32_t unblocked = at<uint32_t>(swap, kSwapUnblocked);
  const uint32_t kind = at<uint32_t>(swap, kSwapKind);
  if (fSwapLogs < 4) {
    ++fSwapLogs;
    IOLog("OrinDisplay: swap id=%u layers=%#x unblocked=%#x kind=%u s=[%p,%p,%p,%p]\n",
          swapId, layers, unblocked, kind,
          at<IOSurface *>(swap, kSwapMainSurface + 0),
          at<IOSurface *>(swap, kSwapMainSurface + 8),
          at<IOSurface *>(swap, kSwapMainSurface + 16),
          at<IOSurface *>(swap, kSwapMainSurface + 24));
  }
  IOSurface *surface = nullptr;
  uint64_t area = 0;
  for (unsigned layer = 0; layer < kSwapLayerCount; ++layer) {
    IOSurface *candidate = at<IOSurface *>(swap, kSwapMainSurface + 8 * layer);
    if (!candidate) continue;
    const uint64_t w = ioSurfaceWidth(candidate), h = ioSurfaceHeight(candidate);
    if (w * h > area) {
      area = w * h;
      surface = candidate;
    }
  }
  if (surface && area * 4 >= uint64_t(fVideo.v_width) * uint64_t(fVideo.v_height)) {
    const uint64_t mw = ioSurfaceWidth(surface), mh = ioSurfaceHeight(surface);
    const uint32_t mf = ioSurfacePixelFormat(surface);
    const uint64_t shape = (mw << 32) ^ (mh << 16) ^ mf;
    if (shape != fMainLayerShape) {
      fMainLayerShape = shape;
      IOLog("OrinDisplay: desktop layer %llux%llu %#x (layers %#x)\n", mw, mh, mf, layers);
    }
    if (!fFrames++) {
      PE_initialize_console(nullptr, kPEDisableScreen);
    }
    requestCopy(surface, false);
    if (surface != fShown) {
      IOSurface *prev = fShown;
      reinterpret_cast<OSObject *>(surface)->retain();
      __atomic_store_n(&fShown, surface, __ATOMIC_RELEASE);
      if (prev) reinterpret_cast<OSObject *>(prev)->release();
    }
    fRefreshLeft = (!fSeedFence || !fSeenPending || fLastFrameLate || fFrames <= 2)
                       ? kRefreshTicks
                       : 0;
  }
  swap_complete_gated();
}

static constexpr uint32_t kFormatBGRA = 'BGRA', kFormatRGhA = 'RGhA',
                          kFormatB3A8 = 'b3a8', kFormatLosslessBGRA = '&BGA';

static uint8_t halfToByte(uint16_t half) {
  const unsigned exponent = (half >> 10) & 31U, mantissa = half & 1023U;
  if ((half & 0x8000U) || (exponent == 31U && mantissa)) return 0;
  if (exponent >= 15U) return 255;
  const uint32_t scaled = (exponent ? 1024U + mantissa : mantissa) * 255U;
  const unsigned shift = exponent ? 25U - exponent : 24U;
  return static_cast<uint8_t>((scaled + (1U << (shift - 1U))) >> shift);
}

void OrinDisplay::requestCopy(IOSurface *surface, bool refresh) {
  reinterpret_cast<OSObject *>(surface)->retain();
  IOLockLock(fCopyLock);
  IOSurface *skipped = fCopyNext;
  if (skipped && refresh && !fCopyRefresh) {
    IOLockUnlock(fCopyLock);
    reinterpret_cast<OSObject *>(surface)->release();
    return;
  }
  fCopyNext = surface;
  fCopyRefresh = refresh;
  IOLockWakeup(fCopyLock, &fCopyNext, true);
  IOLockUnlock(fCopyLock);
  if (skipped) {
    fCopiesSkipped++;
    reinterpret_cast<OSObject *>(skipped)->release();
  }
}

void OrinDisplay::copyThreadMain(void *owner, wait_result_t) {
  static_cast<OrinDisplay *>(owner)->copyLoop();
  thread_terminate(current_thread());
}

void OrinDisplay::copyLoop() {
  IOLockLock(fCopyLock);
  while (!fCopyStop) {
    IOSurface *surface = fCopyNext;
    if (!surface) {
      IOLockSleep(fCopyLock, &fCopyNext, THREAD_UNINT);
      continue;
    }
    const bool refresh = fCopyRefresh;
    fCopyNext = nullptr;
    fCopyingSurface = surface;
    fCopyingRefresh = refresh;
    IOLockUnlock(fCopyLock);
    if (refresh ? !framePending(surface) : awaitFrame(surface)) {
      copySurface(surface, refresh);
      fLastCopyDone = mach_absolute_time();
    }
    IOLockLock(fCopyLock);
    fCopyingSurface = nullptr;
    fCopyingRefresh = false;
    IOLockUnlock(fCopyLock);
    reinterpret_cast<OSObject *>(surface)->release();
    IOLockLock(fCopyLock);
  }
  fCopyThreadDone = true;
  IOLockWakeup(fCopyLock, &fCopyThreadDone, false);
  IOLockUnlock(fCopyLock);
}

bool OrinDisplay::framePending(IOSurface *surface) {
  uint32_t unused = 0;
  OSObject *value = ioSurfaceCopyValue(surface, "XnuDisplayPending", &unused);
  const bool pending = (value == kOSBooleanTrue);
  OSSafeReleaseNULL(value);
  return pending;
}

bool OrinDisplay::awaitFrame(IOSurface *surface) {
  if (fSeedFence) {
    uint32_t unused = 0;
    OSObject *value = ioSurfaceCopyValue(surface, "XnuDisplayFence", &unused);
    if (value != kOSBooleanTrue) {
      ioSurfaceSetValue(surface, "XnuDisplayFence", kOSBooleanTrue, &unused);
    }
    OSSafeReleaseNULL(value);
  }
  if (!framePending(surface)) {
    fLastFrameLate = false;
    fAwaitAborts = 0;
    return true;
  }
  fSeenPending = true;
  const uint64_t begin = mach_absolute_time();
  uint64_t sinceCopyNs = 0;
  if (fLastCopyDone) absolutetime_to_nanoseconds(begin - fLastCopyDone, &sinceCopyNs);
  const bool mustFinish = (fAwaitAborts > 0) ||
                          (fLastCopyDone != 0 && sinceCopyNs >= (1000000000ULL / fRefreshHz));
  uint64_t ns = 0;
  bool pending = true, newer = false;
  unsigned polls = 0;
  IOLockLock(fCopyLock);
  while (!fCopyStop && (pending = framePending(surface)) &&
         (mustFinish || !(newer = fCopyNext && !fCopyRefresh)) && ns < 100000000ULL) {
    AbsoluteTime deadline;
    clock_interval_to_deadline(polls < 4 ? 100 : 250, kMicrosecondScale, &deadline);
    polls++;
    IOLockSleepDeadline(fCopyLock, &fCopyNext, deadline, THREAD_UNINT);
    absolutetime_to_nanoseconds(mach_absolute_time() - begin, &ns);
  }
  IOLockUnlock(fCopyLock);
  fLastFrameLate = pending;
  const bool dropped = pending && newer;
  fAwaitAborts = dropped ? (fAwaitAborts + 1) : 0;
  return !dropped;
}

const uint8_t *OrinDisplay::surfaceBytes(IOSurface *surface, IOMemoryDescriptor *memory) {
  SurfaceMap *slot = &fSurfaceMaps[0];
  for (SurfaceMap &entry : fSurfaceMaps) {
    if (entry.surface == surface && entry.memory == memory) {
      entry.used = ++fSurfaceMapClock;
      return reinterpret_cast<const uint8_t *>(entry.map->getVirtualAddress());
    }
    if (entry.used < slot->used) slot = &entry;
  }
  if (slot->surface) {
    slot->map->release();
    slot->memory->complete();
    slot->memory->release();
    reinterpret_cast<OSObject *>(slot->surface)->release();
    *slot = {};
  }
  if (memory->prepare() != kIOReturnSuccess) return nullptr;
  IOMemoryMap *map = memory->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapReadOnly);
  if (!map) {
    memory->complete();
    return nullptr;
  }
  memory->retain();
  reinterpret_cast<OSObject *>(surface)->retain();
  *slot = {surface, memory, map, ++fSurfaceMapClock};
  return reinterpret_cast<const uint8_t *>(map->getVirtualAddress());
}

void OrinDisplay::stopCopies() {
  if (!fCopyLock) return;
  IOLockLock(fCopyLock);
  fCopyStop = true;
  IOLockWakeup(fCopyLock, &fCopyNext, true);
  while (!fCopyThreadDone) IOLockSleep(fCopyLock, &fCopyThreadDone, THREAD_UNINT);
  IOSurface *left = fCopyNext;
  fCopyNext = nullptr;
  fCopyingSurface = nullptr;
  fCopyingRefresh = false;
  IOLockUnlock(fCopyLock);
  if (left) reinterpret_cast<OSObject *>(left)->release();
  IOLockFree(fCopyLock);
  fCopyLock = nullptr;
}

void OrinDisplay::releaseSurfaceMaps() {
  for (SurfaceMap &entry : fSurfaceMaps) {
    if (!entry.surface) continue;
    entry.map->release();
    entry.memory->complete();
    entry.memory->release();
    reinterpret_cast<OSObject *>(entry.surface)->release();
    entry = {};
  }
}

static inline uint64_t hashRow64(const uint8_t *row, uint64_t bytes) {
  const uint64_t n = bytes >> 3;
  uint64_t a0 = 0x9e3779b97f4a7c15ULL, a1 = 0xbf58476d1ce4e5b9ULL;
  uint64_t a2 = 0x94d049bb133111ebULL, a3 = 0xd6e8feb86659fd93ULL;
  uint64_t i = 0;
  for (; i + 4 <= n; i += 4) {
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    memcpy(&w0, row + (i + 0) * 8, 8);
    memcpy(&w1, row + (i + 1) * 8, 8);
    memcpy(&w2, row + (i + 2) * 8, 8);
    memcpy(&w3, row + (i + 3) * 8, 8);
    a0 = (a0 ^ w0) * 0x9e3779b97f4a7c15ULL; a0 ^= a0 >> 31;
    a1 = (a1 ^ w1) * 0xbf58476d1ce4e5b9ULL; a1 ^= a1 >> 29;
    a2 = (a2 ^ w2) * 0x94d049bb133111ebULL; a2 ^= a2 >> 33;
    a3 = (a3 ^ w3) * 0xd6e8feb86659fd93ULL; a3 ^= a3 >> 27;
  }
  for (; i < n; ++i) {
    uint64_t w = 0;
    memcpy(&w, row + i * 8, 8);
    a0 = (a0 ^ w) * 0x9e3779b97f4a7c15ULL; a0 ^= a0 >> 31;
  }
  if (bytes & 4) {
    uint32_t tail = 0;
    memcpy(&tail, row + (n << 3), 4);
    a1 = (a1 ^ tail) * 0xbf58476d1ce4e5b9ULL; a1 ^= a1 >> 29;
  }
  uint64_t h = a0 ^ (a1 * 0x9e3779b97f4a7c15ULL) ^ (a2 * 0xbf58476d1ce4e5b9ULL) ^
               (a3 * 0x94d049bb133111ebULL);
  h ^= h >> 33;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33;
  return h;
}

void OrinDisplay::copySurface(IOSurface *surface, bool refresh) {
  const uint64_t width = ioSurfaceWidth(surface), height = ioSurfaceHeight(surface);
  uint64_t rowBytes = ioSurfaceBytesPerRow(surface);
  uint64_t base = ioSurfaceBaseOffset(surface);
  uint32_t format = ioSurfacePixelFormat(surface);
  const uint32_t origFormat = format;
  IOMemoryDescriptor *memory = ioSurfaceMemory(surface);
  if (format != fSurfaceFormat || !fFrames) {
    IOLog("OrinDisplay: surface %llux%llu row %llu offset %llu format %#x\n",
          width, height, rowBytes, base, format);
    fSurfaceFormat = format;
  }
  if (format == kFormatLosslessBGRA) {
    if (ioSurfacePlaneCount(surface) < 1 || ioSurfacePlaneBytesPerElement(surface, 0) != 4) return;
    base = ioSurfacePlaneOffset(surface, 0);
    rowBytes = ioSurfacePlaneBytesPerRow(surface, 0);
    format = kFormatBGRA;
  }
  if (format == kFormatB3A8) {
    if (ioSurfacePlaneCount(surface) < 1 || ioSurfacePlaneBytesPerElement(surface, 0) != 4) return;
    base = ioSurfacePlaneOffset(surface, 0);
    rowBytes = ioSurfacePlaneBytesPerRow(surface, 0);
  }
  const uint64_t pixelBytes = (format == kFormatRGhA) ? 8 : 4;
  if (!memory || !fScanout || rowBytes < width * pixelBytes ||
      (format != kFormatBGRA && format != kFormatRGhA && format != kFormatB3A8)) {
    return;
  }
  const uint64_t copyWidth = (width < fVideo.v_width) ? width : fVideo.v_width;
  const uint64_t copyHeight = (height < fVideo.v_height) ? height : fVideo.v_height;
  if (!fLine) {
    fRowBytes = fVideo.v_width * 8;
    fRow = static_cast<uint16_t *>(IOMalloc(fRowBytes));
    fLine = static_cast<uint32_t *>(IOMalloc(fVideo.v_width * 4));
    fHalfToByte = static_cast<uint8_t *>(IOMalloc(16384));
    if (!fRow || !fLine || !fHalfToByte) {
      if (fRow) IOFree(fRow, fRowBytes);
      if (fLine) IOFree(fLine, fVideo.v_width * 4);
      if (fHalfToByte) IOFree(fHalfToByte, 16384);
      fRow = nullptr;
      fLine = nullptr;
      fHalfToByte = nullptr;
      return;
    }
    for (uint32_t index = 0; index < 16384; ++index) {
      fHalfToByte[index] = halfToByte(static_cast<uint16_t>((index << 2) | 2));
    }
    for (uint32_t value = 0; value < 1024; ++value) {
      fXr10ToByte[value] = (value <= 384) ? 0
                           : (value >= 894) ? 255
                                            : static_cast<uint8_t>((value - 384) * 255 / 510);
    }
  }
  const uint64_t began = mach_absolute_time();
  const uint8_t *bytes = surfaceBytes(surface, memory);
  if (!bytes) return;

  const uint64_t frameIdx = fFrames;
  const bool samplePixel = !refresh &&
                           (frameIdx == 1 || frameIdx == 10 || frameIdx == 60 ||
                            (frameIdx != 0 && (frameIdx % 300) == 0));
  uint64_t lit = 0, center = 0;

  if (format == kFormatBGRA) {
    const uint64_t copyRowBytes = copyWidth * 4;
    const uint8_t *srcBase = bytes + base;
    uint64_t dirtyRows = 0;
    if (copyHeight > fRowHashCap) {
      if (fRowHash) IOFree(fRowHash, fRowHashCap * sizeof(uint64_t));
      fRowHashCap = copyHeight;
      fRowHash = static_cast<uint64_t *>(IOMalloc(copyHeight * sizeof(uint64_t)));
      if (!fRowHash) fRowHashCap = 0;
      fScanoutSynced = false;
    }
    const bool geomMatch = (fScanoutWidth == copyWidth && fScanoutHeight == copyHeight);
    if (!geomMatch) fScanoutSynced = false;
    const bool canDiff = fRowHash && fScanoutSynced && geomMatch;
    for (uint64_t y = 0; y < copyHeight; ++y) {
      const uint8_t *srcRow = srcBase + y * rowBytes;
      if (samplePixel) {
        for (uint64_t x = 0; x < copyWidth; ++x) {
          uint32_t px = 0;
          memcpy(&px, srcRow + x * 4, 4);
          if ((px & 0xffffffU) != 0U) ++lit;
          if (y == copyHeight / 2 && x == copyWidth / 2) center = px;
        }
      }
      bool writeRow = true;
      if (fRowHash) {
        const uint64_t h = hashRow64(srcRow, copyRowBytes);
        if (canDiff && h == fRowHash[y]) writeRow = false;
        else fRowHash[y] = h;
      }
      if (writeRow) {
        writeScanoutRow(fScanout + y * fVideo.v_rowBytes, srcRow, copyWidth);
        ++dirtyRows;
      }
    }
    if (fRowHash) {
      fScanoutSynced = true;
      fScanoutWidth = copyWidth;
      fScanoutHeight = copyHeight;
    }
    fDirtyRowsTotal += dirtyRows;
    fTotalRowsTotal += copyHeight;
  } else {
    fScanoutSynced = false;
    for (uint64_t y = 0; y < copyHeight; ++y) {
      uint8_t *line = fScanout + y * fVideo.v_rowBytes;
      const uint8_t *source = bytes + base + y * rowBytes;
      if (format == kFormatB3A8) {
        memcpy(fLine, source, copyWidth * 4);
        for (uint64_t x = 0; x < copyWidth; ++x) {
          const uint32_t bgr = fLine[x];
          fLine[x] = 0xff000000U |
                     (uint32_t(fXr10ToByte[(bgr >> 20) & 1023U]) << 16) |
                     (uint32_t(fXr10ToByte[(bgr >> 10) & 1023U]) << 8) |
                     uint32_t(fXr10ToByte[bgr & 1023U]);
          if (samplePixel) {
            if ((fLine[x] & 0xffffffU) != 0U) ++lit;
            if (y == copyHeight / 2 && x == copyWidth / 2) center = fLine[x];
          }
        }
      } else {
        memcpy(fRow, source, copyWidth * 8);
        const uint64_t *pixels = reinterpret_cast<const uint64_t *>(fRow);
        for (uint64_t x = 0; x < copyWidth; ++x) {
          const uint64_t rgba = pixels[x];
          fLine[x] = 0xff000000U |
                     (uint32_t(fHalfToByte[(rgba >> 2) & 0x3fffU]) << 16) |
                     (uint32_t(fHalfToByte[(rgba >> 18) & 0x3fffU]) << 8) |
                     uint32_t(fHalfToByte[(rgba >> 34) & 0x3fffU]);
          if (samplePixel) {
            if ((fLine[x] & 0xffffffU) != 0U) ++lit;
            if (y == copyHeight / 2 && x == copyWidth / 2) center = fLine[x];
          }
        }
      }
      writeScanoutRow(line, reinterpret_cast<const uint8_t *>(fLine), copyWidth);
    }
  }
  scanoutStoreBarrier();

  uint64_t ns = 0;
  absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
  fCopies++;
  fCopyNs += ns;
  if (ns > fCopyMaxNs) fCopyMaxNs = ns;
  if (samplePixel) {
    kprintf("OrinDisplay: frame=%llu fmt=%#x lit=%llu center=%#llx\n",
            frameIdx, origFormat, lit, center);
    IOLog("OrinDisplay: frame=%llu fmt=%#x lit=%llu center=%#llx\n",
          frameIdx, origFormat, lit, center);
  }
}

static bool appendNumber(OSDictionary *dict, const char *key, uint64_t value, unsigned bits = 32) {
  OSNumber *number = OSNumber::withNumber(value, bits);
  const bool done = number && dict->setObject(key, number);
  OSSafeReleaseNULL(number);
  return done;
}

static bool appendString(OSDictionary *dict, const char *key, const char *value) {
  OSString *string = OSString::withCString(value);
  const bool done = string && dict->setObject(key, string);
  OSSafeReleaseNULL(string);
  return done;
}

static bool appendDictionary(OSDictionary *dict, const char *key, OSDictionary *value) {
  const bool done = value && dict->setObject(key, value);
  OSSafeReleaseNULL(value);
  return done;
}

static OSDictionary *point(uint32_t x, uint32_t y) {
  OSDictionary *dict = OSDictionary::withCapacity(3);
  if (dict && !(appendNumber(dict, "X", x) && appendNumber(dict, "Y", y))) {
    OSSafeReleaseNULL(dict);
  }
  return dict;
}

bool OrinDisplay::createDisplayAttributes() {
  const uint32_t width = static_cast<uint32_t>(fVideo.v_width);
  const uint32_t height = static_cast<uint32_t>(fVideo.v_height);
  bool done = false;
  OSDictionary *attributes = OSDictionary::withCapacity(16);
  OSDictionary *product = OSDictionary::withCapacity(8);
  OSDictionary *chromaticity = OSDictionary::withCapacity(3);
  OSDictionary *whitePoint = point(20493, 21561);
  OSDictionary *transport = OSDictionary::withCapacity(2);
  OSDictionary *sourceLimits = OSDictionary::withCapacity(5);
  OSDictionary *scalingLimits = OSDictionary::withCapacity(2);
  OSArray *colors = OSArray::withCapacity(1);
  OSArray *timings = OSArray::withCapacity(1);
  OSArray *timingColors = OSArray::withCapacity(1);
  OSObject *color = ioavColorWithCapabilities(2, 8, 0, 0, 0, 16, false,
                                              nullptr, nullptr, nullptr, nullptr);
  uint8_t timingData[80] = {};
  const uint32_t hTotal = width + 160U, vTotal = height + 23U;
  at<uint32_t>(timingData, 4) = hTotal;
  at<uint32_t>(timingData, 8) = width;
  at<uint32_t>(timingData, 12) = 32U;
  at<uint32_t>(timingData, 16) = 80U;
  at<uint32_t>(timingData, 20) = 48U;
  at<uint32_t>(timingData, 28) = 1U;
  at<uint32_t>(timingData, 36) = vTotal;
  at<uint32_t>(timingData, 40) = height;
  at<uint32_t>(timingData, 44) = 6U;
  at<uint32_t>(timingData, 48) = 14U;
  at<uint32_t>(timingData, 52) = 3U;
  at<uint32_t>(timingData, 56) = fRefreshHz << 16;
  at<uint32_t>(timingData, 68) = hTotal * vTotal * fRefreshHz;
  OSObject *timing = ioavTimingWithData(timingData, 2, 4);
  do {
    if (!attributes || !product || !chromaticity || !whitePoint || !transport ||
        !sourceLimits || !scalingLimits || !colors || !timings || !timingColors ||
        !color || !timing) {
      break;
    }
    at<uint64_t>(color, kElementID) = kColorID;
    at<uint32_t>(color, kElementScore) = kColorID;
    at<uint64_t>(timing, kElementID) = kTimingID;
    at<uint32_t>(timing, kElementScore) = kTimingID;
    if (!colors->setObject(color) || !timingColors->setObject(color) ||
        !timings->setObject(timing)) {
      break;
    }
    ioavTimingSetColorElements(timing, timingColors);
    if (!(appendString(product, "ManufacturerID", "APP") &&
          appendNumber(product, "ProductID", 0) &&
          appendNumber(product, "SerialNumber", 0) &&
          appendString(product, "ProductName", "Orin Display") &&
          appendNumber(product, "WeekOfManufacture", 24) &&
          appendNumber(product, "YearOfManufacture", 2026))) {
      break;
    }
    if (!(appendDictionary(chromaticity, "Red", point(41943, 21627)) &&
          appendDictionary(chromaticity, "Green", point(19661, 39322)) &&
          appendDictionary(chromaticity, "Blue", point(9830, 3932)))) {
      break;
    }
    if (!appendNumber(whitePoint, "Gamma", 144179)) break;
    if (!(attributes->setObject("SupportsPQEOTF", kOSBooleanFalse) &&
          attributes->setObject("ProductAttributes", product) &&
          attributes->setObject("Chromaticity", chromaticity) &&
          attributes->setObject("DefaultColorSpaceIsSRGB", kOSBooleanFalse) &&
          attributes->setObject("DefaultWhitePoint", whitePoint) &&
          attributes->setObject("SupportsStandby", kOSBooleanTrue) &&
          appendNumber(attributes, "ContinuousFrequencySupport", 3) &&
          appendNumber(attributes, "MaxHorizontalImageSize", (fWidthMM + 5) / 10) &&
          appendNumber(attributes, "MaxVerticalImageSize", (fHeightMM + 5) / 10) &&
          appendNumber(attributes, "NativeFormatHorizontalPixels", width) &&
          appendNumber(attributes, "NativeFormatVerticalPixels", height) &&
          appendNumber(attributes, "PreciseAspectRatio", (uint64_t(width) << 16) / height))) {
      break;
    }
    if (!(appendString(transport, "Upstream", "Other") &&
          appendString(transport, "Downstream", "Other"))) {
      break;
    }
    if (!(appendNumber(sourceLimits, "MaxSrcBufferWidth", 16384) &&
          appendNumber(sourceLimits, "MaxSrcBufferHeight", 16384) &&
          appendNumber(sourceLimits, "MaxSrcRectWidth", 8192) &&
          appendNumber(sourceLimits, "MaxSrcRectTotal", 0) &&
          appendNumber(sourceLimits, "IOMFBMaxCompressedSizeInBytes", 0))) {
      break;
    }
    if (!(appendNumber(scalingLimits, "RGBLayer_MinScaleFraction", 4) &&
          appendNumber(scalingLimits, "RGBLayer_MaxScale", 4))) {
      break;
    }
    setProperty("IOMFBUUID", "4F52494E-5432-3334-0000-000000000001");
    if (OSDictionary *prefs = OSDictionary::withCapacity(0)) {
      setProperty("ParavirtDisplayPrefs", prefs);
      prefs->release();
    }
    setProperty("external", true);
    setProperty("primary", 0ULL, 32);
    done = setProperty("DisplayAttributes", attributes) &&
           setProperty("Transport", transport) &&
           setProperty("ColorElements", colors) &&
           setProperty("TimingElements", timings) &&
           setProperty("IOMFBMaxSrcPixels", sourceLimits) &&
           setProperty("IOMFBScalingLimits", scalingLimits);
  } while (false);
  OSSafeReleaseNULL(attributes);
  OSSafeReleaseNULL(product);
  OSSafeReleaseNULL(chromaticity);
  OSSafeReleaseNULL(whitePoint);
  OSSafeReleaseNULL(transport);
  OSSafeReleaseNULL(sourceLimits);
  OSSafeReleaseNULL(scalingLimits);
  OSSafeReleaseNULL(colors);
  OSSafeReleaseNULL(timings);
  OSSafeReleaseNULL(timingColors);
  OSSafeReleaseNULL(color);
  OSSafeReleaseNULL(timing);
  if (!done || set_digital_out_mode(kColorID, kTimingID) != kIOReturnSuccess) {
    IOLog("OrinDisplay: createDisplayAttributes failed\n");
    return false;
  }
  return true;
}

IOReturn OrinDisplay::set_digital_out_mode(unsigned int colorID, unsigned int timingID) {
  if (colorID != kColorID || timingID != kTimingID) return kIOReturnBadArgument;
  at<uint32_t>(this, kDisplayWidth) = static_cast<uint32_t>(fVideo.v_width);
  at<uint32_t>(this, kDisplayHeight) = static_cast<uint32_t>(fVideo.v_height);
  setProperty("DisplayWidth", fVideo.v_width, 32);
  setProperty("DisplayHeight", fVideo.v_height, 32);
  setProperty("DPTimingModeId", timingID, 32);
  return kIOReturnSuccess;
}

IOReturn OrinDisplay::get_dot_pitch(unsigned int *pitch) {
  if (!pitch || !fWidthMM) return kIOReturnBadArgument;
  *pitch = static_cast<unsigned int>((uint64_t(fVideo.v_width) * 2546ULL + uint64_t(fWidthMM) * 50ULL) /
                                     (uint64_t(fWidthMM) * 100ULL));
  return kIOReturnSuccess;
}

IOReturn OrinDisplay::verify_swap(IOMFBSwapIORequest *) {
  if (!fSubmitted++) IOLog("OrinDisplay: first swap submitted\n");
  return 1;
}
IOReturn OrinDisplay::swap_layer_map(IOMFBSwapIORequest *, unsigned int) { return kIOReturnSuccess; }
IOReturn OrinDisplay::surface_layer_map(IOMFB::AP::DisplayedData *, unsigned int, IOSurface *) {
  return kIOReturnSuccess;
}
IOReturn OrinDisplay::surface_layer_unmap(IOMFB::AP::DisplayedData *, unsigned int) {
  return kIOReturnSuccess;
}
IOReturn OrinDisplay::set_display_device(unsigned int) { return kIOReturnSuccess; }
IOReturn OrinDisplay::get_gamma_table(IOMFBGammaTable *) { return kIOReturnUnsupported; }
IOReturn OrinDisplay::set_gamma_table(IOMFBGammaTable *) { return kIOReturnSuccess; }
IOReturn OrinDisplay::set_color_remap_mode(DisplayColorRemapMode mode) {
  fColorRemapMode = mode;
  return kIOReturnSuccess;
}
IOReturn OrinDisplay::get_color_remap_mode(DisplayColorRemapMode *mode) const {
  if (!mode) return kIOReturnBadArgument;
  *mode = fColorRemapMode;
  return kIOReturnSuccess;
}
IOReturn OrinDisplay::swap_set_color_matrix(IOMFBColorFixedMatrix *, IOMFBColorMatrixFunction,
                                            unsigned int) {
  return kIOReturnSuccess;
}

IOReturn OrinDisplay::set_notify_tag_mask_gated(IOMFB_NotificationType type,
                                                IOMFBNotifyRequest *request, unsigned int mask) {
  if (type != 3 || !request) return kIOReturnBadArgument;
  at<uint32_t>(request, kNotifyMask) = mask;
  return kIOReturnSuccess;
}
IOReturn OrinDisplay::supported_frame_info(unsigned int, unsigned int *, char (*)[64],
                                           unsigned int *) {
  return kIOReturnUnsupported;
}
IOReturn OrinDisplay::factory_portal(void *, task *) { return kIOReturnUnsupported; }
IOReturn OrinDisplay::executeFactoryConfigurations_gated() { return kIOReturnUnsupported; }
IOReturn OrinDisplay::set_frame_info_notification_state_gated(IOMFBNotifyRequest *, bool) {
  return kIOReturnSuccess;
}

IOReturn OrinDisplay::notify_swap_done_gated(unsigned int swapID, ::SwapInfoBlob *, unsigned int *,
                                             unsigned int) {
  IOMFBSwapIORequest *swap = at<IOMFBSwapIORequest *>(this, kCurrentSwap);
  if (!swap) return kIOReturnBadArgument;
  SwapInfo *info = &fSwapInfo[fSwapInfoWrite];
  *info = {swapID,
           {mach_absolute_time(), 0, at<uint64_t>(swap, kSwapInfoA),
            at<uint32_t>(swap, kSwapInfoB), 0}};
  if (at<uint8_t>(this, kSwapInfoHeld)) {
    fSwapInfoWrite = (fSwapInfoWrite + 1) % kSwapInfoRing;
    return kIOReturnSuccess;
  }
  for (; fSwapInfoRead != fSwapInfoWrite; fSwapInfoRead = (fSwapInfoRead + 1) % kSwapInfoRing) {
    iomfbSwapInfoDispatch(this, &fSwapInfo[fSwapInfoRead]);
  }
  iomfbSwapInfoDispatch(this, info);
  return kIOReturnSuccess;
}

IOReturn OrinDisplay::do_swap_info_notify_gated(IOMFBNotifyRequest *request,
                                                const SwapInfoBlob *blob) {
  const SwapInfo *info = reinterpret_cast<const SwapInfo *>(blob);
  const uint32_t mask = at<uint32_t>(request, kNotifyMask);
  io_user_reference_t args[12] = {mask, info->swapID};
  unsigned count = 2;
  for (unsigned word = 0; word < 5; ++word) {
    if (!((mask >> word) & 1U)) continue;
    const uint64_t value = (word == 1) ? (info->words[0] - at<uint64_t>(request, kNotifyLastTime))
                                       : info->words[word];
    const unsigned need = (mask >> 31) ? 2U : 1U;
    if (count + need > 12U) continue;
    if (need == 2U) {
      args[count++] = static_cast<uint32_t>(value);
      args[count++] = value >> 32;
    } else {
      args[count++] = value;
    }
  }
  at<uint64_t>(request, kNotifyLastTime) = info->words[0];
  return userClientSendAsyncResult(&at<io_user_reference_t>(request, kNotifyAsyncReference),
                                   kIOReturnSuccess, args, count, kIOUserNotifyOptionCanDrop);
}

IOReturn OrinDisplay::notify_crc_ready_gated(unsigned int) { return kIOReturnSuccess; }
bool OrinDisplay::are_timings_enabled() const { return false; }
