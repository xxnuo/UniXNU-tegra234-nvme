// SPDX-License-Identifier: BSD-2-Clause-Patent
// Normal (non-stripped __mod_init_func) bootstrap service for Tegra234 source
// storage on Jetson AGX Orin 64G.
//
// Responsibilities:
//   1. Export native_source_storage_parent() returning IOBlockStorageDevice's
//      OSMetaClass once com.apple.iokit.IOStorageFamily is loaded.
//   2. Own the single unattended orin-autoreset=<seconds> timer calling
//      PEHaltRestart(kPERestartCPU) with a PSCI SYSTEM_RESET (0x84000009) SMC
//      fallback so unattended bring-up boots always return to Ubuntu Boot0001.
//   3. After IOStorageFamily registers IOBlockStorageDevice, invoke the deferred
//      metaclass constructors for IOBlockStorageDevice.cpp, TegraNvme.cpp, and
//      NativeRamBlock.cpp exactly once, then bootstrap TegraNvmeController and
//      (when /chosen/memory-map provides a RAMDisk seed) NativeRamBlock.

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
const OSMetaClass *native_source_storage_parent(void);
bool tegra_nvme_bootstrap_controller(IOService *provider);

// AppleKeyStoreState (drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp) callbacks.
bool native_aks_state_enabled(void);
uint32_t native_aks_lock_state(void);
int native_aks_per_user_not_found(void);
int native_aks_soft_screen_lock(void);
int native_aks_ref_key_enabled(void);
void native_keyevents_open_refused(void);
void native_aks_opened(void);
void native_aks_call(uint32_t selector, int32_t result);
void native_aks_call_detail(uint32_t selector, uint32_t scalar_in_count, uint64_t scalar_in0, int32_t result);
size_t native_aks_device_id(uint8_t *out, size_t capacity);

// Deferred constructors globalized by llvm-objcopy in scripts/build-tegra-nvme-storage.py.
// On Darwin Mach-O, __asm__ names omit automatic C underscore prepending, so two leading
// underscores match llvm-objcopy's raw Mach-O symbol __GLOBAL__sub_I_<file>.
void tegra_sub_i_ioblock(void) __asm("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void tegra_sub_i_nvme(void) __asm("__GLOBAL__sub_I_TegraNvme.cpp");
void tegra_sub_i_ramblock(void) __asm("__GLOBAL__sub_I_NativeRamBlock.cpp");
void tegra_sub_i_eth(void) __asm("__GLOBAL__sub_I_OrinStubEthernet.cpp") __attribute__((weak, visibility("hidden")));
void tegra_sub_i_cpumetal(void) __asm("__GLOBAL__sub_I_OrinCpuMetal.cpp") __attribute__((weak, visibility("hidden")));
void tegra_sub_i_display(void) __asm("__GLOBAL__sub_I_OrinDisplay.cpp") __attribute__((weak, visibility("hidden")));
void orin_register_prng_sysctl(void) __attribute__((weak, visibility("hidden")));

volatile uint32_t tegra_source_storage_state = 0;
volatile uint32_t tegra_nvme_autoreset_armed = 0;
volatile uint32_t tegra_nvme_autoreset_seconds = 0;
volatile uint32_t tegra_aks_started = 0;
volatile uint32_t tegra_aks_opened = 0;
volatile uint32_t tegra_aks_open_refused = 0;
volatile uint64_t tegra_aks_calls = 0;
volatile uint64_t tegra_aks_errors = 0;
volatile uint32_t tegra_aks_last_selector = 0;
volatile int32_t tegra_aks_last_result = 0;
volatile uint32_t tegra_aks_last_in_count = 0;
volatile uint64_t tegra_aks_last_in0 = 0;
}

// Hidden weak default overridden strongly when libAppleKeyStoreState.a is linked.
extern "C" __attribute__((weak, visibility("hidden"))) IOService *native_keyevents_allocate(void) {
  return nullptr;
}
extern "C" __attribute__((weak, visibility("hidden"))) void tegra_sub_i_eth(void) {}
extern "C" __attribute__((weak, visibility("hidden"))) void tegra_sub_i_cpumetal(void) {}
extern "C" __attribute__((weak, visibility("hidden"))) void tegra_sub_i_display(void) {}
extern "C" __attribute__((weak, visibility("hidden"))) void orin_register_prng_sysctl(void) {}

extern "C" bool native_aks_state_enabled(void) {
  uint32_t val = 1U;
  PE_parse_boot_argn("aks", &val, sizeof(val));
  return val != 0U;
}

extern "C" uint32_t native_aks_lock_state(void) { return 0U; }
extern "C" int native_aks_per_user_not_found(void) { return 1; }
extern "C" int native_aks_soft_screen_lock(void) { return 1; }

extern "C" int native_aks_ref_key_enabled(void) {
  uint32_t val = 0U;
  PE_parse_boot_argn("aks-refkey", &val, sizeof(val));
  return val != 0U ? 1 : 0;
}

extern "C" void native_keyevents_open_refused(void) {
  const uint32_t count = __atomic_add_fetch(&tegra_aks_open_refused, 1U, __ATOMIC_RELAXED);
  if (count == 1U) {
    kprintf("TegraSourceStorage: AppleKeyStore open refused (aks=%u)\n",
            native_aks_state_enabled() ? 1U : 0U);
  }
}

extern "C" void native_aks_opened(void) {
  const uint32_t count = __atomic_add_fetch(&tegra_aks_opened, 1U, __ATOMIC_RELAXED);
  if (count == 1U) {
    kprintf("TegraSourceStorage: AppleKeyStore user client opened\n");
  }
}

extern "C" void native_aks_call(uint32_t selector, int32_t result) {
  __atomic_fetch_add(&tegra_aks_calls, 1ULL, __ATOMIC_RELAXED);
  __atomic_store_n(&tegra_aks_last_selector, selector, __ATOMIC_RELAXED);
  __atomic_store_n(&tegra_aks_last_result, result, __ATOMIC_RELAXED);
  if (result != 0) {
    __atomic_fetch_add(&tegra_aks_errors, 1ULL, __ATOMIC_RELAXED);
  }
}

extern "C" void native_aks_call_detail(uint32_t selector, uint32_t scalar_in_count,
                                       uint64_t scalar_in0, int32_t result) {
  __atomic_store_n(&tegra_aks_last_selector, selector, __ATOMIC_RELAXED);
  __atomic_store_n(&tegra_aks_last_in_count, scalar_in_count, __ATOMIC_RELAXED);
  __atomic_store_n(&tegra_aks_last_in0, scalar_in0, __ATOMIC_RELAXED);
  __atomic_store_n(&tegra_aks_last_result, result, __ATOMIC_RELAXED);
}

extern "C" size_t native_aks_device_id(uint8_t *out, size_t capacity) {
  if (!out || capacity == 0U) return 0U;
  static uint8_t cachedId[32];
  static uint32_t initState = 0U; // 0 = empty, 1 = initializing, 2 = ready
  if (__atomic_load_n(&initState, __ATOMIC_ACQUIRE) != 2U) {
    uint32_t expected = 0U;
    if (__atomic_compare_exchange_n(&initState, &expected, 1U, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      static const uint8_t kPrefix[24] = {
          'U', 'n', 'i', 'X', 'N', 'U', '-', 'T', 'e', 'g', 'r', 'a',
          '2', '3', '4', '-', 'O', 'r', 'i', 'n', '-', 'A', 'K', 'S',
      };
      static const uint8_t kFallbackChipId[8] = {
          'T', '2', '3', '4', 'O', 'R', 'I', 'N',
      };
      for (size_t i = 0; i < sizeof(kPrefix); ++i) cachedId[i] = kPrefix[i];
      for (size_t i = 0; i < sizeof(kFallbackChipId); ++i) {
        cachedId[sizeof(kPrefix) + i] = kFallbackChipId[i];
      }
      if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
        OSData *chipId = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));
        if (chipId && chipId->getLength() == 8U && chipId->getBytesNoCopy()) {
          const uint8_t *raw = static_cast<const uint8_t *>(chipId->getBytesNoCopy());
          for (size_t i = 0; i < 8U; ++i) cachedId[sizeof(kPrefix) + i] = raw[i];
        }
        chosen->release();
      }
      __atomic_store_n(&initState, 2U, __ATOMIC_RELEASE);
    } else {
      while (__atomic_load_n(&initState, __ATOMIC_ACQUIRE) != 2U) {
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
      }
    }
  }
  const size_t n = capacity < sizeof(cachedId) ? capacity : sizeof(cachedId);
  for (size_t i = 0; i < n; ++i) out[i] = cachedId[i];
  return n;
}

extern "C" const OSMetaClass *native_source_storage_parent(void) {
  const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
  if (!name) return nullptr;
  const OSMetaClass *meta = OSMetaClass::getMetaClassWithName(name);
  name->release();
  return meta;
}

namespace {

static uint32_t gLateInitDone = 0;
static uint32_t gWorkerStarted = 0;
static uint32_t gAksStarted = 0;
static uint32_t gPrngSysctlDone = 0;
static uint32_t gEthInitDone = 0;
static uint32_t gDesktopInitDone = 0;
static thread_call_t gAutoresetCall = nullptr;

static void startAppleKeyStore(IOService *provider) {
  IOService *aksParent = IOService::getResourceService();
  if (!aksParent) aksParent = provider;
  if (!aksParent) return;
  if (__atomic_exchange_n(&gAksStarted, 1U, __ATOMIC_ACQ_REL) != 0U) {
    return;
  }
  IOService *aks = native_keyevents_allocate();
  if (!aks) {
    kprintf("TegraSourceStorage: AppleKeyStoreState not linked\n");
    return;
  }
  if (!aks->init(nullptr)) {
    kprintf("TegraSourceStorage: AppleKeyStore init failed\n");
    aks->release();
    return;
  }
  aks->setProperty("NativeSandboxGrantProcess", "contextstored,audiomxd");
  if (!aks->attach(aksParent)) {
    kprintf("TegraSourceStorage: AppleKeyStore attach failed\n");
    aks->release();
    return;
  }
  if (!aks->start(aksParent)) {
    kprintf("TegraSourceStorage: AppleKeyStore start failed\n");
    aks->detach(aksParent);
    aks->release();
    return;
  }
  aks->release(); // retained by parent attachment
  tegra_aks_started = 1U;
  kprintf("TegraSourceStorage: AppleKeyStore started on %s (aks=%u refkey=%d)\n",
          aksParent->getName(), native_aks_state_enabled() ? 1U : 0U, native_aks_ref_key_enabled());
  IOLog("TegraSourceStorage: AppleKeyStore started on %s (aks=%u refkey=%d)\n",
        aksParent->getName(), native_aks_state_enabled() ? 1U : 0U, native_aks_ref_key_enabled());
}

static void psciSystemResetFallback() {
#if defined(__aarch64__)
  register uint64_t x0 __asm__("x0") = 0x84000009ULL;
  register uint64_t x1 __asm__("x1") = 0;
  register uint64_t x2 __asm__("x2") = 0;
  register uint64_t x3 __asm__("x3") = 0;
  __asm__ volatile("smc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
  for (;;) {
    __asm__ volatile("wfe");
  }
#endif
}

static void autoresetFire(thread_call_param_t, thread_call_param_t) {
  kprintf("TegraSourceStorage: orin-autoreset (%u s) firing restart\n",
          tegra_nvme_autoreset_seconds);
  IOLog("TegraSourceStorage: orin-autoreset (%u s) firing restart\n",
        tegra_nvme_autoreset_seconds);
  (void)PEHaltRestart(kPERestartCPU);
  psciSystemResetFallback();
}

static void armAutoresetOnce() {
  uint32_t seconds = 0;
  if (!PE_parse_boot_argn("orin-autoreset", &seconds, sizeof(seconds)) || seconds == 0U) {
    return;
  }
  if (seconds > 3600U) seconds = 3600U;
  if (__atomic_exchange_n(&tegra_nvme_autoreset_armed, 1U, __ATOMIC_ACQ_REL) != 0U) {
    return;
  }
  tegra_nvme_autoreset_seconds = seconds;
  gAutoresetCall = thread_call_allocate(autoresetFire, nullptr);
  if (!gAutoresetCall) {
    __atomic_store_n(&tegra_nvme_autoreset_armed, 0U, __ATOMIC_RELEASE);
    return;
  }
  uint64_t deadline = 0;
  clock_interval_to_deadline(seconds, kSecondScale, &deadline);
  thread_call_enter_delayed(gAutoresetCall, deadline);
  kprintf("TegraSourceStorage: armed orin-autoreset=%u s\n", seconds);
  IOLog("TegraSourceStorage: armed orin-autoreset=%u s\n", seconds);
}

static bool hasRamdiskSeed() {
  IORegistryEntry *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
  if (!map) return false;
  OSData *packed = OSDynamicCast(OSData, map->getProperty("PackedRAMDisk"));
  OSData *plain = OSDynamicCast(OSData, map->getProperty("RAMDisk"));
  const bool present = (packed && packed->getLength() == 16) || (plain && plain->getLength() == 16);
  map->release();
  return present;
}

static void startLateRamBlock(IOService *provider) {
  if (!hasRamdiskSeed() || !provider) return;
  OSObject *obj = OSMetaClass::allocClassWithName("NativeRamBlock");
  IOService *ram = OSDynamicCast(IOService, obj);
  if (ram && ram->init(nullptr) && ram->attach(provider) && ram->start(provider)) {
    kprintf("TegraSourceStorage: NativeRamBlock started\n");
    IOLog("TegraSourceStorage: NativeRamBlock started\n");
  } else {
    if (ram) ram->detach(provider);
    kprintf("TegraSourceStorage: NativeRamBlock failed to start\n");
  }
  OSSafeReleaseNULL(obj);
}

static const OSMetaClass *waitForMetaClass(const char *className, unsigned maxAttempts = 200U) {
  const OSSymbol *sym = OSSymbol::withCString(className);
  if (!sym) return nullptr;
  const OSMetaClass *meta = nullptr;
  for (unsigned attempt = 0; attempt < maxAttempts; ++attempt) {
    meta = OSMetaClass::getMetaClassWithName(sym);
    if (meta) break;
    IOSleep(10);
  }
  sym->release();
  return meta;
}

static bool runLateInit(const char *label, void (*fn0)(void), void (*fn1)(void)) {
  void *token = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!token) {
    kprintf("TegraSourceStorage: preModLoad failed for %s\n", label);
    IOLog("TegraSourceStorage: preModLoad failed for %s\n", label);
    return false;
  }
  if (fn0) fn0();
  if (fn1) fn1();
  const OSReturn postRc = OSMetaClass::postModLoad(token);
  if (postRc != kOSReturnSuccess) {
    kprintf("TegraSourceStorage: postModLoad failed for %s (rc=%d)\n", label, int(postRc));
    IOLog("TegraSourceStorage: postModLoad failed for %s (rc=%d)\n", label, int(postRc));
    return false;
  }
  return true;
}

// Returns a retained IOService* on success (already attached and started on parent), or nullptr.
static IOService *startLateService(const char *className, IOService *parent) {
  if (!className || !parent) return nullptr;
  OSObject *obj = OSMetaClass::allocClassWithName(className);
  IOService *svc = OSDynamicCast(IOService, obj);
  if (!svc) {
    kprintf("TegraSourceStorage: class %s absent\n", className);
    OSSafeReleaseNULL(obj);
    return nullptr;
  }
  if (!svc->init(nullptr) || !svc->attach(parent)) {
    kprintf("TegraSourceStorage: %s init/attach failed\n", className);
    svc->release();
    return nullptr;
  }
  if (!svc->start(parent)) {
    kprintf("TegraSourceStorage: %s start failed\n", className);
    svc->detach(parent);
    svc->release();
    return nullptr;
  }
  kprintf("TegraSourceStorage: %s started on %s\n", className, parent->getName());
  IOLog("TegraSourceStorage: %s started on %s\n", className, parent->getName());
  return svc;
}

static void startOrinDesktop(IOService *provider) {
  uint32_t enabled = 1U;
  PE_parse_boot_argn("orin-desktop", &enabled, sizeof(enabled));
  if (!enabled) {
    kprintf("TegraSourceStorage: orin-desktop disabled by boot-arg\n");
    return;
  }
  IOService *resParent = IOService::getResourceService();
  if (!resParent) resParent = provider;
  if (!resParent) return;

  // 1. Stub Ethernet (en0) for IOTimeSyncClockManager -> clocksyncd -> WindowServer.
  const OSReturn netRc = OSKextLoadKextWithIdentifier("com.apple.iokit.IONetworkingFamily");
  if (waitForMetaClass("IOEthernetController")) {
    if (__atomic_exchange_n(&gEthInitDone, 1U, __ATOMIC_ACQ_REL) == 0U &&
        runLateInit("OrinStubEthernet", tegra_sub_i_eth, nullptr)) {
      IOService *eth = startLateService("OrinStubEthernet", resParent);
      OSSafeReleaseNULL(eth);
    }
  } else {
    kprintf("TegraSourceStorage: IOEthernetController absent (kext=%d)\n", int(netRc));
  }

  // 2. Display + CPU Metal accelerator (requires IOGraphicsFamily, IOSurface, IOAVFamily, IOMobileGraphicsFamily).
  const OSReturn gfxRc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOGraphicsFamily");
  const OSReturn surfRc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOSurface");
  const OSReturn avRc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOAVFamily");
  const OSReturn mobRc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOMobileGraphicsFamily");
  const bool haveAccel = waitForMetaClass("IOAccelerator") != nullptr;
  const bool haveFb = waitForMetaClass("IOMobileFramebufferLegacy") != nullptr;
  if (!haveAccel || !haveFb) {
    kprintf("TegraSourceStorage: desktop bases absent accel=%u fb=%u (gfx=%d surf=%d av=%d mob=%d)\n",
            haveAccel ? 1U : 0U, haveFb ? 1U : 0U, int(gfxRc), int(surfRc), int(avRc), int(mobRc));
    return;
  }
  if (__atomic_exchange_n(&gDesktopInitDone, 1U, __ATOMIC_ACQ_REL) != 0U) return;
  if (!runLateInit("OrinDesktop", tegra_sub_i_cpumetal, tegra_sub_i_display)) return;

  IOService *pvGpu = startLateService("AppleParavirtGPU", resParent);
  IORegistryEntry *gpuNode = IORegistryEntry::fromPath("/arm-io/gpu", gIODTPlane);
  IOService *gpuParent = OSDynamicCast(IOService, gpuNode);
  IOService *accel = startLateService("XnuCpuMetalAccelerator", gpuParent ? gpuParent : provider);
  OSSafeReleaseNULL(accel);
  OSSafeReleaseNULL(gpuNode);
  if (pvGpu) {
    IOService *disp = startLateService("AppleParavirtDisplay", pvGpu);
    OSSafeReleaseNULL(disp);
    pvGpu->release();
  }
}

static void bootstrapWorker(void *context, wait_result_t) {
  IOService *provider = static_cast<IOService *>(context);
  tegra_source_storage_state = 2;

  const OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
  const OSMetaClass *parent = nullptr;
  for (unsigned attempt = 0; attempt < 200U; ++attempt) {
    parent = native_source_storage_parent();
    if (parent) break;
    IOSleep(10);
  }
  if (!parent) {
    kprintf("TegraSourceStorage: IOBlockStorageDevice metaclass absent (kext=%d)\n", int(loaded));
    IOLog("TegraSourceStorage: IOBlockStorageDevice metaclass absent (kext=%d)\n", int(loaded));
    tegra_source_storage_state = 3;
    if (provider) provider->release();
    thread_terminate(current_thread());
    return;
  }

  if (__atomic_exchange_n(&gLateInitDone, 1U, __ATOMIC_ACQ_REL) == 0U) {
    void *token = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!token) {
      kprintf("TegraSourceStorage: OSMetaClass::preModLoad failed\n");
      IOLog("TegraSourceStorage: OSMetaClass::preModLoad failed\n");
      tegra_source_storage_state = 3;
      if (provider) provider->release();
      thread_terminate(current_thread());
      return;
    }
    tegra_sub_i_ioblock();
    tegra_sub_i_nvme();
    tegra_sub_i_ramblock();
    const OSReturn postRc = OSMetaClass::postModLoad(token);
    if (postRc != kOSReturnSuccess) {
      kprintf("TegraSourceStorage: OSMetaClass::postModLoad failed (rc=%d)\n", int(postRc));
      IOLog("TegraSourceStorage: OSMetaClass::postModLoad failed (rc=%d)\n", int(postRc));
      tegra_source_storage_state = 3;
      if (provider) provider->release();
      thread_terminate(current_thread());
      return;
    }
    kprintf("TegraSourceStorage: late storage metaclasses initialized (kext=%d)\n", int(loaded));
  }

  tegra_source_storage_state = 4;
  const bool nvmeOk = tegra_nvme_bootstrap_controller(provider);
  kprintf("TegraSourceStorage: TegraNvmeController bootstrap %s\n", nvmeOk ? "OK" : "skipped/failed");
  startLateRamBlock(provider);
  startOrinDesktop(provider);
  tegra_source_storage_state = nvmeOk ? 5 : 6;

  if (provider) provider->release();
  thread_terminate(current_thread());
}

} // namespace

class TegraSourceStorage : public IOService {
  OSDeclareDefaultStructors(TegraSourceStorage)
public:
  bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(TegraSourceStorage, IOService)

bool TegraSourceStorage::start(IOService *provider) {
  if (!IOService::start(provider)) return false;
  armAutoresetOnce();
  if (__atomic_exchange_n(&gPrngSysctlDone, 1U, __ATOMIC_ACQ_REL) == 0U) {
    orin_register_prng_sysctl();
  }
  startAppleKeyStore(provider);
  if (__atomic_exchange_n(&gWorkerStarted, 1U, __ATOMIC_ACQ_REL) != 0U) {
    return true;
  }
  tegra_source_storage_state = 1;
  if (provider) provider->retain();
  thread_t thread = nullptr;
  if (kernel_thread_start(bootstrapWorker, provider, &thread) != KERN_SUCCESS) {
    if (provider) provider->release();
    __atomic_store_n(&gWorkerStarted, 0U, __ATOMIC_RELEASE);
    return false;
  }
  thread_deallocate(thread);
  registerService();
  return true;
}
