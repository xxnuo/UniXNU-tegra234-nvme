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
//      NativeRamBlock.cpp exactly once, invoke weak orin_register_prng_sysctl(),
//      then bootstrap TegraNvmeController and (when /chosen/memory-map provides
//      a RAMDisk seed) NativeRamBlock.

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

// Deferred constructors globalized by llvm-objcopy in scripts/build-tegra-nvme-storage.py.
// On Darwin Mach-O, __asm__ names omit automatic C underscore prepending, so two leading
// underscores match llvm-objcopy's raw Mach-O symbol __GLOBAL__sub_I_<file>.
void tegra_sub_i_ioblock(void) __asm("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void tegra_sub_i_nvme(void) __asm("__GLOBAL__sub_I_TegraNvme.cpp");
void tegra_sub_i_ramblock(void) __asm("__GLOBAL__sub_I_NativeRamBlock.cpp");
void orin_register_prng_sysctl(void) __attribute__((weak, visibility("hidden")));

volatile uint32_t tegra_source_storage_state = 0;
volatile uint32_t tegra_nvme_autoreset_armed = 0;
volatile uint32_t tegra_nvme_autoreset_seconds = 0;
}

extern "C" __attribute__((weak, visibility("hidden"))) void orin_register_prng_sysctl(void) {}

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
static uint32_t gPrngSysctlDone = 0;
static thread_call_t gAutoresetCall = nullptr;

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
    kprintf("TegraSourceStorage: late metaclasses initialized (kext=%d)\n", int(loaded));
  }

  // Register kern.prng.user_reseed_count after corecrypto has initialized, before root mount.
  if (__atomic_exchange_n(&gPrngSysctlDone, 1U, __ATOMIC_ACQ_REL) == 0U) {
    orin_register_prng_sysctl();
  }

  tegra_source_storage_state = 4;
  const bool nvmeOk = tegra_nvme_bootstrap_controller(provider);
  kprintf("TegraSourceStorage: TegraNvmeController bootstrap %s\n", nvmeOk ? "OK" : "skipped/failed");
  startLateRamBlock(provider);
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
