// SPDX-License-Identifier: BSD-2-Clause-Patent
// Jetson AGX Orin 64G GOP framebuffer bring-up helper wiring UniXNU GopFramebuffer
// (NativeLegacyDisplay, NativeGOPPresenter, and optional NativeMobileDisplay).
//
// Orin uses pure GOP copy scanout fallback (no GA10B bare-metal DPU backend), so
// no NativeDpuBackendOps table is registered; NativeLegacyDisplay falls back to
// CPU/GOP copies automatically.
//
// Optional board ABI hooks: scripts/build-orin-gop-display.py emits hidden weak
// defaults (OrinDisplayDefaults.cpp) matching build-sheng-source-storage.py so
// static XNU kernel linking never leaves weak imports undefined; a board-specific
// 26C5035r binding generator supplies strong definitions when enabled.

#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSSet.h>
#include <pexpert/pexpert.h>

#include "NativeGOPWire.h"

extern "C" {
// Entry points exported by UniXNU/drivers/GopFramebuffer.
IOService *native_legacy_display_allocate(void);
IOService *native_gop_presenter_create(void);
void native_gop_presenter_set_source(IOService *presenter, IOService *nub);
bool native_gop_gpu_offer(IOService *presenter, void *display, IOMemoryDescriptor *memory,
                          uint64_t stride, uint32_t width, uint32_t height, uint32_t format);
IOService *native_mobile_display_create(void) __attribute__((weak_import));

// Optional board ABI hooks provided by generated bindings from build-orin-gop-display.py.
IOMemoryDescriptor *orin_iosurface_descriptor(OSObject *surface) __attribute__((weak_import));
uint64_t orin_iosurface_width(OSObject *surface) __attribute__((weak_import));
uint64_t orin_iosurface_height(OSObject *surface) __attribute__((weak_import));
uint64_t orin_iosurface_stride(OSObject *surface) __attribute__((weak_import));
uint64_t orin_iosurface_allocation(OSObject *surface) __attribute__((weak_import));
uint32_t orin_iosurface_format(OSObject *surface) __attribute__((weak_import));
uint32_t orin_iosurface_planes(OSObject *surface) __attribute__((weak_import));
void orin_legacy_vsync_dispatch(void *display, uint64_t ts, uint64_t cont, uint64_t interval) __attribute__((weak_import));
void orin_legacy_swap_info_dispatch(void *display, void *blob) __attribute__((weak_import));
IOReturn orin_legacy_relbufinfo_notify(void *display, uint32_t swapID, uint64_t t1, uint64_t t2) __attribute__((weak_import));
OSObject *orin_ioav_timing(const void *data, uint32_t standardType, uint32_t timingStandard) __attribute__((weak_import));
void orin_ioav_timing_colors(OSObject *timing, OSArray *colors) __attribute__((weak_import));
void orin_legacy_hotplug_notify(void *display, uint64_t state) __attribute__((weak_import));
OSObject *orin_ioav_color(uint32_t standardType, uint32_t depth, uint32_t encoding, uint32_t range,
                          uint32_t eotf, uint32_t colorimetry, bool, const OSDictionary *,
                          const OSDictionary *, const OSDictionary *, const OSSet *) __attribute__((weak_import));

// Bring-up telemetry.
volatile uint32_t orin_display_ready = 0;
volatile uint32_t orin_display_width = 0;
volatile uint32_t orin_display_height = 0;
volatile uint32_t orin_display_row_bytes = 0;
volatile uint64_t orin_display_base = 0;
volatile uint64_t orin_display_frames = 0;
volatile uint64_t orin_display_copy_bytes = 0;
volatile uint64_t orin_display_copy_ticks = 0;
volatile uint32_t orin_display_stage = 0;
volatile uint32_t orin_display_guard_slot = 0;
volatile uint32_t orin_display_rejects = 0;
volatile uint32_t orin_display_vsync_hz = 0;

static IOService *gOrinPresenter = nullptr;
static IOService *gOrinDisplay = nullptr;

// Required non-weak callbacks imported by GopFramebuffer/NativeLegacyDisplay.cpp.
__attribute__((noreturn)) void native_legacy_backend_guard(unsigned slot, void *self, void *caller) {
  orin_display_guard_slot = slot;
  panic("OrinDisplayProbe: unclassified NativeLegacyDisplay slot %u (self=%p caller=%p)", slot, self, caller);
}

bool native_legacy_gop_mapping_observed(IOService *service, IOMemoryMap *map, uint32_t width, uint32_t height) {
  if (!service || !map || !map->getVirtualAddress() || !width || !height) return false;
  orin_display_base = map->getPhysicalAddress();
  orin_display_width = width;
  orin_display_height = height;
  orin_display_stage = 2;
  return true;
}

void native_legacy_registration_observed(IOService *service) {
  if (service) {
    orin_display_ready = 1;
    orin_display_stage = 3;
  }
}

void native_legacy_swap_stage(unsigned stage) {
  orin_display_stage = stage;
}

void native_legacy_client_enter(task_t, uint32_t) {}
void native_legacy_client_observed(IOReturn, IOUserClient *) {}
void native_legacy_pm_observed(unsigned, IOReturn, unsigned long) {}

IOMemoryDescriptor *native_legacy_surface_descriptor(OSObject *surface) {
  return &orin_iosurface_descriptor ? orin_iosurface_descriptor(surface) : nullptr;
}
uint64_t native_legacy_surface_width(OSObject *surface) {
  return &orin_iosurface_width ? orin_iosurface_width(surface) : 0;
}
uint64_t native_legacy_surface_height(OSObject *surface) {
  return &orin_iosurface_height ? orin_iosurface_height(surface) : 0;
}
uint64_t native_legacy_surface_stride(OSObject *surface) {
  return &orin_iosurface_stride ? orin_iosurface_stride(surface) : 0;
}
uint64_t native_legacy_surface_allocation(OSObject *surface) {
  return &orin_iosurface_allocation ? orin_iosurface_allocation(surface) : 0;
}
uint32_t native_legacy_surface_format(OSObject *surface) {
  return &orin_iosurface_format ? orin_iosurface_format(surface) : 0;
}
uint32_t native_legacy_surface_planes(OSObject *surface) {
  return &orin_iosurface_planes ? orin_iosurface_planes(surface) : 0;
}

void native_legacy_frame_observed(unsigned, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t) {
  __atomic_fetch_add(&orin_display_frames, 1, __ATOMIC_RELAXED);
}
void native_legacy_frame_colors_observed(const uint32_t *, const uint64_t *, uint64_t) {}
void native_legacy_swap_validation_observed(bool ok, unsigned, const void *, const void *) {
  if (!ok) __atomic_fetch_add(&orin_display_rejects, 1, __ATOMIC_RELAXED);
}
void native_legacy_surface_rejected(uint64_t, uint64_t, uint32_t, uint32_t, uint64_t, uint64_t, uint64_t) {
  __atomic_fetch_add(&orin_display_rejects, 1, __ATOMIC_RELAXED);
}
bool native_legacy_prepare_scanout(void) {
  return orin_display_base != 0 && orin_display_width != 0 && orin_display_height != 0;
}
void native_legacy_transfer_observed(IOReturn, const void *, uint64_t bytes) {
  __atomic_fetch_add(&orin_display_copy_bytes, bytes, __ATOMIC_RELAXED);
}
void native_legacy_copy_timing_observed(uint64_t ticks, uint64_t bytes) {
  __atomic_fetch_add(&orin_display_copy_ticks, ticks, __ATOMIC_RELAXED);
  __atomic_fetch_add(&orin_display_copy_bytes, bytes, __ATOMIC_RELAXED);
}
void native_legacy_retirement_observed(IOService *) {}

bool native_legacy_gpu_offer(void *display, IOMemoryDescriptor *memory, uint64_t stride,
                             uint32_t width, uint32_t height, uint32_t format) {
  if (!gOrinPresenter) return false;
  return native_gop_gpu_offer(gOrinPresenter, display, memory, stride, width, height, format);
}

void native_legacy_gpu_fallback_observed(int) {}

void native_legacy_vsync_notify(void *display, uint64_t timestamp, uint64_t continuousTime, uint64_t interval) {
  if (&orin_legacy_vsync_dispatch) {
    orin_legacy_vsync_dispatch(display, timestamp, continuousTime, interval);
  }
}

bool native_legacy_set_refresh_properties(void *) {
  unsigned hz = 60;
  PE_parse_boot_argn("vsync", &hz, sizeof(hz));
  if (!hz || hz > 240) hz = 60;
  orin_display_vsync_hz = hz;
  return true;
}

void native_legacy_vsync_observed(unsigned, unsigned hz) {
  orin_display_vsync_hz = hz;
}

#if defined(NATIVE_LEGACY_MACOS) && NATIVE_LEGACY_MACOS
void native_legacy_swap_info_dispatch(void *display, void *blob) {
  if (&orin_legacy_swap_info_dispatch) orin_legacy_swap_info_dispatch(display, blob);
}

IOReturn native_legacy_relbufinfo_notify_dispatch(void *display, uint32_t swapID, uint64_t time1, uint64_t time2) {
  return &orin_legacy_relbufinfo_notify ? orin_legacy_relbufinfo_notify(display, swapID, time1, time2)
                                        : kIOReturnUnsupported;
}

OSObject *native_legacy_ioav_timing(const void *data, uint32_t standardType, uint32_t timingStandard) {
  return &orin_ioav_timing ? orin_ioav_timing(data, standardType, timingStandard) : nullptr;
}

void native_legacy_ioav_timing_colors(OSObject *timing, OSArray *colors) {
  if (&orin_ioav_timing_colors) orin_ioav_timing_colors(timing, colors);
}

void native_legacy_hotplug_notify(void *display, uint64_t state) {
  if (&orin_legacy_hotplug_notify) orin_legacy_hotplug_notify(display, state);
}

OSObject *native_legacy_ioav_color(uint32_t standardType, uint32_t depth, uint32_t encoding, uint32_t range,
                                   uint32_t eotf, uint32_t colorimetry, bool flag, const OSDictionary *d0,
                                   const OSDictionary *d1, const OSDictionary *d2, const OSSet *s0) {
  return &orin_ioav_color ? orin_ioav_color(standardType, depth, encoding, range, eotf, colorimetry,
                                            flag, d0, d1, d2, s0)
                          : nullptr;
}
#endif

// Probe UEFI GOP console geometry and attach NativeGOPPresenter / NativeLegacyDisplay.
bool orin_gop_display_probe(IOService *provider) {
  PE_Video video = {};
  if (PE_current_console(&video) || !video.v_baseAddr || !video.v_width || !video.v_height ||
      video.v_depth != 32 || video.v_rotate || video.v_width > 16384 || video.v_height > 16384 ||
      video.v_rowBytes < video.v_width * 4 || video.v_rowBytes > UINT64_MAX / video.v_height) {
    IOLog("OrinDisplayProbe: GOP video console absent or unsupported geometry\n");
    return false;
  }
  orin_display_base = video.v_baseAddr;
  orin_display_width = static_cast<uint32_t>(video.v_width);
  orin_display_height = static_cast<uint32_t>(video.v_height);
  orin_display_row_bytes = static_cast<uint32_t>(video.v_rowBytes);
  orin_display_stage = 1;

  uint32_t enabled = 0;
  if (!PE_parse_boot_argn("orin-gop-display", &enabled, sizeof(enabled)) || enabled == 0U) {
    return true;
  }
  if (!provider) return false;

  if (!gOrinPresenter) {
    IOService *presenter = native_gop_presenter_create();
    if (presenter) {
      native_gop_presenter_set_source(presenter, provider);
      if (presenter->attach(provider) && presenter->start(provider)) {
        gOrinPresenter = presenter;
      } else {
        presenter->detach(provider);
        presenter->release();
      }
    }
  }
  if (!gOrinDisplay) {
    IOService *display = native_legacy_display_allocate();
    if (display) {
      if (display->init() && display->attach(provider) && display->start(provider)) {
        gOrinDisplay = display;
      } else {
        display->detach(provider);
        display->release();
      }
    }
  }
  IOLog("OrinDisplayProbe: GOP %ux%u stride=%u base=0x%llx presenter=%d display=%d\n",
        orin_display_width, orin_display_height, orin_display_row_bytes,
        orin_display_base, gOrinPresenter ? 1 : 0, gOrinDisplay ? 1 : 0);
  return gOrinDisplay != nullptr;
}
}
