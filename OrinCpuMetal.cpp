// SPDX-License-Identifier: APSL-2.0
// Bare-metal Jetson AGX Orin 64G CPU Metal accelerator entry (ported from xnulinux
// kexts/XnuCpuMetal/XnuCpuMetal.cpp). Publishes an IOAccelerator matching entry so
// Metal.framework loads /Library/GPUBundles/XnuCpuMetal.bundle (lavapipe).
//
// Deliberately omits vendor-id because 0x10de (NVIDIA) is blacklisted by ANGLE/Dawn/Skia
// on macOS. Also omits native_kext_start/stop because this archive links statically
// into the XNU kernel and initializes late via TegraSourceStorage.cpp.

#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>

class IOAccelerator : public IOService {
  OSDeclareAbstractStructors(IOAccelerator)
};

class XnuCpuMetalAccelerator : public IOAccelerator {
  OSDeclareDefaultStructors(XnuCpuMetalAccelerator)
public:
  bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(XnuCpuMetalAccelerator, IOAccelerator)

bool XnuCpuMetalAccelerator::start(IOService *provider) {
  if (!IOService::start(provider)) return false;
  setProperty("MetalPluginName", "XnuCpuMetal");
  setProperty("MetalPluginClassName", "XnuCpuMetalDevice");
  setProperty("IOGLBundleName", "AppleMetalOpenGLRenderer");
  setProperty("IOGLESBundleName", "AppleMetalGLRenderer");
  setProperty("model", "Orin CPU Metal (lavapipe)");
  // Sandbox system-graphics rules permit drawing processes to open user clients of IOAccelerator.
  setProperty("IOUserClientClass", "AGXDeviceUserClient");
  registerService();
  IOLog("OrinCpuMetal: accelerator published on %s\n", provider ? provider->getName() : "(null)");
  return true;
}
