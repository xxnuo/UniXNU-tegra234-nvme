// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bare-metal stub Ethernet controller (en0) for Jetson AGX Orin 64G (ported from
// xnulinux kexts/XnuEthernet/XnuEthernet.cpp).
//
// IOTimeSyncClockManager derives its TimeSync clock identifier once at start from
// a built-in IOEthernetInterface MAC; without one, clocksyncd stalls and WindowServer
// waits indefinitely. This stub publishes a deterministic unicast MAC with a 1 Gbps
// active link, drops/frees TX packets cleanly, and never touches linux64_net_*.

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-anon-enum-enum-conversion"
#define __PRIVATE_SPI__
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <IOKit/network/IOOutputQueue.h>
#pragma clang diagnostic pop
#include <net/ethernet.h>

namespace {
constexpr UInt32 kMaxFrameBytes = 9018U;
constexpr UInt64 kLinkSpeedBps = 1000ULL * 1000000ULL;
} // namespace

class OrinStubEthernet : public IOEthernetController {
  OSDeclareDefaultStructors(OrinStubEthernet)

  IOEthernetInterface *fInterface = nullptr;
  IONetworkStats *fStats = nullptr;
  IOEthernetAddress fAddress = {{0x02, 0x58, 0x4e, 0x55, 0x00, 0x01}};
  volatile bool fEnabled = false;
  uint64_t fTxPackets = 0;

  void deriveDeterministicMac();

public:
  bool start(IOService *provider) override;
  void stop(IOService *provider) override;
  IOReturn getHardwareAddress(IOEthernetAddress *address) override;
  IOReturn getMaxPacketSize(UInt32 *maxSize) const override;
  IOReturn setMaxPacketSize(UInt32 maxSize) override;
  IOReturn enable(IONetworkInterface *interface) override;
  IOReturn disable(IONetworkInterface *interface) override;
  UInt32 getFeatures() const override { return kIONetworkFeatureNoBSDWait; }
  UInt32 outputPacket(mbuf_t packet, void *param) override;
  IOReturn setPromiscuousMode(bool active) override {
    (void)active;
    return kIOReturnSuccess;
  }
  IOReturn setMulticastMode(bool active) override {
    (void)active;
    return kIOReturnSuccess;
  }
  IOReturn setMulticastList(IOEthernetAddress *addresses, UInt32 count) override {
    (void)addresses;
    (void)count;
    return kIOReturnSuccess;
  }
};

OSDefineMetaClassAndStructors(OrinStubEthernet, IOEthernetController)

void OrinStubEthernet::deriveDeterministicMac() {
  IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
  if (!chosen) return;
  OSData *chipId = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));
  if (chipId && chipId->getLength() == 8U && chipId->getBytesNoCopy()) {
    const uint8_t *raw = static_cast<const uint8_t *>(chipId->getBytesNoCopy());
    // Locally administered unicast OUI prefix 02:54:32 ("T2") + folded 64-bit chip ID.
    fAddress.bytes[0] = 0x02U;
    fAddress.bytes[1] = 0x54U;
    fAddress.bytes[2] = 0x32U;
    fAddress.bytes[3] = static_cast<uint8_t>(raw[0] ^ raw[3] ^ raw[6]);
    fAddress.bytes[4] = static_cast<uint8_t>(raw[1] ^ raw[4] ^ raw[7]);
    fAddress.bytes[5] = static_cast<uint8_t>(raw[2] ^ raw[5]);
    if ((fAddress.bytes[3] | fAddress.bytes[4] | fAddress.bytes[5]) == 0U) {
      fAddress.bytes[5] = 0x01U;
    }
  }
  chosen->release();
}

bool OrinStubEthernet::start(IOService *provider) {
  if (!IOEthernetController::start(provider)) return false;
  deriveDeterministicMac();

  OSDictionary *media = OSDictionary::withCapacity(1);
  IONetworkMedium *medium = IONetworkMedium::medium(
      IOMediumType(kIOMediumEthernetAuto) | IOMediumType(kIOMediumOptionFullDuplex),
      kLinkSpeedBps);
  if (!media || !medium || !IONetworkMedium::addMedium(media, medium) ||
      !publishMediumDictionary(media)) {
    OSSafeReleaseNULL(media);
    OSSafeReleaseNULL(medium);
    IOLog("OrinStubEthernet: cannot publish medium dictionary\n");
    return false;
  }
  media->release();
  setSelectedMedium(medium);
  setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, medium, kLinkSpeedBps);
  medium->release();

  if (!attachInterface(reinterpret_cast<IONetworkInterface **>(&fInterface), false)) {
    IOLog("OrinStubEthernet: cannot attach interface\n");
    return false;
  }
  if (IONetworkData *data = fInterface->getNetworkData(kIONetworkStatsKey)) {
    fStats = static_cast<IONetworkStats *>(const_cast<void *>(data->getBuffer()));
  }
  fInterface->setProperty(kIOBuiltin, true);
  fInterface->registerService(kIOServiceSynchronous);
  publishResource("OrinStubEthernet");
  const uint8_t *m = fAddress.bytes;
  kprintf("OrinStubEthernet: en0 ready (stub, 1 Gbps), MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
          m[0], m[1], m[2], m[3], m[4], m[5]);
  IOLog("OrinStubEthernet: en0 ready (stub, 1 Gbps), MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
        m[0], m[1], m[2], m[3], m[4], m[5]);
  return true;
}

void OrinStubEthernet::stop(IOService *provider) {
  fEnabled = false;
  if (fInterface) {
    detachInterface(fInterface);
    OSSafeReleaseNULL(fInterface);
  }
  fStats = nullptr;
  IOEthernetController::stop(provider);
}

IOReturn OrinStubEthernet::getHardwareAddress(IOEthernetAddress *address) {
  if (!address) return kIOReturnBadArgument;
  *address = fAddress;
  return kIOReturnSuccess;
}

IOReturn OrinStubEthernet::getMaxPacketSize(UInt32 *maxSize) const {
  if (!maxSize) return kIOReturnBadArgument;
  *maxSize = kMaxFrameBytes;
  return kIOReturnSuccess;
}

IOReturn OrinStubEthernet::setMaxPacketSize(UInt32 maxSize) {
  if (maxSize < kIOEthernetMinPacketSize || maxSize > kMaxFrameBytes) return kIOReturnBadArgument;
  return kIOReturnSuccess;
}

IOReturn OrinStubEthernet::enable(IONetworkInterface *) {
  fEnabled = true;
  return kIOReturnSuccess;
}

IOReturn OrinStubEthernet::disable(IONetworkInterface *) {
  fEnabled = false;
  return kIOReturnSuccess;
}

UInt32 OrinStubEthernet::outputPacket(mbuf_t packet, void *) {
  if (packet) {
    __atomic_fetch_add(&fTxPackets, 1ULL, __ATOMIC_RELAXED);
    if (fStats) {
      __atomic_fetch_add(&fStats->outputPackets, 1U, __ATOMIC_RELAXED);
    }
    freePacket(packet);
  }
  return kIOReturnOutputSuccess;
}
