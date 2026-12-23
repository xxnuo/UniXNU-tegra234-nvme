// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit tests for TegraNvmeCore.h:
//   - GPT header + backup verification and unique "unixnu" lookup
//   - Hard LBA fence boundary rejection, overflow protection, and write fence
//   - 4 KiB NVMe PRP list construction across 16 KiB CPU pages up to 4 MiB
//   - Tegra234 SMMU-500 stream 0x13 inspection and EXIDS bypass sequencing
//   - SHNGROOT manifest parsing (OS, SystemOS, App) and store sub-fence isolation
//   - NVMe 1.4 SQE/CQE layout, doorbell bounds, and MDTS cap

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <vector>

#include "../TegraNvmeCore.h"

using namespace tegra_nvme;

namespace {

// Minimal standalone FIPS 180-4 SHA-256 for SHNGROOT manifest testing.
constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90beffafu, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32U - n)); }

void testSha256(const void *data, size_t len, uint8_t out[32]) {
  uint32_t h[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };
  const uint8_t *src = static_cast<const uint8_t *>(data);
  std::vector<uint8_t> msg(src, src + len);
  msg.push_back(0x80u);
  while ((msg.size() % 64U) != 56U) msg.push_back(0);
  const uint64_t bits = uint64_t(len) * 8ULL;
  for (int i = 7; i >= 0; --i) msg.push_back(uint8_t(bits >> (i * 8)));

  for (size_t off = 0; off < msg.size(); off += 64U) {
    uint32_t w[64] = {};
    for (int i = 0; i < 16; ++i) {
      w[i] = (uint32_t(msg[off + i * 4]) << 24) |
             (uint32_t(msg[off + i * 4 + 1]) << 16) |
             (uint32_t(msg[off + i * 4 + 2]) << 8) |
             uint32_t(msg[off + i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t t1 = hh + s1 + ch + kSha256K[i] + w[i];
      const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  for (int i = 0; i < 8; ++i) {
    out[i * 4] = uint8_t(h[i] >> 24);
    out[i * 4 + 1] = uint8_t(h[i] >> 16);
    out[i * 4 + 2] = uint8_t(h[i] >> 8);
    out[i * 4 + 3] = uint8_t(h[i]);
  }
}

void writeGptEntry(uint8_t *entries, uint32_t idx, uint32_t entrySize,
                   uint64_t firstLba, uint64_t lastLba, const char *name) {
  uint8_t *e = entries + size_t(idx) * entrySize;
  memset(e, 0, entrySize);
  // Non-zero basic data type GUID and unique GUID.
  e[0] = 0xa2; e[1] = 0xa0; e[2] = 0xd0; e[3] = 0xeb;
  e[16] = uint8_t(idx + 1);
  writeLe64(e + 32, firstLba);
  writeLe64(e + 40, lastLba);
  for (size_t i = 0; name[i] != '\0'; ++i) {
    writeLe16(e + 56 + i * 2U, uint16_t(name[i]));
  }
}

void makeGptHeader(uint8_t sector[512], uint64_t myLba, uint64_t altLba,
                   uint64_t firstUsable, uint64_t lastUsable, uint64_t entryLba,
                   uint32_t numEntries, uint32_t entrySize, uint32_t entryCrc) {
  memset(sector, 0, 512);
  memcpy(sector, "EFI PART", 8);
  writeLe32(sector + 8, 0x00010000U);
  writeLe32(sector + 12, 92U);
  writeLe64(sector + 24, myLba);
  writeLe64(sector + 32, altLba);
  writeLe64(sector + 40, firstUsable);
  writeLe64(sector + 48, lastUsable);
  sector[56] = 0x11; sector[57] = 0x22;
  writeLe64(sector + 72, entryLba);
  writeLe32(sector + 80, numEntries);
  writeLe32(sector + 84, entrySize);
  writeLe32(sector + 88, entryCrc);
  writeLe32(sector + 16, 0U);
  writeLe32(sector + 16, crc32(sector, 92));
}

void testGptAndFence() {
  // Real Orin disk geometry: 976,773,168 sectors of 512 B, unixnu p18 at 710434816..976773119.
  const uint64_t totalLbas = 976773168ULL;
  const uint32_t numEntries = 128U;
  const uint32_t entrySize = 128U;
  std::vector<uint8_t> entries(numEntries * entrySize, 0);
  writeGptEntry(entries.data(), 15, entrySize, 70240832ULL, 708337663ULL, "DATA_PV");
  writeGptEntry(entries.data(), 16, entrySize, 708337664ULL, 710434815ULL, "unixnu-boot");
  writeGptEntry(entries.data(), 17, entrySize, kExpectedUnixnuFirstLba, kExpectedUnixnuLastLba, "unixnu");
  const uint32_t entryCrc = crc32(entries.data(), entries.size());

  uint8_t primary[512], backup[512];
  makeGptHeader(primary, 1ULL, totalLbas - 1ULL, 34ULL, totalLbas - 34ULL, 2ULL, numEntries, entrySize, entryCrc);
  makeGptHeader(backup, totalLbas - 1ULL, 1ULL, 34ULL, totalLbas - 34ULL, totalLbas - 33ULL, numEntries, entrySize, entryCrc);

  GptPartition part = {};
  assert(verifyGptPrimaryAndBackup(primary, backup, entries.data(), entries.size(), 512U, totalLbas, "unixnu", &part) == 0U);
  assert(part.index == 17U);
  assert(part.firstLba == 710434816ULL);
  assert(part.lastLba == 976773119ULL);

  // Prefix collision ("unixnu-boot") must NOT match "unixnu".
  GptPartition notFound = {};
  assert(verifyGptPrimaryAndBackup(primary, backup, entries.data(), entries.size(), 512U, totalLbas, "unixnu-missing", &notFound) == 5U);

  // Corrupted primary CRC must fail.
  uint8_t badPrimary[512];
  memcpy(badPrimary, primary, 512);
  badPrimary[24] ^= 1U;
  assert(verifyGptPrimaryAndBackup(badPrimary, backup, entries.data(), entries.size(), 512U, totalLbas, "unixnu", &part) == 4U);

  // Backup mismatch must fail.
  uint8_t badBackup[512];
  memcpy(badBackup, backup, 512);
  writeLe64(badBackup + 48, totalLbas - 35ULL);
  writeLe32(badBackup + 16, 0U);
  writeLe32(badBackup + 16, crc32(badBackup, 92));
  assert(verifyGptPrimaryAndBackup(primary, badBackup, entries.data(), entries.size(), 512U, totalLbas, "unixnu", &part) == 3U);

  // Ambiguous duplicate "unixnu" entry must fail hard.
  std::vector<uint8_t> dupEntries = entries;
  writeGptEntry(dupEntries.data(), 18, entrySize, 1000ULL, 2000ULL, "unixnu");
  const uint32_t dupCrc = crc32(dupEntries.data(), dupEntries.size());
  uint8_t dupP[512], dupB[512];
  makeGptHeader(dupP, 1ULL, totalLbas - 1ULL, 34ULL, totalLbas - 34ULL, 2ULL, numEntries, entrySize, dupCrc);
  makeGptHeader(dupB, totalLbas - 1ULL, 1ULL, 34ULL, totalLbas - 34ULL, totalLbas - 33ULL, numEntries, entrySize, dupCrc);
  assert(verifyGptPrimaryAndBackup(dupP, dupB, dupEntries.data(), dupEntries.size(), 512U, totalLbas, "unixnu", &part) == 5U);

  // Entry array CRC mismatch must fail.
  std::vector<uint8_t> corruptEntries = entries;
  corruptEntries[17 * entrySize + 32] ^= 0xffU;
  assert(verifyGptPrimaryAndBackup(primary, backup, corruptEntries.data(), corruptEntries.size(), 512U, totalLbas, "unixnu", &part) == 4U);

  // Hard fence tests.
  LbaFence fence;
  uint64_t absLba = 0, lbaCount = 0;
  assert(fence.translate(0, 1, false, &absLba) == Status::FenceDisarmed);
  assert(fence.arm(part.firstLba, part.lastLba, 512U, /*ro=*/false) == Status::Ok);
  const uint64_t span = part.lastLba - part.firstLba + 1ULL;
  assert(span == 266338304ULL); // exactly 127.0 GiB

  // Exact boundaries allowed.
  assert(fence.translate(0, 1, false, &absLba) == Status::Ok && absLba == 710434816ULL);
  assert(fence.translate(span - 1ULL, 1, true, &absLba) == Status::Ok && absLba == 976773119ULL);

  // Before first_lba, after last_lba, zero count, and UINT64 overflow rejected.
  assert(fence.checkAbsolute(part.firstLba - 1ULL, 1, false) == Status::OutOfBounds);
  assert(fence.checkAbsolute(part.firstLba - 1ULL, 2, true) == Status::OutOfBounds);
  assert(fence.checkAbsolute(part.lastLba + 1ULL, 1, false) == Status::OutOfBounds);
  assert(fence.checkAbsolute(part.lastLba, 2, true) == Status::OutOfBounds);
  assert(fence.checkAbsolute(0, 1, true) == Status::OutOfBounds);
  assert(fence.translate(span, 1, false, &absLba) == Status::OutOfBounds);
  assert(fence.translate(span - 1ULL, 2, true, &absLba) == Status::OutOfBounds);
  assert(fence.translate(10ULL, UINT64_MAX, false, &absLba) == Status::OutOfBounds);
  assert(fence.translate(UINT64_MAX, 1, true, &absLba) == Status::OutOfBounds);
  assert(fence.translate(0, 0, false, &absLba) == Status::BadArgument);
  assert(fence.translateBytes(0, 511, false, &absLba, &lbaCount) == Status::BadAlignment);
  assert(fence.translateBytes(1, 512, false, &absLba, &lbaCount) == Status::BadAlignment);

  // Read-only fence blocks writes even inside bounds.
  LbaFence roFence;
  assert(roFence.arm(part.firstLba, part.lastLba, 512U, /*ro=*/true) == Status::Ok);
  assert(roFence.translate(0, 1, false, &absLba) == Status::Ok);
  assert(roFence.translate(0, 1, true, &absLba) == Status::ReadOnly);
  assert(roFence.checkAbsolute(part.firstLba, 1, true) == Status::ReadOnly);

  // Sub-fence cannot escape parent or escalate read-only to read-write.
  LbaFence sub;
  assert(roFence.subFenceBytes(0, 4096, false, &sub) == Status::ReadOnly);
  assert(fence.subFenceBytes(fence.byteSize(), 4096, false, &sub) == Status::OutOfBounds);
  assert(fence.subFenceBytes(fence.byteSize() - 4096, 8192, false, &sub) == Status::OutOfBounds);
  printf("PASS: testGptAndFence\n");
}

void testPrpConstruction() {
  alignas(4096) uint8_t listPages[kMaxPrpListPages][kNvmePageSize];
  uint8_t *listVirt[kMaxPrpListPages];
  uint64_t listPhys[kMaxPrpListPages];
  for (uint32_t i = 0; i < kMaxPrpListPages; ++i) {
    memset(listPages[i], 0xaa, sizeof(listPages[i]));
    listVirt[i] = listPages[i];
    listPhys[i] = 0x100000000ULL + uint64_t(i) * kNvmePageSize;
  }

  // Case 1: Single 4 KiB chunk -> PRP1 only, PRP2 == 0.
  {
    PhysSegment seg = {0x200000000ULL, 4096};
    PrpResult r = {};
    assert(buildPrpList(&seg, 1, 4096, kMaxTransferBytes, listVirt, listPhys, kMaxPrpListPages, &r) == Status::Ok);
    assert(r.prp1 == 0x200000000ULL && r.prp2 == 0 && r.totalChunks == 1 && r.listPagesUsed == 0);
  }

  // Case 2: 2 chunks (8 KiB) -> PRP1 and direct PRP2, no list page used.
  {
    PhysSegment seg = {0x200000000ULL, 8192};
    PrpResult r = {};
    assert(buildPrpList(&seg, 1, 8192, kMaxTransferBytes, listVirt, listPhys, kMaxPrpListPages, &r) == Status::Ok);
    assert(r.prp1 == 0x200000000ULL && r.prp2 == 0x200001000ULL && r.totalChunks == 2 && r.listPagesUsed == 0);
  }

  // Case 3: One 16 KiB CPU page -> four 4 KiB NVMe PRP entries (1 in PRP1, 3 in list[0]).
  {
    PhysSegment seg = {0x200004000ULL, kCpuPageSize16K};
    PrpResult r = {};
    assert(buildPrpList(&seg, 1, kCpuPageSize16K, kMaxTransferBytes, listVirt, listPhys, kMaxPrpListPages, &r) == Status::Ok);
    assert(r.prp1 == 0x200004000ULL && r.prp2 == listPhys[0] && r.totalChunks == 4 && r.listPagesUsed == 1);
    assert(readLe64(listVirt[0] + 0) == 0x200005000ULL);
    assert(readLe64(listVirt[0] + 8) == 0x200006000ULL);
    assert(readLe64(listVirt[0] + 16) == 0x200007000ULL);
    assert(readLe64(listVirt[0] + 24) == 0ULL);
  }

  // Case 4: Exact 513 chunks (1 in PRP1 + 512 in ONE list page, NO chain pointer!).
  {
    const uint64_t bytes = 513ULL * kNvmePageSize;
    PhysSegment seg = {0x210000000ULL, bytes};
    PrpResult r = {};
    assert(buildPrpList(&seg, 1, bytes, kMaxTransferBytes, listVirt, listPhys, kMaxPrpListPages, &r) == Status::Ok);
    assert(r.totalChunks == 513 && r.listPagesUsed == 1 && r.prp2 == listPhys[0]);
    assert(readLe64(listVirt[0] + 511 * 8) == 0x210000000ULL + 512ULL * kNvmePageSize);
  }

  // Case 5: Exact 4 MiB composed of 256 discontiguous 16 KiB CPU pages -> 1024 4K chunks, 2 list pages!
  {
    const size_t cpuPages = kMaxTransferBytes / kCpuPageSize16K;
    assert(cpuPages == 256U);
    std::vector<PhysSegment> segs(cpuPages);
    for (size_t i = 0; i < cpuPages; ++i) {
      // Non-contiguous stride (64 KiB apart) to prove scatter handling across 16 KiB CPU pages.
      segs[i] = {0x300000000ULL + uint64_t(i) * 0x10000ULL, kCpuPageSize16K};
    }
    PrpResult r = {};
    assert(buildPrpList(segs.data(), segs.size(), kMaxTransferBytes, kMaxTransferBytes,
                        listVirt, listPhys, kMaxPrpListPages, &r) == Status::Ok);
    assert(r.totalChunks == 1024 && r.listPagesUsed == 2 && r.prp2 == listPhys[0]);
    assert(r.prp1 == segs[0].phys);
    // Verify chain pointer at list[0][511] points to listPhys[1].
    assert(readLe64(listVirt[0] + 511 * 8) == listPhys[1]);
    // Verify every single 4 KiB entry across both list pages matches exact expected PA.
    uint32_t expectedIdx = 1;
    auto expectedPa = [&](uint32_t chunkIdx) {
      return segs[chunkIdx / 4U].phys + uint64_t(chunkIdx % 4U) * kNvmePageSize;
    };
    for (uint32_t slot = 0; slot < 511; ++slot, ++expectedIdx) {
      assert(readLe64(listVirt[0] + slot * 8) == expectedPa(expectedIdx));
    }
    for (uint32_t slot = 0; slot < 512; ++slot, ++expectedIdx) {
      assert(readLe64(listVirt[1] + slot * 8) == expectedPa(expectedIdx));
    }
    assert(expectedIdx == 1024U);
  }

  // Case 6: 4 MiB starting at +512 byte offset -> 1025 chunks, 3 chained list pages!
  {
    PhysSegment segs[2] = {
        {0x400000200ULL, 3584ULL},
        {0x400001000ULL, kMaxTransferBytes - 3584ULL},
    };
    PrpResult r = {};
    assert(buildPrpList(segs, 2, kMaxTransferBytes, kMaxTransferBytes,
                        listVirt, listPhys, kMaxPrpListPages, &r) == Status::Ok);
    assert(r.prp1 == 0x400000200ULL && r.prp2 == listPhys[0]);
    assert(r.totalChunks == 1025 && r.listPagesUsed == 3);
    assert(readLe64(listVirt[0] + 511 * 8) == listPhys[1]);
    assert(readLe64(listVirt[1] + 511 * 8) == listPhys[2]);
    assert(readLe64(listVirt[2] + 0) == 0x400000000ULL + 1023ULL * kNvmePageSize);
    assert(readLe64(listVirt[2] + 8) == 0x400000000ULL + 1024ULL * kNvmePageSize);
    assert(readLe64(listVirt[2] + 16) == 0ULL);
  }

  // Case 7: Reject >4 MiB, MDTS limit, unaligned PRP1, mid-page split, overflow, insufficient list pages.
  {
    PhysSegment big = {0x200000000ULL, kMaxTransferBytes + kNvmePageSize};
    PrpResult r = {};
    assert(buildPrpList(&big, 1, kMaxTransferBytes + kNvmePageSize, kMaxTransferBytes,
                        listVirt, listPhys, kMaxPrpListPages, &r) == Status::OutOfBounds);
    assert(buildPrpList(&big, 1, 128 * 1024, 64 * 1024, listVirt, listPhys, kMaxPrpListPages, &r) == Status::OutOfBounds);
    assert(maxTransferBytesFromMdts(5, 0) == 131072ULL);
    assert(maxTransferBytesFromMdts(0, 0) == kMaxTransferBytes);

    PhysSegment unalignedStart = {0x200000002ULL, 4096};
    assert(buildPrpList(&unalignedStart, 1, 4096, kMaxTransferBytes,
                        listVirt, listPhys, kMaxPrpListPages, &r) == Status::BadAlignment);

    PhysSegment midBreak[2] = {{0x200000000ULL, 2048}, {0x200001000ULL, 2048}};
    assert(buildPrpList(midBreak, 2, 4096, kMaxTransferBytes,
                        listVirt, listPhys, kMaxPrpListPages, &r) == Status::BadAlignment);

    PhysSegment ovf = {UINT64_MAX - 1024ULL, 4096};
    assert(buildPrpList(&ovf, 1, 4096, kMaxTransferBytes,
                        listVirt, listPhys, kMaxPrpListPages, &r) == Status::Overflow);

    PhysSegment fourMib = {0x200000000ULL, kMaxTransferBytes};
    assert(buildPrpList(&fourMib, 1, kMaxTransferBytes, kMaxTransferBytes,
                        listVirt, listPhys, 1, &r) == Status::BufferTooSmall);
  }
  printf("PASS: testPrpConstruction\n");
}

struct FakeSmmu {
  uint32_t regs[0x1000 / 4] = {};
};

int fakeRead32(void *cookie, size_t off, uint32_t *out) {
  auto *s = static_cast<FakeSmmu *>(cookie);
  if (off + 4 > sizeof(s->regs) || (off & 3)) return -1;
  *out = s->regs[off / 4];
  return 0;
}

int fakeWrite32(void *cookie, size_t off, uint32_t val) {
  auto *s = static_cast<FakeSmmu *>(cookie);
  if (off + 4 > sizeof(s->regs) || (off & 3)) return -1;
  s->regs[off / 4] = val;
  return 0;
}

int fakeBarrier(void *) { return 0; }

void testSmmu500() {
  FakeSmmu s;
  SmmuIo io = {&s, sizeof(s.regs), fakeRead32, fakeWrite32, fakeBarrier};
  // IDR0: SMS=1, EXIDS=1, NUMSMRG=16, NUMSIDB=16.
  s.regs[kSmmuIdr0 / 4] = kSmmuIdr0Sms | kSmmuIdr0Exids | 16U;

  // Global bypass (CLIENTPD=1).
  s.regs[kSmmuScr0 / 4] = kSmmuScr0ClientPd;
  assert(inspectSmmuStream(io, kNvmeStreamId).action == SmmuStreamAction::GlobalBypass);

  // Translation active on stream 0x13 (EXIDS mode: EXIDVALID in S2CR bit 10).
  s.regs[kSmmuScr0 / 4] = kSmmuScr0Usfcfg | kSmmuScr0ExidEnable | kSmmuScr0Gfre | kSmmuScr0Gfie;
  s.regs[(kSmmuSmrBase + 4 * 3) / 4] = kNvmeStreamId;
  s.regs[(kSmmuS2crBase + 4 * 3) / 4] = kSmmuS2crExidValid | kSmmuS2crTypeTrans | 7U;
  SmmuStreamReport rep = inspectSmmuStream(io, kNvmeStreamId);
  assert(rep.action == SmmuStreamAction::NeedsTranslation && rep.matchedSlot == 3 && rep.contextBank == 7);

  // Explicit bypass reconfiguration clears translation and verifies readback.
  assert(configureSmmuStreamBypass(io, kNvmeStreamId, &rep) == Status::Ok);
  assert(rep.action == SmmuStreamAction::MatchedBypass);
  assert(s.regs[(kSmmuS2crBase + 4 * 3) / 4] == (kSmmuS2crTypeBypass | kSmmuS2crExidValid));

  // Unmatched stream under USFCFG=1 reports UnmatchedFault.
  assert(inspectSmmuStream(io, 0x14U).action == SmmuStreamAction::UnmatchedFault);

  // Pending GFSR blocks DMA and bypass edits.
  s.regs[kSmmuGfsr / 4] = 0x2U;
  assert(inspectSmmuStream(io, kNvmeStreamId).action == SmmuStreamAction::FaultPending);
  assert(configureSmmuStreamBypass(io, 0x14U, &rep) == Status::Unsupported);

  // Ambiguous overlapping SMRs fail closed.
  s.regs[kSmmuGfsr / 4] = 0U;
  s.regs[(kSmmuSmrBase + 4 * 5) / 4] = (0x00ffU << 16) | 0x0000U;
  s.regs[(kSmmuS2crBase + 4 * 5) / 4] = kSmmuS2crExidValid | kSmmuS2crTypeTrans | 2U;
  assert(inspectSmmuStream(io, kNvmeStreamId).action == SmmuStreamAction::ConflictAmbiguous);

  // EXIDS=1 in IDR0 with EXIDENABLE=0 in sCR0 MUST use legacy SMR[31] matching (not S2CR.EXIDVALID).
  FakeSmmu legacy;
  SmmuIo lio = {&legacy, sizeof(legacy.regs), fakeRead32, fakeWrite32, fakeBarrier};
  legacy.regs[kSmmuIdr0 / 4] = kSmmuIdr0Sms | kSmmuIdr0Exids | (15U << 9) | 16U;
  legacy.regs[kSmmuScr0 / 4] = kSmmuScr0Usfcfg | kSmmuScr0Gfre | kSmmuScr0Gfie; // EXIDENABLE=0
  // Slot 0: EXIDVALID=1 in S2CR, SMR[31]=0 -> must be ignored (invalid in legacy mode).
  legacy.regs[(kSmmuSmrBase + 0) / 4] = kNvmeStreamId;
  legacy.regs[(kSmmuS2crBase + 0) / 4] = kSmmuS2crExidValid | kSmmuS2crTypeBypass;
  assert(inspectSmmuStream(lio, kNvmeStreamId).action == SmmuStreamAction::UnmatchedFault);
  // Slot 2: SMR[31]=1, EXIDVALID=0 -> valid translation entry in legacy mode.
  legacy.regs[(kSmmuSmrBase + 8) / 4] = kSmmuSmrValid | kNvmeStreamId;
  legacy.regs[(kSmmuS2crBase + 8) / 4] = kSmmuS2crTypeTrans | 5U;
  SmmuStreamReport lrep = inspectSmmuStream(lio, kNvmeStreamId);
  assert(lrep.action == SmmuStreamAction::NeedsTranslation && lrep.exids == 0U && lrep.matchedSlot == 2U);
  assert(configureSmmuStreamBypass(lio, kNvmeStreamId, &lrep) == Status::Ok);
  assert(lrep.action == SmmuStreamAction::MatchedBypass);
  assert(legacy.regs[(kSmmuSmrBase + 8) / 4] == (kSmmuSmrValid | kNvmeStreamId));
  assert(legacy.regs[(kSmmuS2crBase + 8) / 4] == kSmmuS2crTypeBypass);
  printf("PASS: testSmmu500\n");
}

void writeShngEntry(uint8_t *block, uint32_t idx, const char *name,
                    uint64_t offset, uint64_t size, uint32_t blockSize, uint32_t flags) {
  uint8_t *e = block + 24 + size_t(idx) * 128;
  memset(e, 0, 128);
  memcpy(e, name, strlen(name));
  writeLe64(e + 32, offset);
  writeLe64(e + 40, size);
  writeLe32(e + 48, blockSize);
  writeLe32(e + 52, flags);
}

void testManifestAndStoreFence() {
  uint8_t hdr[4096] = {};
  memcpy(hdr, "SHNGROOT", 8);
  writeLe32(hdr + 8, 2U);
  writeLe32(hdr + 12, 4U);
  const uint64_t mib = 1ULL << 20;
  writeLe64(hdr + 16, 40ULL * mib);
  writeShngEntry(hdr, 0, "OS", 1ULL * mib, 20ULL * mib, 512U, 1U);
  writeShngEntry(hdr, 1, "SystemOS", 21ULL * mib, 10ULL * mib, 512U, 1U);
  writeShngEntry(hdr, 2, "App", 31ULL * mib, 8ULL * mib, 512U, 1U);
  writeShngEntry(hdr, 3, "OS.vroot", 39ULL * mib, 1ULL * mib, 4096U, 3U);
  uint8_t digest[32] = {};
  testSha256(hdr, 4064U, digest);
  memcpy(hdr + 4064U, digest, 32);

  LbaFence unixnu;
  assert(unixnu.arm(kExpectedUnixnuFirstLba, kExpectedUnixnuLastLba, 512U, false) == Status::Ok);
  ShngRootManifest m = {};
  assert(parseShngRootManifest(hdr, unixnu.byteSize(), testSha256, &m) == Status::Ok);
  assert(m.findWindow("OS") && m.findWindow("SystemOS") && m.findWindow("App"));
  assert(m.findObject("OS.vroot") && !m.findWindow("OS.vroot"));
  assert(m.storeBaseBytes == 40ULL * mib);

  // Store sub-fence starts strictly after imageBytes inside "unixnu".
  LbaFence store;
  uint64_t firstAbs = 0;
  assert(openPersistentStoreSubFence(m, unixnu, 1024ULL, &store, &firstAbs) == Status::Ok);
  assert(firstAbs == kExpectedUnixnuFirstLba + (40ULL * mib) / 512ULL);
  assert(store.firstLba > unixnu.firstLba && store.lastLba <= unixnu.lastLba);
  // Attempting to write into OS window using storeFence fails hard.
  assert(store.checkAbsolute(kExpectedUnixnuFirstLba + (1ULL * mib) / 512ULL, 1, true) == Status::OutOfBounds);
  // Requesting more store space than fits inside "unixnu" fails hard.
  assert(openPersistentStoreSubFence(m, unixnu, (128ULL << 30) / 4096ULL, &store, &firstAbs) == Status::OutOfBounds);

  // Tampered manifest digest rejected.
  hdr[100] ^= 1U;
  assert(parseShngRootManifest(hdr, unixnu.byteSize(), testSha256, &m) == Status::CrcMismatch);
  printf("PASS: testManifestAndStoreFence\n");
}

void testNvmeWireEncoders() {
  uint32_t off = 0;
  assert(doorbellOffset(0, false, 0, kNvmeBar0Size, &off) && off == 0x1000U);
  assert(doorbellOffset(0, true, 0, kNvmeBar0Size, &off) && off == 0x1004U);
  assert(doorbellOffset(1, false, 0, kNvmeBar0Size, &off) && off == 0x1008U);
  assert(!doorbellOffset(2000, false, 0, kNvmeBar0Size, &off));

  Sqe sqe = {};
  assert(encodeReadWriteSqe(7, 1, true, true, kExpectedUnixnuFirstLba, 8, 0x100000000ULL, 0x100001000ULL, &sqe));
  assert(sqe.opcode == kNvmCmdWrite && sqe.cid == 7 && sqe.cdw12 == (7U | kNvmRwFua));
  assert(sqe.cdw10 == uint32_t(kExpectedUnixnuFirstLba) && sqe.cdw11 == 0U);
  assert(!encodeReadWriteSqe(7, 1, false, false, 0, 65537, 0x100000000ULL, 0, &sqe));

  Cqe cqe = {};
  cqe.status = 0x0001U; // phase=1, SC=0, SCT=0
  assert(cqe.phase() == 1 && cqe.ok());
  cqe.status = uint16_t((0x02U << 1) | 1U); // SC=2
  assert(!cqe.ok() && cqe.statusCode() == 2 && cqe.statusCodeType() == 0);
  printf("PASS: testNvmeWireEncoders\n");
}

void writeVrootHeaderStub(uint8_t *dst, uint64_t imageBytes) {
  memset(dst, 0, size_t(kVrootHeaderEnvelopeBytes));
  memcpy(dst, "VROOT01", 8);
  writeLe32(dst + 8, 1U);
  writeLe32(dst + 12, 160U);
  writeLe32(dst + 16, 4096U);
  writeLe64(dst + 24, imageBytes);
  writeLe64(dst + 32, (imageBytes + 4095ULL) / 4096ULL);
}

void testVrootBundleAndShngRootV2() {
  const uint64_t mib = 1ULL << 20;
  // Valid 3-entry VROOTB01 header-only bundle (OS, SystemOS, App).
  const uint64_t hdrSize = 32ULL + 16ULL * 3ULL;
  const uint64_t total = hdrSize + 3ULL * kVrootHeaderEnvelopeBytes;
  std::vector<uint8_t> bundle(total, 0);
  memcpy(bundle.data(), "VROOTB01", 8);
  writeLe64(bundle.data() + 8, 1ULL);
  writeLe64(bundle.data() + 16, 3ULL);
  writeLe64(bundle.data() + 24, total);
  const uint64_t sizes[3] = {20ULL * mib, 10ULL * mib, 8ULL * mib};
  for (uint64_t i = 0; i < 3; ++i) {
    const uint64_t off = hdrSize + i * kVrootHeaderEnvelopeBytes;
    writeLe64(bundle.data() + 32ULL + i * 16ULL, off);
    writeLe64(bundle.data() + 40ULL + i * 16ULL, kVrootHeaderEnvelopeBytes);
    writeVrootHeaderStub(bundle.data() + off, sizes[i]);
  }
  VrootBundle parsed = {};
  assert(parseVrootBundle(bundle.data(), bundle.size(), &parsed) == Status::Ok);
  assert(parsed.count == 3U);
  assert(parsed.entries[0].imageBytes == sizes[0] && parsed.entries[0].bytes == kVrootHeaderEnvelopeBytes);
  assert(parsed.entries[1].imageBytes == sizes[1]);
  assert(parsed.entries[2].imageBytes == sizes[2]);

  // Reject bad magic, bad version, count 0/17, size mismatch, overlap, out-of-bounds offset.
  std::vector<uint8_t> bad = bundle;
  bad[0] = 'X';
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::InvalidManifest);
  bad = bundle;
  writeLe64(bad.data() + 8, 2ULL);
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::InvalidManifest);
  bad = bundle;
  writeLe64(bad.data() + 16, 0ULL);
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::InvalidManifest);
  bad = bundle;
  writeLe64(bad.data() + 16, 17ULL);
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::InvalidManifest);
  assert(parseVrootBundle(bundle.data(), bundle.size() - 1U, &parsed) == Status::InvalidManifest);
  bad = bundle;
  writeLe64(bad.data() + 32ULL + 16ULL, hdrSize); // overlaps entry 0
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::OutOfBounds);
  bad = bundle;
  writeLe64(bad.data() + 32ULL, hdrSize - 1ULL); // inside table
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::OutOfBounds);
  bad = bundle;
  writeLe64(bad.data() + 40ULL, kVrootHeaderEnvelopeBytes - 1ULL); // truncated entry
  assert(parseVrootBundle(bad.data(), bad.size(), &parsed) == Status::OutOfBounds);

  // SHNGROOT v2 with non-4096-multiple .vroot hash tables (1001 * 32 = 32032 B).
  uint8_t hdr[4096] = {};
  memcpy(hdr, "SHNGROOT", 8);
  writeLe32(hdr + 8, 2U);
  writeLe32(hdr + 12, 6U);
  writeLe64(hdr + 16, 42ULL * mib);
  writeShngEntry(hdr, 0, "OS", 1ULL * mib, 20ULL * mib, 512U, 1U);
  writeShngEntry(hdr, 1, "SystemOS", 21ULL * mib, 10ULL * mib, 512U, 1U);
  writeShngEntry(hdr, 2, "App", 31ULL * mib, 8ULL * mib, 512U, 1U);
  writeShngEntry(hdr, 3, "OS.vroot", 39ULL * mib, 1001ULL * 32ULL, 4096U, 3U);
  writeShngEntry(hdr, 4, "SystemOS.vroot", 40ULL * mib, 321ULL * 32ULL, 4096U, 3U);
  writeShngEntry(hdr, 5, "App.vroot", 41ULL * mib, 13ULL * 32ULL, 4096U, 3U);
  uint8_t digest[32] = {};
  testSha256(hdr, 4064U, digest);
  memcpy(hdr + 4064U, digest, 32);

  LbaFence unixnu;
  assert(unixnu.arm(kExpectedUnixnuFirstLba, kExpectedUnixnuLastLba, 512U, false) == Status::Ok);
  ShngRootManifest m = {};
  assert(parseShngRootManifest(hdr, unixnu.byteSize(), testSha256, &m) == Status::Ok);
  assert(m.findObject("OS.vroot")->size == 32032ULL);
  assert(m.findObject("SystemOS.vroot")->size == 10272ULL);
  assert(m.findObject("App.vroot")->size == 416ULL);
  assert(m.storeBaseBytes == 42ULL * mib);

  // formatUuidUpper and extractNvmeAscii helpers.
  const uint8_t uuidBytes[16] = {
      0x84, 0x58, 0x1e, 0x99, 0x85, 0xbe, 0x49, 0x57,
      0xac, 0x53, 0x29, 0x47, 0xe8, 0x87, 0xb3, 0xe4,
  };
  char uuidText[37] = {};
  formatUuidUpper(uuidBytes, uuidText);
  assert(strcmp(uuidText, "84581E99-85BE-4957-AC53-2947E887B3E4") == 0);

  const uint8_t rawModel[20] = {'W', 'D', ' ', 'S', 'N', '5', '8', '0', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '};
  char model[24] = {};
  extractNvmeAscii(rawModel, sizeof(rawModel), model, sizeof(model));
  assert(strcmp(model, "WD SN580") == 0);
  printf("PASS: testVrootBundleAndShngRootV2\n");
}

void testPcieC4GuardsAndBar0() {
  // Store mode precedence: tegra-data-persist > sheng-data-persist > tegra-nvme-store > default 2 on root.
  assert(resolveStoreMode(false, 0, false, 0, false, 0, true) == 2U);
  assert(resolveStoreMode(false, 0, false, 0, false, 0, false) == 0U);
  assert(resolveStoreMode(true, 0, true, 2, true, 2, true) == 0U);
  assert(resolveStoreMode(true, 1, true, 2, true, 2, true) == 1U);
  assert(resolveStoreMode(true, 9, true, 2, true, 2, true) == 0U);
  assert(resolveStoreMode(false, 0, true, 2, false, 0, false) == 2U);
  assert(resolveStoreMode(false, 0, true, 0, true, 2, true) == 0U);
  assert(resolveStoreMode(false, 0, false, 0, true, 1, true) == 1U);

  // APPL readiness guard: both PEX_RST (bit 0) and LTSSM_EN (bit 7) must be set, and not all-1s.
  assert(!pcieC4ApplReady(0U, 0U));
  assert(!pcieC4ApplReady(kPcieApplPinmuxPexRst, 0U));
  assert(!pcieC4ApplReady(0U, kPcieApplCtrlLtssmEn));
  assert(!pcieC4ApplReady(0xffffffffU, 0xffffffffU));
  assert(pcieC4ApplReady(kPcieApplPinmuxPexRst, kPcieApplCtrlLtssmEn));
  assert(pcieC4ApplReady(0x101U, 0x80U));

  // DBI MEMORY_BASE (+0x20) translation inside [0x40000000, 0x48000000).
  uint64_t bar0 = 0;
  assert(translatePcieC4DbiMemoryBase(0x4000U, &bar0) && bar0 == 0x2428000000ULL);
  assert(translatePcieC4DbiMemoryBase(0x400fU, &bar0) && bar0 == 0x2428000000ULL); // low nibble masked
  assert(translatePcieC4DbiMemoryBase(0x4010U, &bar0) && bar0 == 0x2428100000ULL);
  assert(translatePcieC4DbiMemoryBase(0x47f0U, &bar0) && bar0 == 0x242ff00000ULL);
  assert(!translatePcieC4DbiMemoryBase(0x3ff0U, &bar0));
  assert(!translatePcieC4DbiMemoryBase(0x4800U, &bar0));
  assert(!translatePcieC4DbiMemoryBase(0x0000U, &bar0));
  assert(!translatePcieC4DbiMemoryBase(0xffffU, &bar0));

  // Valid CPU BAR0 checks.
  assert(isValidNvmeCpuBar0(0x2428000000ULL));
  assert(!isValidNvmeCpuBar0(0x1fff000000ULL));
  assert(!isValidNvmeCpuBar0(0x2428000100ULL));
  assert(!isValidNvmeCpuBar0(UINT64_MAX - 0x1000ULL));

  // ADT /arm-io/nvme reg (<QQ) translation via /arm-io ranges (<QQQ).
  uint8_t ranges[24] = {};
  writeLe64(ranges + 0, 0ULL);
  writeLe64(ranges + 8, 0x03000000ULL);
  writeLe64(ranges + 16, 0x2426000000ULL);
  uint8_t reg[16] = {};
  writeLe64(reg + 0, 0x2425000000ULL);
  writeLe64(reg + 8, 0x4000ULL);
  assert(translateAdtArmIoReg(reg, sizeof(reg), ranges, sizeof(ranges), &bar0) && bar0 == 0x2428000000ULL);
  // Without ranges, absolute reg passes.
  writeLe64(reg + 0, 0x2428100000ULL);
  assert(translateAdtArmIoReg(reg, sizeof(reg), nullptr, 0U, &bar0) && bar0 == 0x2428100000ULL);
  // Out-of-span reg, truncated buffers, and too-small size rejected.
  writeLe64(reg + 0, 0x2426000000ULL);
  assert(!translateAdtArmIoReg(reg, sizeof(reg), ranges, sizeof(ranges), &bar0));
  writeLe64(reg + 0, 0x2425000000ULL);
  writeLe64(reg + 8, 0x1000ULL);
  assert(!translateAdtArmIoReg(reg, sizeof(reg), ranges, sizeof(ranges), &bar0));
  assert(!translateAdtArmIoReg(reg, 8U, ranges, sizeof(ranges), &bar0));
  assert(!translateAdtArmIoReg(reg, sizeof(reg), ranges, 16U, &bar0));
  printf("PASS: testPcieC4GuardsAndBar0\n");
}

void testIoSlotTable() {
  IoSlotTable tbl;
  assert(tbl.inFlight == 0 && tbl.submittedCount == 0 && tbl.postedInFlight == 0 && !tbl.postFailed);

  const uint8_t pb0 = tbl.allocPostBuf();
  const uint8_t pb1 = tbl.allocPostBuf();
  assert(pb0 == 0 && pb1 == 1);
  const uint32_t s0 = tbl.allocSlot(true, 100, 8, pb0);
  const uint32_t s1 = tbl.allocSlot(true, 108, 8, pb1);
  assert(s0 == 0 && s1 == 1 && tbl.inFlight == 2 && tbl.postedInFlight == 2 && tbl.submittedCount == 0);
  tbl.markSubmitted(s0, 10);
  tbl.markSubmitted(s1, 11);
  assert(tbl.submittedCount == 2 && tbl.cidInUse(10) && !tbl.cidInUse(99));
  assert(tbl.overlapsPosted(100, 1) && tbl.overlapsPosted(107, 2) && tbl.overlapsPosted(115, 1));
  assert(!tbl.overlapsPosted(116, 4) && !tbl.overlapsPosted(90, 10) && !tbl.overlapsPosted(5, 0));

  const uint32_t r0 = tbl.allocSlot(false, 500, 8, 0xffU);
  tbl.markSubmitted(r0, 12);
  assert(tbl.inFlight == 3 && tbl.submittedCount == 3 && tbl.firstWaitingSubmittedSlot() == r0);

  uint32_t outIdx = 0;
  bool wasPosted = false;
  assert(tbl.completeCid(10, true, &outIdx, &wasPosted) && outIdx == s0 && wasPosted);
  assert(tbl.inFlight == 2 && tbl.postedInFlight == 1 && tbl.submittedCount == 2);
  assert(!tbl.overlapsPosted(100, 8) && tbl.overlapsPosted(108, 8));
  assert(tbl.allocPostBuf() == pb0);

  assert(tbl.completeCid(12, true, &outIdx, &wasPosted) && outIdx == r0 && !wasPosted);
  assert(tbl.slots[r0].used && tbl.slots[r0].done && tbl.slots[r0].ok && tbl.submittedCount == 1);
  tbl.releaseSlot(r0);
  assert(tbl.inFlight == 1 && !tbl.slots[r0].used);

  assert(!tbl.completeCid(99, true, &outIdx, &wasPosted) && tbl.postFailed);

  IoSlotTable f;
  for (uint32_t i = 0; i < kPostSlots; ++i) {
    const uint8_t pb = f.allocPostBuf();
    assert(pb == i);
    const uint32_t si = f.allocSlot(true, i * 16ULL, 16, pb);
    f.markSubmitted(si, uint16_t(i + 1U));
  }
  assert(f.allPostBufsUsed() && f.allocPostBuf() == 0xffU);
  const uint32_t wr = f.allocSlot(false, 9000, 8, 0xffU);
  f.markSubmitted(wr, 50);
  assert(f.completeCid(3, false, &outIdx, &wasPosted) && f.postFailed && wasPosted);
  f.abandonAll();
  assert(f.postedInFlight == 0 && f.submittedCount == 0 && f.postBufMask == 0 && f.postFailed);
  assert(f.inFlight == 1 && f.slots[wr].used && f.slots[wr].done && !f.slots[wr].ok);
  f.releaseSlot(wr);
  assert(f.inFlight == 0);
  printf("PASS: testIoSlotTable\n");
}

void testMultiQueueRoutingAndSetFeatures() {
  Sqe sqe = {};
  assert(encodeSetFeaturesNumQueuesSqe(7, 4, 4, &sqe));
  assert(sqe.opcode == kAdminCmdSetFeatures && sqe.cid == 7 && sqe.cdw10 == kFeatureNumQueues);
  assert(sqe.cdw11 == ((3U << 16) | 3U));
  assert(!encodeSetFeaturesNumQueuesSqe(1, 0, 4, &sqe));
  uint16_t sqs = 0, cqs = 0;
  decodeNumQueuesResult((7U << 16) | 3U, &sqs, &cqs);
  assert(sqs == 4 && cqs == 8);

  bool cross = false;
  assert(ioQueueForRange(0, 512, 512, 4, &cross) == 0 && !cross);
  assert(ioQueueForRange(512, 512, 512, 4, &cross) == 1 && !cross);
  assert(ioQueueForRange(1024, 512, 512, 4, &cross) == 2 && !cross);
  assert(ioQueueForRange(1536, 512, 512, 4, &cross) == 3 && !cross);
  assert(ioQueueForRange(508, 8, 512, 4, &cross) == 0 && cross); // crosses 512-sector boundary
  assert(ioQueueForRange(0, 1024, 512, 1, &cross) == 0 && !cross);
  printf("PASS: testMultiQueueRoutingAndSetFeatures\n");
}

} // namespace

int main() {
  testGptAndFence();
  testPrpConstruction();
  testSmmu500();
  testManifestAndStoreFence();
  testNvmeWireEncoders();
  testVrootBundleAndShngRootV2();
  testPcieC4GuardsAndBar0();
  testIoSlotTable();
  testMultiQueueRoutingAndSetFeatures();
  printf("ALL TESTS PASSED\n");
  return 0;
}
