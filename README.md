# UniXNU-tegra234-nvme

Bare-metal NVMe 1.4 storage driver and GOP framebuffer bring-up helper for Jetson AGX Orin 64G (`tegra234`, `macos-27.3-26C5035r`).

## Hardware Facts

- NVMe controller: WD Blue SN580 500GB (`15b7:5041`, PCI `0004:01:00.0`), BAR0 `0x2428000000..0x2428003fff` (`0x4000`).
- SMMU-500 (`smmu_niso0`): `iommu@12000000` (`nvidia,smmu-500`), stream `0x13`.
- GPT target partition: `"unixnu"` (`p18`, 127.0 GiB, LBAs `710434816..976773119` on 512 B sectors).
- OS root windows (`macos-27.3-26C5035r`): `OS`, `SystemOS`, `App` in the `SHNGROOT` manifest at offset 0 of `"unixnu"`.

## SMMU-500 Policy (`iommu@12000000`, stream `0x13`)

`TegraNvme` never assumes firmware left stream `0x13` in bypass mode:

1. `inspectSmmuStream()` reads `IDR0`, `sCR0`, `GFSR`, and all `NUMSMRG` `SMR`/`S2CR` slots (handling both legacy and `EXIDS` layouts and masked SMR overlaps).
2. DMA proceeds directly only when `sCR0.CLIENTPD == 1` (global bypass), stream `0x13` matches a `S2CR.TYPE == Bypass` slot, or no slot matches with `sCR0.USFCFG == 0`.
3. If stream `0x13` is translating or faulting, DMA is refused unless `tegra-nvme-smmu-bypass=1` is explicitly passed (in which case `configureSmmuStreamBypass()` programs bypass with `EXIDVALID` sequencing, `dsb sy` barriers, and readback verification). For stage-1 DMA isolation, attach a 4 KiB context bank via UniXNU `kits/ArmSmmu4K` (`ArmSmmu4KBuild` + `ArmSmmu4KProgramDisabledContext` + `ArmSmmu4KAttachStreams`).

## GPT `"unixnu"` Hard Fence & Transfer Path

- Primary and backup GPT headers plus both partition entry arrays are verified read-only before arming `unixnuFence`.
- Every `NVM_CMD_READ` / `NVM_CMD_WRITE` passes two checks: partition/sub-fence byte translation and `unixnuFence.checkAbsolute()` inside `submitIoLbaLocked()`.
- Persistent Data overlay writes (`native_ufs_store_write` with FUA, `native_ufs_store_write_cached` without FUA) are additionally fenced to `storeFence`, placed at the 1 MiB-aligned end of `SHNGROOT.image_bytes` so writes can never touch `OS`, `SystemOS`, `App`, or GPT metadata.
- `buildPrpList()` splits 16 KiB CPU pages into 4 KiB NVMe PRP entries with chained PRP list pages (up to 4 MiB transfers), guarded by `dc cvac` / `dc civac` cache maintenance and `dsb sy` barriers around doorbell writes and CQE polling.

## Files

- `TegraNvmeCore.h`: pure freestanding C++ core (NVMe 1.4 wire format, PRP builder, SMMU-500 inspector/bypass helper, GPT parser, `LbaFence`, `SHNGROOT` v1/v2 parser, `VROOTB01` bundle parser).
- `TegraNvme.cpp`: IOKit driver verifying SMMU-500, logging NVMe/GPT telemetry (`kprintf` + `IOLog`), supporting Phase 2A read-only probe when `SHNGROOT` is absent, authenticating `OS`/`SystemOS`/`App` windows via `VerifiedRoot`, exporting `native_verified_block_{root_authorized,manifest_sha384,volume_device}` + `native_ufs_block_authenticates`, and exporting `native_ufs_store_{mode,open,read,readv,write,write_cached,sync,gpt_check}`.
- `TegraSourceStorage.cpp`: normal-init bootstrap `IOService` exporting `native_source_storage_parent()`, owning the single `orin-autoreset=<seconds>` timer (`PEHaltRestart(kPERestartCPU)` + PSCI `0x84000009` fallback), loading `com.apple.iokit.IOStorageFamily`, and invoking deferred `__GLOBAL__sub_I_*` constructors once.
- `OrinDisplayProbe.cpp`: GOP framebuffer helper wiring `GopFramebuffer` (`NativeLegacyDisplay`, `NativeGOPPresenter`, weak `NativeMobileDisplay`).
- `scripts/build-tegra-nvme-storage.py`: arm64e kernel archive recipe (supports `--check-inputs`, `--device`, `--allow-empty-policy`, `/opt/homebrew/opt/llvm@22/bin` lookup).
- `scripts/build-orin-gop-display.py`: arm64e GOP display late-archive recipe (supports `--check-inputs`).
- `tests/test_nvme_gpt_bounds.cpp`: host C++20 unit test suite.

## Build & Host Verification

```sh
clang++ -std=c++20 -Wall -Wextra -Werror tests/test_nvme_gpt_bounds.cpp -o .tmp/test_nvme_gpt_bounds
./.tmp/test_nvme_gpt_bounds
uv run python scripts/build-tegra-nvme-storage.py --check-inputs
uv run python scripts/build-orin-gop-display.py --check-inputs
```
