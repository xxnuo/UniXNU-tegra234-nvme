#!/usr/bin/env python3
"""Build the arm64e Tegra234 NVMe storage runtime archive for UniXNU.

Follows scripts/build-sheng-source-storage.py conventions: compiles
TegraNvme.cpp alongside NativeRamBlock.cpp, the pinned IOStorageFamily
IOBlockStorageDevice source, and VerifiedRoot policy headers for
macos-27.3-26C5035r (OS, SystemOS, App).
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

REPO = Path(__file__).resolve().parents[1]
DEFAULT_UNIXNU = REPO.parent / 'UniXNU'
REQUIRED_WINDOWS = ('OS', 'SystemOS', 'App')
PINNED_IOSTORAGE_COMMIT = '7edb88fbae296fb7c8ce2f64e115e116e566d51c'


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_policy_bundle(policies, build_id, tables_in_userdata, parser):
    default_policies = 'OS,SystemOS,App' if (policies / 'App').is_dir() else 'OS,SystemOS'
    selected = [
        name.strip()
        for name in (os.environ.get('UNIXNU_SOURCE_STORAGE_POLICIES') or default_policies).split(',')
        if name.strip() in REQUIRED_WINDOWS
    ]
    if not selected:
        parser.error('UNIXNU_SOURCE_STORAGE_POLICIES names no policy')
    key = (policies / selected[0] / 'trusted-key.bin').read_bytes()
    if len(key) != 395 or any(key != (policies / name / 'trusted-key.bin').read_bytes() for name in selected):
        parser.error('All selected policies must share the same 395-byte owner trusted key')
    expected = {}
    for name, prefix in (('OS', 'UNIXNU_ROOT_OS'), ('SystemOS', 'UNIXNU_ROOT_SYSTEMOS'), ('App', 'UNIXNU_ROOT_APP')):
        digest = os.environ.get(prefix + '_SHA256')
        identity = os.environ.get(prefix + '_UUID')
        if name in selected and not (digest and identity):
            parser.error(f'missing {prefix}_SHA256 or {prefix}_UUID for window {name}')
        expected[name] = (digest, identity and identity.upper())
    manifests = []
    for name in selected:
        path = policies / name / 'manifest.bin'
        verification = json.loads(path.with_name('verification.json').read_text())
        digest, identity = expected[name]
        if (not verification['real_c_signature_and_block_verification'] or
                verification['image_sha256'] != digest or
                verification['volume_uuid'] != identity or
                verification['trusted_key_sha256'] != hashlib.sha256(key).hexdigest()):
            parser.error(f'{name}: policy verification does not match {build_id}')
        header = path.with_name('manifest.header.bin')
        if tables_in_userdata and header.is_file():
            data = header.read_bytes()
            if len(data) != 544 or data[56:88].hex() != digest:
                parser.error(f'{header}: policy header mismatch')
            manifests.append(data)
        else:
            data = path.read_bytes()
            if len(data) < 544 or data[56:88].hex() != digest:
                parser.error(f'{path}: manifest mismatch')
            manifests.append(data[:544] if tables_in_userdata else data)
    cursor = 32 + 16 * len(manifests)
    table = bytearray()
    for data in manifests:
        table += struct.pack('<QQ', cursor, len(data))
        cursor += len(data)
    bundle = struct.pack('<8sQQQ', b'VROOTB01', 1, len(manifests), cursor) + table + b''.join(manifests)
    return key, selected, bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu', type=Path, default=DEFAULT_UNIXNU, help='Path to UniXNU checkout')
    parser.add_argument('--tree', type=Path, help='Prepared XNU build tree (defaults to --unixnu)')
    parser.add_argument('--storage-source', type=Path, help='Pinned IOStorageFamily checkout')
    parser.add_argument('--policy-dir', type=Path, help='Directory holding OS/, SystemOS/, App/ signed policies')
    parser.add_argument('--check-inputs', action='store_true', help='Validate sources and optional inputs without compiling')
    args = parser.parse_args()

    unixnu = args.unixnu.resolve()
    tree = (args.tree or unixnu).resolve()
    nvme_src = REPO / 'TegraNvme.cpp'
    nvme_hdr = REPO / 'TegraNvmeCore.h'
    ram_src = unixnu / 'drivers/RamBlock/NativeRamBlock.cpp'
    vr_header = unixnu / 'kits/VerifiedRoot/include/verified_root.h'
    vr_src = unixnu / 'kits/VerifiedRoot/src/verified_root.c'
    vr_crypto = unixnu / 'kits/VerifiedRoot/adapters/xnu_crypto.c'

    if args.check_inputs:
        required_files = [nvme_src, nvme_hdr, ram_src, vr_header, vr_src, vr_crypto]
        missing = [str(p) for p in required_files if not p.is_file()]
        if missing:
            parser.error('missing required sources:\n  ' + '\n  '.join(missing))
        print(f'Tegra234 NVMe inputs PASS ({len(required_files)} files verified; windows={",".join(REQUIRED_WINDOWS)})')
        return

    if os.environ.get('UNIXNU_XNU_ARCH', 'arm64e') != 'arm64e':
        parser.error('Tegra234 NVMe storage requires an arm64e OS profile')
    os.environ['UNIXNU_XNU_ARCH'] = 'arm64e'
    build_id = os.environ.get('UNIXNU_IPSW_BUILD')
    if not build_id:
        parser.error('UNIXNU_IPSW_BUILD is not set; run through unixnu build kernel')
    if int(os.environ.get('UNIXNU_IOS_VERSION', '0').split('.')[0]) < 27:
        parser.error('macos-27.3-26C5035r profile requires UNIXNU_IOS_VERSION >= 27')

    storage = (args.storage_source or tree / 'refer/IOStorageFamily').resolve()
    policies = (args.policy_dir or tree / f'build/verified-root-{build_id}').resolve()
    if not policies.is_dir():
        parser.error(f'policy directory not found: {policies}')

    tables_in_userdata = os.environ.get('XNU_SOURCE_STORAGE_TABLES', '') == 'userdata'
    key, selected, bundle = build_policy_bundle(policies, build_id, tables_in_userdata, parser)

    build_mod = helper('source_compile', unixnu / 'scripts/build-sheng-source-drivers.py')
    headers_mod = helper('source_headers', unixnu / 'scripts/prepare-storage-headers.py')
    target_mod = helper('source_target', unixnu / 'scripts/kernel_target.py')
    util_mod = helper('unixnu_util', unixnu / 'scripts/unixnu/util.py')

    out = tree / 'build/tegra-nvme-storage'
    out.mkdir(parents=True, exist_ok=True)
    header_report = headers_mod.prepare(storage, PINNED_IOSTORAGE_COMMIT, out / 'headers')
    (out / 'root-policies.bin').write_bytes(bundle)

    anchor = out / 'RootAnchor.c'
    anchor.write_text('#include <stdint.h>\nconst uint8_t verified_root_key[395] = {' +
                      ','.join(str(b) for b in key) + '};\n')

    base = out / 'IOBlockStorageDevice.cpp'
    original = (storage / 'IOBlockStorageDevice.cpp').read_text()
    macro = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
    if original.count(macro) != 1:
        parser.error('Pinned IOBlockStorageDevice registration macro changed')
    base.write_text(original.replace(macro, '''
extern "C" const OSMetaClass *native_source_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("UniXNUBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
'''))

    obj = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp = json.loads((obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((obj / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))

    includes = [
        '-I', str(REPO),
        '-I', str(out / 'headers/include'),
        '-I', str(unixnu / 'kits/VerifiedRoot/include'),
        '-I', str(unixnu / 'drivers/RamBlock'),
        '-I', str(tree / '.cache/xnu-work/osfmk'),
    ]
    flags = [
        '-DNATIVE_VERIFIED_BLOCK=1',
        '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1',
        '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',
    ]
    if os.environ.get('UNIXNU_XNU_TARGET') == 'macosx':
        osx = out / 'macos-target.h'
        osx.write_text('/* Generated: macOS IOStorageFamily ABI on iOS-triple kernel. */\n'
                       '#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n#define TARGET_OS_OSX 1\n')
        flags += ['-include', str(osx)]

    sources = [base, nvme_src, ram_src, vr_src, vr_crypto, anchor]
    objects = []
    inputs = {str(nvme_hdr): sha256_file(nvme_hdr)}
    objcopy = util_mod.tool('llvm-objcopy')

    for source in sources:
        record = c_rec if source.suffix == '.c' else cpp
        output = out / (source.stem + '.o')
        command = build_mod.compile_command(record, source, output, includes, flags)
        if source == base:
            command.append('-Wno-error')
        result = subprocess.run(command, cwd=record['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / (source.stem + '.command.json')).write_text(json.dumps(command, indent=2) + '\n')
        (out / (source.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(result.stdout[-6000:])
        target_mod.check_object(output.read_bytes(), source.name)
        if source.name in ('IOBlockStorageDevice.cpp', 'TegraNvme.cpp', 'NativeRamBlock.cpp'):
            late = output.with_suffix('.late.o')
            subprocess.run([
                objcopy,
                '--remove-section=__DATA,__mod_init_func',
                f'--globalize-symbol=__GLOBAL__sub_I_{source.name}',
                str(output),
                str(late),
            ], check=True)
            output = late
        objects.append(output)
        inputs[str(source)] = sha256_file(source)

    archive = out / 'libTegraNvmeStorage.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objects)], check=True)

    compat_archive = tree / 'build/tegra-nvme/libTegraNvme.a'
    compat_archive.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive, compat_archive)

    report = dict(
        archive=str(archive),
        archive_sha256=sha256_file(archive),
        windows=selected,
        sources=inputs,
        headers=header_report,
        target=target_mod.TRIPLE,
        policy_bundle_sha256=sha256_file(out / 'root-policies.bin'),
        trusted_key_sha256=hashlib.sha256(key).hexdigest(),
        runtime_qualified=False,
    )
    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(archive)


if __name__ == '__main__':
    main()
