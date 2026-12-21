#!/usr/bin/env python3
"""Build the arm64e Orin Phase 4 desktop driver archive (libOrinDesktop.a) for UniXNU.

Compiles (stripped __DATA,__mod_init_func; late-initialized via TegraSourceStorage.cpp):
  - OrinStubEthernet.cpp (en0 stub for IOTimeSyncClockManager -> clocksyncd -> WindowServer)
  - OrinCpuMetal.cpp     (XnuCpuMetalAccelerator IOAccelerator entry; omits vendor-id 0x10de)
  - OrinDisplay.cpp      (IOMobileFramebufferLegacy scanout over WC 0x1035E00000)

Resolves all non-XNU undefined symbols directly from macOS 27.3 (26C5035r)
kernelcache.decompressed (MH_FILESET parsed with struct so arm64e cpusubtype is
accepted), verifying IOAccelerator::gMetaClass == 0xfffffff00cc22b38 and emitting
bti c; b <sym>.original stubs for executable symbols and .set aliases for data.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

REPO = Path(__file__).resolve().parents[1]
DEFAULT_UNIXNU = REPO.parent / 'UniXNU'

EXPECTED_IOACCEL_META_SLID = 0xfffffff00cc22b38
EXPECTED_SLIDE = 0x1f000000000
PREFERRED_KEXTS = (
    'com.apple.iokit.IOGraphicsFamily',
    'com.apple.iokit.IOMobileGraphicsFamily',
    'com.apple.iokit.IONetworkingFamily',
    'com.apple.iokit.IOSurface',
    'com.apple.iokit.IOAVFamily',
)

MH_MAGIC_64 = 0xfeedfacf
MH_FILESET = 12
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
N_STAB = 0xe0
N_TYPE = 0x0e
N_SECT = 0x0e
N_EXT = 0x01
VM_PROT_EXECUTE = 0x4
S_ATTR_PURE_INSTRUCTIONS = 0x80000000

LLVM_OBJCOPY_DIRS = (
    '/opt/homebrew/opt/llvm@22/bin',
    '/opt/homebrew/opt/llvm/bin',
    '/usr/local/opt/llvm@22/bin',
    '/usr/local/opt/llvm/bin',
)


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_llvm_objcopy(util_mod):
    found = shutil.which('llvm-objcopy')
    if found:
        return found
    found = shutil.which('llvm-objcopy', path=os.pathsep.join(LLVM_OBJCOPY_DIRS))
    if found:
        return found
    return util_mod.tool('llvm-objcopy', 'brew install llvm@22')


def _cstr(buf, off, end):
    nul = buf.find(b'\0', off, end)
    if nul < 0:
        nul = end
    return buf[off:nul].decode('utf-8', errors='replace')


def parse_macho_symbols(buf, base_off=0, include_local=False, own_only=False):
    """Return (defined: dict[str, tuple[int, bool]], undefined: set[str], filesets: list[tuple[str, int]]).

    Each defined entry maps symbol name -> (vmaddr, is_exec). Handles arm64e
    (masks cpusubtype low byte) and MH_FILESET containers. When include_local is
    True, N_EXT definitions take precedence over non-N_EXT N_SECT symbols. When
    own_only is True, keep only symbols inside this image's LC_SEGMENT_64 ranges.
    """
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = (
        struct.unpack_from('<IIIIIIII', buf, base_off)
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f'bad Mach-O magic {magic:#x} at offset {base_off:#x}')
    _ = cputype, cpusubtype & 0xff

    pos = base_off + 32
    end = pos + sizeofcmds
    all_ranges = []
    exec_ranges = []
    symtabs = []
    filesets = []

    for _ in range(ncmds):
        if pos + 8 > end:
            raise ValueError(f'truncated load command at {pos:#x}')
        cmd, cmdsize = struct.unpack_from('<II', buf, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            raise ValueError(f'invalid load command size {cmdsize} at {pos:#x}')
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = _cstr(buf, pos + 8, pos + 24)
            vmaddr, vmsize = struct.unpack_from('<QQ', buf, pos + 24)
            initprot = struct.unpack_from('<I', buf, pos + 60)[0]
            nsects = struct.unpack_from('<I', buf, pos + 64)[0]
            if vmsize:
                all_ranges.append((vmaddr, vmaddr + vmsize))
            if segname == '__TEXT_EXEC' or (initprot & VM_PROT_EXECUTE):
                exec_ranges.append((vmaddr, vmaddr + vmsize))
            spos = pos + 72
            for _ in range(nsects):
                if spos + 80 > pos + cmdsize:
                    break
                s_addr, s_size = struct.unpack_from('<QQ', buf, spos + 32)
                s_flags = struct.unpack_from('<I', buf, spos + 64)[0]
                if (s_flags & S_ATTR_PURE_INSTRUCTIONS) and s_size:
                    exec_ranges.append((s_addr, s_addr + s_size))
                spos += 80
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', buf, pos + 8)
            symtabs.append((symoff, nsyms, stroff, strsize))
        elif cmd == LC_FILESET_ENTRY and cmdsize >= 32:
            _vmaddr, fileoff, entry_id_off, _res = struct.unpack_from('<QQII', buf, pos + 8)
            entry_id = _cstr(buf, pos + entry_id_off, pos + cmdsize) if entry_id_off < cmdsize else ''
            filesets.append((entry_id, fileoff))
        pos += cmdsize

    def in_ranges(addr, ranges):
        return any(lo <= addr < hi for lo, hi in ranges)

    defined = {}
    local_defined = {}
    undefined = set()
    for symoff, nsyms, stroff, strsize in symtabs:
        str_end = stroff + strsize
        if symoff + nsyms * 16 > len(buf) or str_end > len(buf):
            continue
        for i in range(nsyms):
            strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from(
                '<IBBHQ', buf, symoff + i * 16
            )
            if n_type & N_STAB:
                continue
            if stroff + strx >= str_end:
                continue
            name = _cstr(buf, stroff + strx, str_end)
            if not name:
                continue
            kind = n_type & N_TYPE
            if n_type & N_EXT:
                if kind == 0:
                    undefined.add(name)
                elif kind == N_SECT and n_value != 0:
                    if own_only and not in_ranges(n_value, all_ranges):
                        continue
                    defined.setdefault(name, (n_value, in_ranges(n_value, exec_ranges)))
            elif include_local and kind == N_SECT and n_value != 0:
                if own_only and not in_ranges(n_value, all_ranges):
                    continue
                local_defined.setdefault(name, (n_value, in_ranges(n_value, exec_ranges)))

    if include_local:
        for name, info in local_defined.items():
            defined.setdefault(name, info)

    return defined, undefined, filesets if filetype == MH_FILESET else []


def load_kernelcache_symbols(kc_path):
    """Load fileset symbols prioritizing retained desktop families over DCP/other kexts."""
    buf = kc_path.read_bytes()
    top_ext, _undef, filesets = parse_macho_symbols(buf, 0, include_local=False)
    top_all, _undef2, _ = parse_macho_symbols(buf, 0, include_local=True)
    preferred_set = set(PREFERRED_KEXTS)
    preferred_ext = {}
    preferred_local = {}
    other_ext = dict(top_ext)
    other_local = dict(top_all)

    # Sort preferred kexts deterministically by PREFERRED_KEXTS order.
    ordered = sorted(
        filesets,
        key=lambda item: (PREFERRED_KEXTS.index(item[0]) if item[0] in preferred_set else len(PREFERRED_KEXTS), item[0]),
    )
    for entry_id, fileoff in ordered:
        try:
            kdef_ext, _u1, _s1 = parse_macho_symbols(buf, fileoff, include_local=False, own_only=True)
            kdef_all, _u2, _s2 = parse_macho_symbols(buf, fileoff, include_local=True, own_only=True)
        except ValueError:
            continue
        if entry_id in preferred_set:
            for name, info in kdef_ext.items():
                preferred_ext.setdefault(name, info)
            for name, info in kdef_all.items():
                preferred_local.setdefault(name, info)
        else:
            for name, info in kdef_ext.items():
                other_ext.setdefault(name, info)
            for name, info in kdef_all.items():
                other_local.setdefault(name, info)

    merged = {}
    for layer in (other_local, other_ext, preferred_local, preferred_ext):
        merged.update(layer)
    return merged


def compute_slide(kc_defs):
    key = '__ZN13IOAccelerator10gMetaClassE'
    if key not in kc_defs:
        raise SystemExit(f'build-orin-desktop-drivers.py: missing {key} in kernelcache')
    unslid, is_exec = kc_defs[key]
    if is_exec:
        raise SystemExit(f'build-orin-desktop-drivers.py: {key} unexpectedly in executable range')
    slide = EXPECTED_IOACCEL_META_SLID - unslid
    if slide != EXPECTED_SLIDE:
        raise SystemExit(
            f'build-orin-desktop-drivers.py: unexpected slide {slide:#x} '
            f'(unslid {unslid:#x}, expected {EXPECTED_IOACCEL_META_SLID:#x})'
        )
    return slide


def render_bindings_asm(needed, kc_defs, slide):
    targets = []
    stubs = ['.section __TEXT_EXEC,__text,regular,pure_instructions\n']
    missing = []
    exec_count = 0
    data_count = 0
    for name in sorted(needed):
        if name not in kc_defs:
            missing.append(name)
            continue
        unslid, is_exec = kc_defs[name]
        addr = unslid + slide
        if not is_exec:
            targets.append(f'.globl {name}\n.set {name}, {addr:#x}\n')
            data_count += 1
        else:
            targets.append(f'.globl {name}.original\n.set {name}.original, {addr:#x}\n')
            stubs.append(
                f'.globl {name}\n'
                '.p2align 2\n'
                f'{name}:\n'
                '\tbti c\n'
                f'\tb {name}.original\n'
            )
            exec_count += 1
    if missing:
        raise SystemExit(
            'build-orin-desktop-drivers.py: unresolved non-XNU symbols:\n  ' + '\n  '.join(missing)
        )
    return ''.join(targets), ''.join(stubs), exec_count, data_count


def patch_network_controller_header(header_path):
    """Replace stale RESERVED 2..5 slots in copied IONetworkController.h for 26C5035r."""
    text = header_path.read_text()
    if 'networkInterfaceNotification(IONetworkInterface' in text:
        return
    replacements = {
        2: 'virtual IOReturn outputStart(IONetworkInterface *interface, UInt32 options);',
        3: 'virtual IOReturn setInputPacketPollingEnable(IONetworkInterface *interface, bool enable);',
        4: 'virtual void pollInputPackets(IONetworkInterface *interface, UInt32 maxCount, IOMbufQueue *pollQueue, void *context);',
        5: 'virtual IOReturn networkInterfaceNotification(IONetworkInterface *interface, UInt32 type, void *data);',
    }
    if not re.search(r'\b(?:struct|class)\s+IOMbufQueue\s*;', text):
        text, cls_count = re.subn(
            r'(?m)^(class\s+(?:__exported\s+)?IONetworkController\b)',
            r'struct IOMbufQueue;\n\1',
            text,
            count=1,
        )
        if cls_count != 1:
            raise SystemExit(f'build-orin-desktop-drivers.py: class IONetworkController not found in {header_path}')
    for slot, decl in replacements.items():
        pattern = rf'OSMetaClassDeclareReservedUnused\s*\(\s*IONetworkController\s*,\s*{slot}\s*\)\s*;'
        new_text, count = re.subn(pattern, decl, text, count=1)
        if count != 1:
            raise SystemExit(
                f'build-orin-desktop-drivers.py: expected RESERVED slot {slot} in {header_path} (matched {count})'
            )
        text = new_text
    header_path.write_text(text)


def prepare_network_headers(out_dir, net_headers_override, tree):
    inc_root = out_dir / 'net-headers/include'
    dst = inc_root / 'IOKit/network'
    tc_dst = inc_root / 'TargetConditionals.h'
    ctrl_hdr = dst / 'IONetworkController.h'
    if dst.is_dir() and (dst / 'IOEthernetController.h').is_file() and tc_dst.is_file() and ctrl_hdr.is_file():
        patch_network_controller_header(ctrl_hdr)
        return inc_root
    candidates = []
    sdk_path = None
    if net_headers_override:
        candidates.append(net_headers_override.resolve())
    candidates.append(tree / 'refer/IONetworkingFamily/IOKit/network')
    try:
        sdk = subprocess.check_output(
            ['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True
        ).strip()
        sdk_path = Path(sdk)
        candidates.append(sdk_path / 'System/Library/Frameworks/Kernel.framework/Headers/IOKit/network')
    except (OSError, subprocess.CalledProcessError):
        pass
    src = next((c for c in candidates if c.is_dir() and (c / 'IOEthernetController.h').is_file()), None)
    if not src:
        raise SystemExit(
            'build-orin-desktop-drivers.py: IOEthernetController.h not found; checked:\n  ' +
            '\n  '.join(str(c) for c in candidates)
        )
    if not (dst.is_dir() and (dst / 'IOEthernetController.h').is_file()):
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True, exist_ok=True)
        for item in src.iterdir():
            if item.is_file() and item.suffix == '.h':
                shutil.copy2(item, dst / item.name)
    if not tc_dst.is_file():
        tc_candidates = []
        if sdk_path:
            tc_candidates.extend([
                sdk_path / 'System/Library/Frameworks/Kernel.framework/Headers/TargetConditionals.h',
                sdk_path / 'usr/include/TargetConditionals.h',
            ])
        tc_candidates.append(tree / '.cache/xnu-work/bsd/TargetConditionals.h')
        tc_src = next((c for c in tc_candidates if c.is_file()), None)
        if not tc_src:
            raise SystemExit(
                'build-orin-desktop-drivers.py: TargetConditionals.h not found; checked:\n  ' +
                '\n  '.join(str(c) for c in tc_candidates)
            )
        inc_root.mkdir(parents=True, exist_ok=True)
        shutil.copy2(tc_src, tc_dst)
    if not ctrl_hdr.is_file():
        raise SystemExit(f'build-orin-desktop-drivers.py: missing {ctrl_hdr}')
    patch_network_controller_header(ctrl_hdr)
    return inc_root


def find_kernelcache(override, tree, unixnu):
    if override:
        return override.resolve()
    env = os.environ.get('UNIXNU_KERNELCACHE')
    if env:
        return Path(env).resolve()
    for base in (tree, unixnu, tree.parent):
        for rel in (
            'out/ipsw/26C5035r/kernelcache.decompressed',
            'build/kernelcache.decompressed',
            '.cache/kernelcache.decompressed',
        ):
            p = base / rel
            if p.is_file():
                return p.resolve()
        for match in sorted(base.glob('build/**/kernelcache.decompressed')):
            if match.is_file():
                return match.resolve()
        for match in sorted(base.glob('out/**/kernelcache.decompressed')):
            if match.is_file():
                return match.resolve()
    raise SystemExit(
        'build-orin-desktop-drivers.py: kernelcache.decompressed not found; pass --kernelcache'
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu', type=Path, default=DEFAULT_UNIXNU, help='Path to UniXNU checkout')
    parser.add_argument('--tree', type=Path, help='Prepared XNU build tree (defaults to --unixnu)')
    parser.add_argument('--device', type=Path, help='Device repository path (optional)')
    parser.add_argument('--kernelcache', type=Path, help='26C5035r kernelcache.decompressed')
    parser.add_argument('--net-headers', type=Path, help='Directory holding IOKit/network/*.h')
    parser.add_argument('--check-inputs', action='store_true', help='Validate sources without compiling')
    args = parser.parse_args()

    eth_src = REPO / 'OrinStubEthernet.cpp'
    metal_src = REPO / 'OrinCpuMetal.cpp'
    disp_src = REPO / 'OrinDisplay.cpp'
    disp_hdr = REPO / 'IOMobileFramebufferABI.h'

    if args.check_inputs:
        required = [eth_src, metal_src, disp_src, disp_hdr]
        missing = [str(p) for p in required if not p.is_file()]
        if missing:
            parser.error('missing required sources:\n  ' + '\n  '.join(missing))
        # Quick sanity check on slide math and binding renderer.
        fake_defs = {
            '__ZN13IOAccelerator10gMetaClassE': (0xfffffe000cc22b38, False),
            '__ZNK9IOSurface8getWidthEv': (0xfffffe000a001000, True),
        }
        slide = compute_slide(fake_defs)
        t_asm, s_asm, n_exec, n_data = render_bindings_asm(
            {'__ZN13IOAccelerator10gMetaClassE', '__ZNK9IOSurface8getWidthEv'}, fake_defs, slide
        )
        assert n_exec == 1 and n_data == 1 and 'bti c' in s_asm and '0xfffffff00cc22b38' in t_asm
        print(f'Orin desktop inputs PASS ({len(required)} files verified; slide={slide:#x})')
        return

    unixnu = args.unixnu.resolve()
    tree = (args.tree or unixnu).resolve()
    if args.device:
        os.environ['UNIXNU_DEVICE'] = str(args.device.resolve())
    if os.environ.get('UNIXNU_XNU_ARCH', 'arm64e') != 'arm64e':
        parser.error('Orin desktop drivers require an arm64e OS profile')
    os.environ['UNIXNU_XNU_ARCH'] = 'arm64e'

    build_mod = helper('source_compile', unixnu / 'scripts/build-sheng-source-drivers.py')
    target_mod = helper('source_target', unixnu / 'scripts/kernel_target.py')
    util_mod = helper('unixnu_util', unixnu / 'scripts/unixnu/util.py')
    objcopy = find_llvm_objcopy(util_mod)

    out = tree / 'build/orin-desktop'
    out.mkdir(parents=True, exist_ok=True)
    net_inc = prepare_network_headers(out, args.net_headers, tree)
    kc_path = find_kernelcache(args.kernelcache, tree, unixnu)

    obj = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp = json.loads((obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    xnu_macho = obj / 'mach.development.bcm2837.unstripped.noctf'
    if not xnu_macho.is_file():
        parser.error(f'missing XNU kernel object for symbol check: {xnu_macho}')

    osx_hdr = out / 'macos-target.h'
    osx_hdr.write_text(
        '/* Generated: macOS family ABI headers on iOS-triple kernel build. */\n'
        '#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n#define TARGET_OS_OSX 1\n'
    )

    includes = [
        '-I', str(REPO),
        '-I', str(net_inc),
        '-I', str(tree / '.cache/xnu-work/osfmk'),
    ]
    sources = [eth_src, metal_src, disp_src]
    late_objs = []
    local_defs = set()
    local_undefs = set()
    inputs = {str(disp_hdr): sha256_file(disp_hdr)}

    for source in sources:
        output = out / (source.stem + '.o')
        flags = ['-include', str(osx_hdr)]
        command = build_mod.compile_command(cpp, source, output, includes, flags)
        result = subprocess.run(
            command, cwd=cpp['directory'], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        (out / (source.stem + '.command.json')).write_text(json.dumps(command, indent=2) + '\n')
        (out / (source.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(result.stdout[-6000:])
        raw = output.read_bytes()
        target_mod.check_object(raw, source.name)

        late = output.with_suffix('.late.o')
        subprocess.run([
            objcopy,
            '--remove-section=__DATA,__mod_init_func',
            f'--globalize-symbol=__GLOBAL__sub_I_{source.name}',
            str(output),
            str(late),
        ], check=True)
        defs, undefs, _ = parse_macho_symbols(late.read_bytes(), 0)
        local_defs.update(defs.keys())
        local_undefs.update(undefs)
        late_objs.append(late)
        inputs[str(source)] = sha256_file(source)

    xnu_defs, _xnu_undefs, _ = parse_macho_symbols(xnu_macho.read_bytes(), 0)
    needed = local_undefs - local_defs - set(xnu_defs.keys())

    kc_defs = load_kernelcache_symbols(kc_path)
    slide = compute_slide(kc_defs)
    targets_asm, stubs_asm, n_exec, n_data = render_bindings_asm(needed, kc_defs, slide)

    targets_src = out / 'original-targets.S'
    stubs_src = out / 'original-stubs.S'
    targets_obj = out / 'original-targets.o'
    stubs_obj = out / 'original-stubs.o'
    targets_src.write_text(targets_asm)
    stubs_src.write_text(stubs_asm)
    for src, obj_path in ((targets_src, targets_obj), (stubs_src, stubs_obj)):
        subprocess.run(
            ['xcrun', 'clang', '-target', target_mod.TRIPLE, '-Werror',
             '-Wno-incompatible-sysroot', '-c', str(src), '-o', str(obj_path)],
            check=True,
        )

    archive = out / 'libOrinDesktop.a'
    archive.unlink(missing_ok=True)
    subprocess.run(
        ['xcrun', 'ar', 'rcs', str(archive), *map(str, late_objs), str(stubs_obj), str(targets_obj)],
        check=True,
    )

    report = dict(
        archive=str(archive),
        archive_sha256=sha256_file(archive),
        kernelcache=str(kc_path),
        slide=hex(slide),
        bound_exec=n_exec,
        bound_data=n_data,
        sources=inputs,
        target=target_mod.TRIPLE,
    )
    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'{archive} (bound exec={n_exec} data={n_data} slide={slide:#x})')


if __name__ == '__main__':
    main()
