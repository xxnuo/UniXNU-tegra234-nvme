#!/usr/bin/env python3
"""Build the Jetson AGX Orin GOP display late archive wiring GopFramebuffer.

Compiles OrinDisplayProbe.cpp together with GopFramebuffer's
NativeLegacyDisplay.cpp and NativeGOPPresenter.cpp against a macos-27.3-26C5035r
prelinked kernel candidate, verifying required symbol bindings before producing
build/native-legacy-display/libNativeLegacyDisplay.late.a.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
DEFAULT_UNIXNU = REPO.parent / 'UniXNU'

REQUIRED_CANDIDATE_SYMBOLS = (
    '__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass',
    '__ZN25IOMobileFramebufferLegacyD2Ev',
    '__ZN25IOMobileFramebufferLegacy10gMetaClassE',
    '__ZTV25IOMobileFramebufferLegacy',
    '__ZN12IOUserClient28sendAsyncResult64WithOptionsEPyiS0_jj',
    '__ZN24IOAVVideoTimingElement8withDataE',
    '__ZN23IOAVVideoColorElement16withCapabilitiesE',
)


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def emit_weak_defaults(source):
    """Generate hidden weak definitions for weak_import functions in OrinDisplayProbe.cpp.

    Static XNU kernel linking cannot leave weak imports undefined; strong
    26C5035r binding objects override these defaults when linked.
    """
    text = source.read_text()
    # Collapse comments and match full (possibly multi-line) weak_import declarations.
    no_comments = re.sub(r'//.*', '', text)
    decls = []
    for match in re.finditer(r'([^;{}]+?)\s*__attribute__\(\(weak_import\)\)\s*;', no_comments):
        decl = ' '.join(match.group(1).split())
        call = re.match(r'^(.*?[\s*])([A-Za-z_]\w*)\s*\((.*)\)$', decl)
        if not call:
            continue
        ret = call.group(1).strip()
        compact_ret = ret.replace(' ', '')
        if ret == 'void':
            body = ''
        elif ret == 'IOReturn':
            body = ' return kIOReturnUnsupported;'
        elif compact_ret.endswith('*'):
            body = ' return nullptr;'
        else:
            body = ' return 0;'
        decls.append(f'__attribute__((weak, visibility("hidden"))) {decl} {{{body} }}')
    header = (
        '// Generated weak defaults for OrinDisplayProbe.cpp; do not edit.\n'
        '#include <IOKit/IOLib.h>\n'
        '#include <IOKit/IOMemoryDescriptor.h>\n'
        '#include <IOKit/IOService.h>\n'
        '#include <libkern/c++/OSArray.h>\n'
        '#include <libkern/c++/OSDictionary.h>\n'
        '#include <libkern/c++/OSSet.h>\n'
        'extern "C" {\n'
    )
    return header + '\n'.join(decls) + '\n}\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu', type=Path, default=DEFAULT_UNIXNU, help='Path to UniXNU checkout')
    parser.add_argument('--tree', type=Path, help='Prepared XNU build tree (defaults to --unixnu)')
    parser.add_argument('--candidate', type=Path, help='Prelinked macos-27.3-26C5035r candidate Mach-O')
    parser.add_argument('--abi-header', type=Path, help='Generated OriginalLegacyFramebufferABI.h')
    parser.add_argument('--check-inputs', action='store_true', help='Validate GopFramebuffer sources without compiling')
    args = parser.parse_args()

    unixnu = args.unixnu.resolve()
    tree = (args.tree or unixnu).resolve()
    gop_dir = unixnu / 'drivers/GopFramebuffer'
    probe_src = REPO / 'OrinDisplayProbe.cpp'
    required_files = [
        probe_src,
        gop_dir / 'NativeLegacyDisplay.cpp',
        gop_dir / 'NativeGOPPresenter.cpp',
        gop_dir / 'NativeGOPWire.h',
        gop_dir / 'NativeDpuBackend.h',
        gop_dir / 'NativeMobileDisplay.cpp',
        gop_dir / 'OriginalMobileFramebufferABI.h',
    ]
    if args.check_inputs:
        missing = [str(p) for p in required_files if not p.is_file()]
        if missing:
            parser.error('missing GopFramebuffer inputs:\n  ' + '\n  '.join(missing))
        defaults = emit_weak_defaults(probe_src)
        count = defaults.count('__attribute__((weak, visibility("hidden")))')
        if count != 15:
            parser.error(f'expected 15 weak defaults from OrinDisplayProbe.cpp, got {count}')
        print(f'Orin GOP display inputs PASS ({len(required_files)} files verified; {count} weak defaults emitted)')
        return

    if not args.candidate or not args.candidate.is_file():
        parser.error('--candidate pointing to a prelinked macos-27.3-26C5035r Mach-O is required')
    if not args.abi_header or not args.abi_header.is_file():
        parser.error('--abi-header pointing to OriginalLegacyFramebufferABI.h is required')
    if os.environ.get('UNIXNU_XNU_ARCH', 'arm64e') != 'arm64e':
        parser.error('Orin GOP display requires UNIXNU_XNU_ARCH=arm64e')

    sys.path.insert(0, str(unixnu / 'kits/XnuPrelink'))
    from native_prelink import macho, exports
    build_mod = load_helper('source_compile', unixnu / 'scripts/build-sheng-source-drivers.py')
    target_mod = load_helper('source_target', unixnu / 'scripts/kernel_target.py')
    util_mod = load_helper('unixnu_util', unixnu / 'scripts/unixnu/util.py')

    raw = args.candidate.read_bytes()
    image = macho(raw)
    sym_map = {name: addr for addr, names in exports(raw, image).items() for name in names}
    missing_syms = [
        prefix for prefix in REQUIRED_CANDIDATE_SYMBOLS
        if not any(sym == prefix or sym.startswith(prefix) for sym in sym_map)
    ]
    if missing_syms:
        parser.error('candidate missing required display ABI symbols:\n  ' + '\n  '.join(missing_syms))

    out = tree / 'build/native-legacy-display'
    out.mkdir(parents=True, exist_ok=True)
    defaults_src = out / 'OrinDisplayDefaults.cpp'
    defaults_src.write_text(emit_weak_defaults(probe_src))
    obj = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    record = json.loads((obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))

    includes = [
        '-I', str(gop_dir),
        '-I', str(args.abi_header.resolve().parent),
        '-I', str(tree / '.cache/xnu-work/osfmk'),
    ]
    flags = ['-DNATIVE_LEGACY_MACOS=1']
    sources = [
        probe_src,
        defaults_src,
        gop_dir / 'NativeLegacyDisplay.cpp',
        gop_dir / 'NativeGOPPresenter.cpp',
    ]
    objects = []
    source_sha = {}
    objcopy = util_mod.tool('llvm-objcopy')
    for src in sources:
        out_obj = out / (src.stem + '.o')
        cmd = build_mod.compile_command(record, src, out_obj, includes, flags)
        result = subprocess.run(cmd, cwd=record['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / (src.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(result.stdout[-6000:])
        target_mod.check_object(out_obj.read_bytes(), src.name)
        if src.name in ('NativeLegacyDisplay.cpp', 'NativeGOPPresenter.cpp'):
            late = out_obj.with_suffix('.late.o')
            subprocess.run([
                objcopy,
                '--remove-section=__DATA,__mod_init_func',
                f'--globalize-symbol=__GLOBAL__sub_I_{src.name}',
                str(out_obj),
                str(late),
            ], check=True)
            out_obj = late
        objects.append(out_obj)
        source_sha[str(src)] = sha256_file(src)

    archive = out / 'libNativeLegacyDisplay.late.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objects)], check=True)

    report = dict(
        archive=str(archive),
        archive_sha256=sha256_file(archive),
        candidate_sha256=sha256_file(args.candidate),
        generated_abi_sha256=sha256_file(args.abi_header),
        source_sha256=source_sha,
        target=target_mod.TRIPLE,
        runtime_qualified=False,
    )
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(archive)


if __name__ == '__main__':
    main()
