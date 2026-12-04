#!/usr/bin/env python3
"""Replay and export the W1700K RX experiment, not a release. Linux, Python 3.11+.

Use a trusted checkout with the checkpoint's existing local inputs/tools. The only
publishable schema is this tool's canonical manifest, not a production manifest.
"""
import argparse
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import importlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

NAMES = ('CODE.bin', 'DATA.bin', 'manifest.json', 'SHA256SUMS')
LIMITS = (0x200000, 0x10000, 16384, 1024)
TX7_LOCK = 'fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105'
FINAL_PAIR = ('9600bf4891c75af91fadee07ecde6e3163f7cda22b0a8760b9e42a093ed3fc49',
              '8ab53f0410b9d96095ffcc26e74193a8f0f875cceb453e1e457f50556f16fcb2')
FINAL_RUNTIME = '3a0439684898acc1973d05652dde75538f06aa824fd59c3aa0dc3f715010f606'
Pair = tuple[bytes, bytes]


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(blob):
    return sha256(blob).hexdigest()


def pair_id(pair):
    return tuple(map(digest, pair))


def packed(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


@dataclass(frozen=True)
class Reference:
    selected: Pair
    scheduler: Pair
    raw: Pair
    runtime_data: tuple[bytes, bytes, bytes]
    proof: dict


def checksums(files):
    return ''.join(f'{digest(files[name])}  {name}\n' for name in NAMES[:-1]).encode('ascii')


def bundle(reference):
    files = dict(zip(NAMES[:2], reference.raw, strict=True))
    files['manifest.json'] = packed(dict(
        reference.proof, format='w1700k-experimental-rx-raw-v1', experimental=True,
        flashable=False, installable_release=False, selected_by_production_lock=False,
        loader_provisioned=False, physical_verified=False,
        files={n: dict(bytes=len(b), sha256=digest(b)) for n, b in files.items()}))
    files['SHA256SUMS'] = checksums(files)
    return files


def verify_content(files, reference):
    need(set(files) == set(NAMES), 'unexpected bundle entries')
    need(files['DATA.bin'] not in reference.runtime_data, 'runtime DATA is not raw DATA')
    need((files['CODE.bin'], files['DATA.bin']) == reference.raw,
         'not the rebuilt raw pair (mixed, changed, or wrong revision)')
    need(files['manifest.json'] == bundle(reference)['manifest.json'], 'manifest identity mismatch')
    need(files['SHA256SUMS'] == checksums(files), 'SHA256SUMS mismatch')


def raw_data(image, pair):
    code, data = pair
    off = image.DESCRIPTOR_OFFSET
    need(len(data) == off + image.DESCRIPTOR_BYTES, 'wrong raw DATA length')
    for address, width in image.LOADER_SLOTS.items():
        start = address - image.SRAM
        need(data[start:start + width] == bytes(width), 'provisioned loader slot in raw DATA')
    need(data[off:] == image.descriptor(code, data[:off]), 'raw pair descriptor mismatch')


def exact_delta(image, base, child, site, entry, preimage, jump, body, counts):
    start, target = site - image.CODE, entry - image.CODE
    need(len(preimage) == len(jump) == 4 and len(body) and
         0 <= start < start + 4 <= target < target + len(body) <= len(base[0]), 'invalid patch scope')
    word = int.from_bytes(jump, 'little')
    displacement = ((word >> 31) << 20 | (word >> 12 & 255) << 12 |
                    (word >> 20 & 1) << 11 | (word >> 21 & 1023) << 1)
    if displacement & (1 << 20):
        displacement -= 1 << 21
    need(word & 0xfff == 0x6f and site + displacement == entry, 'not the expected JAL x0')
    end = target + len(body)
    old_code, old_data = base
    code, data = child
    need(old_code[start:start + 4] == preimage and old_code[target:end] == bytes(len(body)),
         'wrong parent preimage or nonempty reservation')
    need(code == old_code[:start] + jump + old_code[start + 4:target] + body + old_code[end:],
         'CODE delta outside the hook and compiled section')
    off = image.DESCRIPTOR_OFFSET
    need(data == old_data[:off] + image.descriptor(code, old_data[:off]) and
         data[:off + 64] == old_data[:off + 64] and data[off + 96:] == old_data[off + 96:],
         'DATA delta outside the descriptor CODE digest')
    need(tuple(sum(a != b for a, b in zip(x, y, strict=True))
               for x, y in zip(base, child, strict=True)) == counts, 'wrong changed-byte counts')


def linked_body(directory, first, repeat, info, body_key, size_key):
    from elftools.elf.elffile import ELFFile
    native = (directory / first).read_bytes()
    need(native == (directory / repeat).read_bytes() and digest(native) == info['elf'],
         f'ELF replay mismatch: {first}')
    elf = ELFFile(io.BytesIO(native))
    sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_size']]
    need(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_RISCV' and
         elf['e_type'] == 'ET_EXEC' and len(sections) == 1, f'unexpected ELF layout: {first}')
    section = sections[0]
    body = section.data()
    need(section['sh_addr'] == info['entry'] and len(body) == info[size_key] and
         digest(body) == info[body_key], f'compiled section identity mismatch: {first}')
    return body


def published_data(raw, live, row):
    copied, runtime = live
    need(copied == raw[0] and runtime != raw[1] and len(runtime) == len(raw[1]) and
         (row['code'], row['data']) == pair_id(raw) and row['copied'] == digest(copied) and
         row['runtime_data'] == digest(runtime) and row['result'] == 0 and
         row['checked_pair'] is True and row['published'] is True and row['copies'] == 2,
         'C publication outputs do not match the replayed pair')
    return runtime


@contextmanager
def checkpoint_imports(repo, ingress, scratch):
    path, bytecode = sys.path[:], sys.dont_write_bytecode
    env = {k: str(scratch) for k in ('TMPDIR', 'TEMP', 'TMP')}
    env.update(PYTHONDONTWRITEBYTECODE='1', XDG_CACHE_HOME=str(scratch / 'cache'))
    previous = {k: os.environ.get(k) for k in env}
    sys.path[:0] = [str(ingress), str(repo / 'tools')]
    sys.dont_write_bytecode = True
    os.environ.update(env)
    try:
        yield importlib.import_module('pair')
    finally:
        sys.path[:] = path
        sys.dont_write_bytecode = bytecode
        for k, value in previous.items():
            if value is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = value


def replay(repo, scratch):
    repo = Path(repo).resolve(strict=True)
    ck = repo / 'research/checkpoints'
    ingress, delivery = (ck / f'2026-12-04-rx-{s}' for s in ('staging-ingress', 'delivery'))
    ip, sp, lp = ingress / 'PAIR.json', delivery / 'SCHEDULER.json', repo / 'firmware/source-lock.json'
    snapshots = {p: p.read_bytes() for p in (ip, sp, lp)}
    lock = snapshots[lp]
    ir, sr = json.loads(snapshots[ip]), json.loads(snapshots[sp])
    ib, sb = ir['build'], sr['build']
    selected = ib['selected']
    need(digest(lock) == TX7_LOCK == selected['lock'] and selected == sb['parent'] and
         (ib['scheduler_code'], ib['scheduler_data']) == (sb['code'], sb['data']) and
         (ib['code'], ib['data']) == FINAL_PAIR and ib['selected_by_production_lock'] is False and
         sb['default_selected'] is False and ir['physical'] is False and ir['production'] is False,
         'TX7 or checkpoint identity mismatch')
    sources = {}
    for folder, unit, pins in (('rx-ring', 'schedule', sb['sources']),
                               ('rx-staging', 'enqueue', ib['source'])):
        need(set(pins) == {unit + '.c', unit + '.ld'}, f'wrong source set: {unit}')
        sources.update({f'firmware/npu/{folder}/{n}': h for n, h in pins.items()})

    def check_sources():
        need(all(digest((repo / n).read_bytes()) == h for n, h in sources.items()),
             'C/linker source identity mismatch')

    check_sources()
    with checkpoint_imports(repo, ingress, scratch) as pair:
        need(Path(pair.__file__).resolve() == ingress / 'pair.py' and
             Path(pair.parent.__file__).resolve() == delivery / 'candidate.py' and
             Path(pair.image.__file__).resolve() == repo / 'tools/npu_image.py', 'wrong checkpoint modules')
        image = pair.image
        stock, ring, raw, built = pair.build(scratch)
        need(built == ib and pair_id(stock) == (selected['code'], selected['data']) and
             pair_id(ring) == (sb['code'], sb['data']) and pair_id(raw) == FINAL_PAIR,
             'rebuild disagrees with pinned identities')
        for raw_pair in (stock, ring, raw):
            raw_data(image, raw_pair)
        schedule = linked_body(scratch / 'scheduler', 'first.elf', 'repeat.elf', sb, 'body', 'section_bytes')
        enqueue = linked_body(scratch, 'ingress.elf', 'repeat.elf', ib, 'native_body', 'native_bytes')
        original = ib['site'] - image.CODE
        need(digest(ring[0][original:original + ib['original_bytes']]) == ib['original_body'],
             'wrong original ingress body')
        exact_delta(image, stock, ring, sb['site'], sb['entry'], bytes.fromhex(sb['preimage']),
                    bytes.fromhex(sb['hook']), schedule, (sb['changed_code_bytes'], sb['changed_data_bytes']))
        exact_delta(image, ring, raw, ib['site'], ib['entry'], bytes.fromhex('797122d4'),
                    bytes.fromhex(ib['hook']), enqueue, (ib['code_changed'], ib['data_changed']))

        selection = ('mt7996-native-cold-v3', lock, lock, TX7_LOCK)
        pair.parent.checker.selected_pair(*stock, *selection)
        try:
            pair.parent.checker.selected_pair(*raw, *selection)
        except ValueError as exc:
            need(str(exc) == 'Selected raw CODE/DATA pin mismatch', 'wrong production rejection')
        else:
            raise Refused('experimental pair admitted by the TX7 lock')

        exp_dir, sched_dir = scratch / 'publish', scratch / 'scheduler-publish'
        exp_dir.mkdir()
        sched_dir.mkdir()
        old, live, loader = pair.parent.publication(exp_dir, stock, raw)
        ref, middle, mid_loader = pair.parent.publication(sched_dir, stock, ring)
        need(old == ref and loader == ir['loader'] and loader['production_selected'] is False and
             mid_loader['rows']['candidate'] == sr['loader']['rows']['candidate'] and
             all(loader[k] == mid_loader[k] for k in ('binary', 'kernel_source')),
             'Linux checked-loader receipt mismatch')
        old_data = published_data(stock, old, loader['rows']['parent'])
        mid_data = published_data(ring, middle, mid_loader['rows']['candidate'])
        live_data = published_data(raw, live, loader['rows']['candidate'])
        need(digest(old_data) == selected['published_data'] and digest(live_data) == FINAL_RUNTIME,
             'wrong runtime publication identity')

    check_sources()
    need(all(p.read_bytes() == original for p, original in snapshots.items()), 'lock or receipt changed during replay')

    def edit(info, body):
        return dict(site=info['site'], entry=info['entry'], hook=info['hook'], section_bytes=len(body),
                    section_sha256=digest(body), elf_sha256=info['elf'])

    proof = dict(
        tx7=dict(lock_sha256=TX7_LOCK, code_sha256=selected['code'], data_sha256=selected['data']),
        parent=dict(stage='source-ring', code_sha256=sb['code'], data_sha256=sb['data']),
        sources=sources, edits=dict(schedule=edit(sb, schedule), enqueue=edit(ib, enqueue)),
        receipts={p.name: digest(snapshots[p]) for p in (ip, sp)},
        linux_c_loader=dict(binary_sha256=loader['binary'], source_sha256=loader['kernel_source'],
                            copied_code_sha256=digest(live[0]), runtime_data_sha256=digest(live_data),
                            scheduler_runtime_data_sha256=digest(mid_data)))
    return Reference(stock, ring, raw, (old_data, mid_data, live_data), proof)


def mount_id(fd):
    for line in Path(f'/proc/self/fdinfo/{fd}').read_bytes().splitlines():
        if line.startswith(b'mnt_id:'):
            return line.split()[1]
    raise Refused('missing kernel mount id')


def tmpfs_id(fd):
    mid = mount_id(fd)
    with open('/proc/self/mountinfo', 'rb') as mounts:
        for line in mounts:
            before, sep, after = line.partition(b' - ')
            if sep and before.split()[0] == mid:
                need(after.split()[0] == b'tmpfs', 'destination parent is not tmpfs')
                return mid
    raise Refused('destination mount not found')


def dir_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def destination(path):
    need(sys.platform == 'linux', 'Linux tmpfs is required')
    parts = os.fspath(path).split('/')
    need(parts[0] == '' and len(parts) >= 2 and
         all(p not in ('', '.', '..') for p in parts[1:]) and
         re.fullmatch(r'w1700k-rx-ingress-[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', parts[-1]),
         'use a canonical absolute path ending in w1700k-rx-ingress-NAME')
    fd = os.open('/', dir_flags())
    try:
        for name in [None, *parts[1:-1]]:
            if name is not None:
                next_fd = os.open(name, dir_flags(), dir_fd=fd)
                os.close(fd)
                fd = next_fd
            s = os.fstat(fd)
            need(s.st_uid in (0, os.geteuid()) and (not s.st_mode & 0o022 or s.st_mode & stat.S_ISVTX),
                 'untrusted or writable non-sticky ancestor')
        yield fd, parts[-1], tmpfs_id(fd)
    finally:
        os.close(fd)


@contextmanager
def private_dir(parent, name, mid):
    fd = os.open(name, dir_flags(), dir_fd=parent)
    try:
        s = os.fstat(fd)
        need(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700 and mount_id(fd) == mid,
             'directory must be private, owned by this uid, and on the pinned mount')
        yield fd
    finally:
        os.close(fd)


def fd_path(fd):
    # The subprocesses need a pathname, but /proc/self would name the child.
    return Path(f'/proc/{os.getpid()}/fd/{fd}')


@contextmanager
def workspace(parent, mid):
    name = Path(tempfile.mkdtemp(prefix='.w1700k-rx-work-', dir=fd_path(parent))).name
    try:
        with private_dir(parent, name, mid) as fd:
            yield fd
    finally:
        shutil.rmtree(name, dir_fd=parent)


def read_bundle(fd, mid):
    need(set(os.listdir(fd)) == set(NAMES), 'unexpected directory entries')
    files = {}
    for name, limit in zip(NAMES, LIMITS, strict=True):
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(handle, 'rb') as f:
            s = os.fstat(handle)
            need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and
                 s.st_uid == os.geteuid() and s.st_nlink == 1 and mount_id(handle) == mid and
                 0 < s.st_size <= limit, f'unsafe file or size: {name}')
            files[name] = f.read(limit + 1)
            need(len(files[name]) == s.st_size, f'file size changed: {name}')
    return files


def publish_once(src, old, dst, new):
    rename = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    need(rename is not None, 'libc renameat2 is required (no replacing fallback)')
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(src, os.fsencode(old), dst, os.fsencode(new), 1):  # RENAME_NOREPLACE
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), new)


def operate(command, repo, path):
    need(command in ('export', 'verify'), 'unknown command')
    mask = os.umask(0o077)
    try:
        with destination(path) as (parent, name, mid):
            if command == 'export':
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise Refused('export destination already exists')
            else:
                with private_dir(parent, name, mid) as fd:
                    submitted = read_bundle(fd, mid)
            with workspace(parent, mid) as work:
                scratch = fd_path(work) / 'replay'
                scratch.mkdir(mode=0o700)
                reference = replay(repo, scratch)
                if command == 'verify':
                    verify_content(submitted, reference)
                    return
                os.mkdir('bundle', mode=0o700, dir_fd=work)
                with private_dir(work, 'bundle', mid) as fd:
                    for filename, data in bundle(reference).items():
                        handle = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                         0o600, dir_fd=fd)
                        with os.fdopen(handle, 'wb') as f:
                            f.write(data)
                    verify_content(read_bundle(fd, mid), reference)
                    publish_once(work, 'bundle', parent, name)
    finally:
        os.umask(mask)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('command', choices=('export', 'verify'))
    cli.add_argument('directory', help='absolute w1700k-rx-ingress-NAME directory on tmpfs (fresh for export)')
    cli.add_argument('--repo', required=True, type=Path, help='trusted, locally prepared checkout')
    args = cli.parse_args()
    try:
        operate(args.command, args.repo, args.directory)
    except Exception as exc:
        print(f'rx-raw: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 1
    print(args.directory if args.command == 'export' else f'verified {args.directory} (experimental raw only)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
