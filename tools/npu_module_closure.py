"""Resolve the W1700K raw kmod dependency closure against actual ARM64 exports."""
import hashlib
import io
from pathlib import Path, PurePosixPath
import re
import subprocess

from elftools.elf.elffile import ELFFile
from npu_replay_proof import digest, path_under, require


def modname(text):
    require(re.fullmatch(r'[A-Za-z0-9_-]+', text), 'Invalid module name: ' + text)
    return text.replace('-', '_')


def module_index(groups):
    index = {}
    for group, root in groups:
        for line in path_under(root, 'modules.order').read_text().splitlines():
            p = PurePosixPath(line)
            require(line == p.as_posix() and not p.is_absolute() and '..' not in p.parts and
                    p.suffix in ('.o', '.ko'), 'Invalid modules.order path: ' + line)
            name = modname(p.stem)
            require(name != 'vmlinux' and name not in index, 'Duplicate module identity: ' + name)
            index[name] = (group, root, str(p.with_suffix('.ko')))
    return index


def read_symvers(tables):
    exports = {}
    for table in tables:
        for line in table.read_text().splitlines():
            fields = line.split('\t')
            require(len(fields) == 5 and re.fullmatch(r'0x[0-9A-Fa-f]{8}', fields[0]) and
                    fields[3].startswith('EXPORT_SYMBOL') and fields[1] and fields[1] not in exports,
                    'Invalid or duplicate Module.symvers export')
            exports[fields[1]] = (modname(PurePosixPath(fields[2]).name), fields[4])
    return exports


def image_exports(path):
    with path.open('rb') as f:
        elf = ELFFile(f)
        require(elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] in ('ET_EXEC', 'ET_DYN') and
                elf.elfclass == 64 and elf.little_endian, 'Expected the linked AArch64 vmlinux')
    lines = subprocess.check_output(['nm', '--defined-only', '--format=posix', path], text=True).splitlines()
    result = {line.split()[0].removeprefix('__ksymtab_') for line in lines if line.startswith('__ksymtab_')
              and not line.startswith('__ksymtab_strings ')}
    require(result, 'No kernel export definitions in vmlinux')
    return result


def read_module(path):
    raw = path.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    require(elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] == 'ET_REL' and
            elf.elfclass == 64 and elf.little_endian, 'Not an ARM64 module: ' + path.name)
    info = elf.get_section_by_name('.modinfo')
    syms = elf.get_section_by_name('.symtab')
    require(info is not None and syms is not None, 'Missing module metadata or symbols')
    fields = [p.decode().split('=', 1) for p in info.data().split(b'\0') if p]
    require(all(len(p) == 2 for p in fields), 'Malformed .modinfo')

    def single(k):
        values = [v for key, v in fields if key == k]
        require(len(values) == 1, 'Expected one .modinfo ' + k)
        return values[0]

    deps = single('depends')
    depends = [modname(n) for n in deps.split(',')] if deps else []
    require(len(depends) == len(set(depends)), 'Duplicate declared dependency')
    defined, undefined = set(), set()
    for symbol in syms.iter_symbols():
        if not symbol.name:
            continue
        if symbol['st_shndx'] == 'SHN_UNDEF':
            undefined.add(symbol.name)
        elif symbol.name.startswith('__ksymtab_') and symbol.name != '__ksymtab_strings':
            defined.add(symbol.name.removeprefix('__ksymtab_'))
    return dict(name=modname(single('name')), vermagic=single('vermagic'), depends=set(depends),
                namespaces={v for k, v in fields if k == 'import_ns'}, exports=defined, imports=undefined,
                sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))


def resolve(roots, owners, core, load, magic):
    nodes, active, done, result = {}, set(), set(), {}

    def node(n):
        if n not in nodes:
            row = load(n)
            require(row['name'] == n and row['vermagic'] == magic, 'Module identity or vermagic differs: ' + n)
            require(all(sym in owners and owners[sym][0] == n for sym in row['exports']),
                    'Module exports disagree with the table owner: ' + n)
            nodes[n] = row
        return nodes[n]

    def visit(n):
        if n in done:
            return
        require(n not in active, 'Cyclic module dependency: ' + n)
        active.add(n)
        row = node(n)
        used = {}
        for sym in sorted(row['imports']):
            require(sym in owners, f'{n}: unresolved import {sym}')
            owner, namespace = owners[sym]
            require(owner != n and (not namespace or namespace in row['namespaces']),
                    f'{n}: invalid owner or unimported namespace for {sym}')
            require(sym in (core if owner == 'vmlinux' else node(owner)['exports']),
                    f'{n}: {owner} does not actually export {sym}')
            used.setdefault(owner, []).append(sym)
        deps = set(used) - {'vmlinux'}
        require(deps == row['depends'], f'{n}: ELF imports and declared dependencies disagree')
        for target in sorted(deps):
            visit(target)
        result[n] = dict(sha256=row['sha256'], bytes=row['bytes'], depends=sorted(deps),
                         imported_from={k:len(v) for k,v in sorted(used.items())}, imports=len(row['imports']),
                         exports=len(row['exports']))
        active.remove(n)
        done.add(n)

    selected = sorted(modname(n) for n in roots)
    require(selected and len(selected) == len(set(selected)), 'Invalid module root set')
    for n in selected:
        visit(n)
    return dict(roots=selected, load_order=list(result), modules=result, vermagic=magic)


def inspect(obj, work, roots, release):
    groups = [('kernel', obj), ('backports', work / 'backports'), ('mt76', work / 'mt76')]
    index = module_index(groups)
    tables = [path_under(root, 'Module.symvers') for _, root in groups]
    require('# CONFIG_MODVERSIONS is not set' in path_under(obj, '.config').read_text().splitlines(),
            'Versioned kernels need an additional CRC check')
    def load(name):
        require(name in index, 'Missing loadable provider in modules.order: ' + name)
        _, root, rel = index[name]
        return read_module(path_under(root, rel))

    image = path_under(obj, 'vmlinux')
    result = resolve(roots, read_symvers(tables), image_exports(image), load, release + ' SMP mod_unload aarch64')
    for name, row in result['modules'].items():
        group, _, rel = index[name]
        row.update(group=group, path=rel)
    result.update(vmlinux_sha256=digest(image), symvers_sha256=[digest(t) for t in tables], modversions=False)
    return result
