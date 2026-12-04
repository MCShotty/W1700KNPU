"""Build the ordinary ID pop into one experimental startup caller; leave the runtime service alone."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PARENT = HERE.with_name("2026-12-05-npu-rx-startup-integration")
sys.path.insert(0, str(PARENT))
import startup_pair as previous
from startup_pair import BASE, ROOT, cold, digest, get, need, sha

FW = ROOT / "firmware/npu/rx-buffers"
ROLE = PARENT / "workers/01-rx-id-allocator"
CACHE = Path("/run/user") / str(os.getuid()) / "w1700k-rx-buffers-22"
SITE, CALL, TARGET, ORIGINAL = 0x84055bf2, 0x84055c32, 0x84057000, 0x84004c16
REJECTED = 0x84056000
PARENT_SHA = "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e"


def sandbox(td, command):
    libs = ("/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/alternatives")
    args = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--proc", "/proc", "--dev", "/dev",
            "--tmpfs", "/tmp", *[a for lib in libs for a in ("--ro-bind", lib, lib)],
            "--ro-bind", ROOT / ".local/npu-barrier/lld/usr/lib/llvm-21/bin", "/linker",
            "--ro-bind", FW, "/buffer", "--ro-bind", previous.FW, "/startup", "--bind", td, "/out",
            "--chdir", "/out", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/tmp", *command]
    subprocess.run(args, check=True, timeout=75)


def link(td):
    td.mkdir()
    flags = ["clang", "--target=riscv32", "-march=rv32imac", "-mabi=ilp32", "-Os", "-Wall", "-Wextra", "-Werror",
             "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-fno-pic", "-mno-relax", "-msmall-data-limit=0"]
    for src, obj in (("id_pop.c", "pop.o"), ("target.S", "target.o")):
        sandbox(td, [*flags, "-I/startup", "-c", "/buffer/" + src, "-o", obj])
    sandbox(td, [*flags, "-nostdlib", "--ld-path=/linker/ld.lld", "-Wl,--no-relax,--build-id=none,-T,/buffer/buffers.ld",
                 "target.o", "pop.o", "-o", "buffers.elf"])
    file = td / "buffers.elf"
    with file.open("rb") as fd:
        e = ELFFile(fd)
        need((e.elfclass, e.little_endian, e["e_machine"], e["e_entry"]) == (32, True, "EM_RISCV", TARGET), "Wrong overlay ELF")
        secs = {s.name: s for s in e.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]}
        need(set(secs) == {".pop_target", ".id_pop"} and all(s["sh_flags"] == 6 for s in secs.values()), "Unexpected allocatable section")
        tab = e.get_section_by_name(".symtab")
        for name, span, at in (("w22_startup_pop_target", ".pop_target", SITE), ("w19_rx_id_pop_4c16", ".id_pop", TARGET)):
            sym, = tab.get_symbol_by_name(name)
            need(sym["st_value"] == at == secs[span]["sh_addr"] and sym["st_size"] == secs[span]["sh_size"], "Symbol extent changed")
        target, body = secs[".pop_target"].data(), secs[".id_pop"].data()
        need(target == struct.pack("<I", TARGET | 25 << 7 | 0x37) and 0 < len(body) <= 256, "Wrong startup target instruction or helper extent")
        return target, body, sha(file)


def reservations(m, at, n):
    return [s for s in [*m["sections"], *m["memory_layout"]["occupied"]] if at < s["end"] and s["start"] < at + n]


def validate(parent, child, old_data, new_data, target, body, manifest):
    i, j = SITE - BASE, TARGET - BASE
    need(digest(parent) == PARENT_SHA, "Unexpected W20 CODE")
    need(0 < len(body) <= 256 and len(target) == 4 and len(parent) == len(child) and len(old_data) == len(new_data), "Wrong extent")
    need(not reservations(manifest, TARGET, 4096) and parent[j:j+4096] == bytes(4096), "Page is not free")
    need(parent[0x55b7e:0x55b86] == bytes.fromhex("3759008413070920") and
         parent[i:i+4] == bytes.fromhex("930c69c1") and parent[CALL-BASE:CALL-BASE+2] == bytes.fromhex("829c"),
         "Unexpected W20 lookup base, s9 source or true call")
    need(target == struct.pack("<I", TARGET | 25 << 7 | 0x37) and child[i:i+4] == target and child[j:j+len(body)] == body, "Wrong linked bytes")
    need(parent[:i] == child[:i] and parent[i+4:j] == child[i+4:j] and parent[j+len(body):] == child[j+len(body):],
         "Another CODE interval changed")
    d = cold.image.DESCRIPTOR_OFFSET + 64
    need(old_data[:d] == new_data[:d] and old_data[d+32:] == new_data[d+32:] and
         old_data[d:d+32].hex() == digest(parent) and new_data[d:d+32].hex() == digest(child), "Non-digest DATA delta")


def build(td):
    original = get(PARENT / "WORKERS.json")["workers"][ROLE.name]["integrated"]
    for dst, src in (("id_pop.c", "routine.c"), ("id_pop.h", "routine.h"), ("rx_id_pop_arch.h", "rx_id_pop_arch.h")):
        content = (ROLE / src).read_bytes()
        need(digest(content) == original[src] and (FW / dst).read_bytes() == content.replace(b'#include "routine.h"', b'#include "id_pop.h"'),
             "Source differs from qualified proposal")
    prior = td / "parent"
    prior.mkdir()
    prod, _, parent, pm = previous.build(prior)
    need(pm == get(PARENT / "PAIR.json")["build"], "Parent rebuild differs")
    target, body, elf = link(td / "one")
    need((target, body, elf) == link(td / "two"), "Overlay does not rebuild identically")
    raw, old = parent
    m = get(cold.parent.i["RAW"] / "manifest.json")
    occupied = reservations(m, REJECTED, 256)
    need(occupied and any(s["component"] == "headers" for s in occupied) and any(raw[REJECTED-BASE:REJECTED-BASE+256]), "Missing rejected header overlap")
    x = bytearray(raw)
    x[SITE-BASE:SITE-BASE+4] = target
    x[TARGET-BASE:TARGET-BASE+len(body)] = body
    code = bytes(x)
    prefix = old[:cold.image.DESCRIPTOR_OFFSET]
    data = prefix + cold.image.descriptor(code, prefix)
    validate(raw, code, old, data, target, body, m)
    refused = []
    for name, at in (("lookup", 0x84055b82), ("original-pop", ORIGINAL), ("runtime-caller", 0x84009da4),
                     ("gate", 0x8400e37a), ("header-component", REJECTED), ("target", SITE), ("unchanged-jalr", CALL),
                     ("new-body", TARGET), ("after-body", TARGET + len(body)), ("checked-allocator", 0x84005200)):
        changed = bytearray(code)
        changed[at-BASE] ^= 0x10
        changed = bytes(changed)
        try:
            validate(raw, changed, old, prefix + cold.image.descriptor(changed, prefix), target, body, m)
        except ValueError:
            refused.append(name)
        else:
            raise ValueError("Accepted out-of-contract change: " + name)
    lock = (ROOT / "firmware/source-lock.json").read_bytes()
    try:
        cold.parent.checker.selected_pair(code, data, "mt7996-native-cold-v3", lock, lock, pm["production_lock"])
    except ValueError as exc:
        need(str(exc) == "Selected raw CODE/DATA pin mismatch", "Unexpected production selector result")
    else:
        raise ValueError("Production selector accepted experimental pair")
    record = dict(parent_receipt=sha(PARENT / "PAIR.json"), parent_code=digest(raw), parent_data=digest(old), source_lock=digest(lock),
                  code=digest(code), data=digest(data), elf=elf, original=ORIGINAL, site=SITE, call=CALL, return_pc=CALL+2,
                  target=TARGET, bytes=len(body), body_sha256=digest(body), route_sha256=digest(target),
                  rejected_header_page=dict(at=REJECTED, component="headers", end=max(s["end"] for s in occupied)),
                  source={p.name: sha(p) for p in FW.iterdir() if p.is_file()}, redigested_refusals=refused)
    return prod, parent, (code, data), record


def publish(td):
    prod, parent, child, info = build(td)
    left, right = td / "old-loader", td / "new-loader"
    left.mkdir()
    right.mkdir()
    s1, old, old_receipt = cold.parent.publication(left, prod, parent)
    s2, new, loader = cold.parent.publication(right, prod, child)
    need(s1 == s2 and old_receipt == get(PARENT / "PAIR.json")["loader"], "Parent loader changed")
    binary = cold.parent.BASE / "publication/gate-loader/test"
    mixed = {}
    for name, (code, data) in {"w20-code-new-data": (parent[0], child[1]), "new-code-w20-data": (child[0], parent[1])}.items():
        sub = td / name
        sub.mkdir()
        (sub / "CODE").write_bytes(code)
        (sub / "DATA").write_bytes(data)
        r = subprocess.run([binary, sub/"CODE", sub/"DATA", sub, name, "-22"], capture_output=True, text=True, check=True, timeout=60)
        row = json.loads(r.stdout)
        need(row["result"] == -22 and not any(row[k] for k in ("copies", "io_reads", "io_writes", "published", "exposed", "module_pins", "random_calls"))
             and (sub/"CODE-copied.bin").read_bytes() == b"\xa5"*len(code) and (sub/"DATA-published.bin").read_bytes() == b"\xa5"*len(data),
             "Mixed pair modified destination")
        mixed[name] = row
    return (s2, old, new), dict(build=info, loader=loader, mixed=mixed, experimental=True, hardware=False, production_selected=False)


def views(cache=CACHE):
    r = get(HERE/"PAIR.json")
    parent = get(PARENT/"PAIR.json")["loader"]["rows"]["candidate"]
    out = {}
    for name, row in (("selected", r["loader"]["rows"]["parent"]), ("parent", parent), ("child", r["loader"]["rows"]["candidate"])):
        vals = tuple((cache/name/f).read_bytes() for f in ("CODE", "DATA"))
        need(tuple(map(digest, vals)) == (row["copied"], row["runtime_data"]), "Not the loader-published " + name)
        out[name] = vals
    return out


def raw_proof():
    """Recreate exact raw DATA independently of the loader's initialized memory view."""
    out=CACHE.with_name("w1700k-rx-buffer-raw-22")
    expected=get(HERE/"PAIR.json")["build"]
    if not out.exists():
        with TemporaryDirectory(dir="/dev/shm") as t:
            _,old,new,b=build(Path(t))
            need(b==expected,"Different raw artifact rebuild")
            out.mkdir(mode=0o700,exist_ok=False)
            for name,value in (("parent.data",old[1]),("child.data",new[1])):
                with (out/name).open("xb") as fd:fd.write(value)
    need(sha(out/"parent.data")==expected["parent_data"] and sha(out/"child.data")==expected["data"],"Wrong raw DATA evidence")
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    p.add_argument("--export", type=Path, metavar="NEW_PRIVATE_DIRECTORY")
    a = p.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as t:
        root = Path(t)
        images, receipt = publish(root)
        text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        if a.write:
            (HERE/"PAIR.json").write_text(text)
        else:
            need((HERE/"PAIR.json").read_bytes() == text.encode(), "Historical pair differs")
        if a.export:
            a.export.mkdir(mode=0o700, exist_ok=False)
            for name, pair in zip(("selected", "parent", "child"), images, strict=True):
                dest = a.export/name
                dest.mkdir()
                for f, data in zip(("CODE", "DATA"), pair, strict=True):
                    (dest/f).write_bytes(data)
            (a.export/"buffers.elf").write_bytes((root/"one/buffers.elf").read_bytes())
            views(a.export)
    print("Checked experimental ID-pop pair:", receipt["build"]["bytes"], "linked bytes;", receipt["build"]["code"])
