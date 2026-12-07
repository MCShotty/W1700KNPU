"""Build the source-owned runtime primary and secondary RX ID pops (W34) on top of W32."""
import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
W32 = HERE.with_name("2026-12-07-npu-bootstrap-resources")
W31 = HERE.with_name("2026-12-05-npu-resource-wait")
sys.path.insert(0, str(W32))
sys.path.insert(0, str(W31))
import resource_pair as prev
from resource_pair import ROOT, BASE, cold, prior, need, sha, get, digest

FW = ROOT / "firmware/npu/runtime-pops"
CACHE = prev.CACHE.with_name("w1700k-runtime-pops-34")
PARENT = "41dc813113559a52fcc1bb2eeb6c54b1da4a408ae84332b3dbde1ba85aa9dabe"

PRI_HOOK_PC = 0x84004C16
SEC_HOOK_PC = 0x84004D9A
SEC_TX7_HOOK1_PC = 0x84004D80
SEC_TX7_HOOK2_PC = 0x84004D92
START, END = 0x8405E000, 0x8405E800

PRI_ORIG_BYTES = bytes.fromhex("732640f1")  # csrr a2, mhartid
SEC_ORIG_BYTES = bytes.fromhex("13871600")  # addi a4, a3, 1
SECTIONS = (".pop_pri_hook", ".pop_sec_hook", ".pop_routes", ".pop_text")
ORIG_FUNCS = {"w34_primary_hook", "w34_secondary_hook"}
CAND_FUNCS = ORIG_FUNCS | {"w34_secondary_route", "w34_primary_pop_c", "w34_secondary_pop_c"}


def link(td: Path, original: bool):
    td.mkdir()
    flags = [
        "clang", "--target=riscv32", "-march=rv32imac", "-mabi=ilp32", "-Os",
        "-ffreestanding", "-Wextra", "-Wall", "-Werror", "-fno-builtin",
        "-fno-stack-protector", "-fno-pic", "-mno-relax", "-msmall-data-limit=0",
    ]
    files = ["hooks.S"] if original else ["hooks.S", "pops.c"]
    with patch.object(prior, "FW", FW):
        for f in files:
            prior.sandbox(td, [*flags, *(["-DW34_REFERENCE"] if original else []), "-c", "/buffer/" + f, "-o", f + ".o"])
        link_extra = ["--gc-sections"] if original else []
        prior.sandbox(td, [
            *flags, "-nostdlib", "--ld-path=/linker/ld.lld",
            "-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/buffer/pops.ld",
            *([f"-Wl,{x}" for x in link_extra]),
            *[f + ".o" for f in files], "-o", "pops.elf",
        ])
    elf_path = td / "pops.elf"
    with elf_path.open("rb") as fp:
        e = ELFFile(fp)
        need((e.elfclass, e.little_endian, e["e_machine"], e["e_entry"]) == (32, True, "EM_RISCV", PRI_HOOK_PC),
             "Wrong W34 pops ELF")
        sections = {s.name: (s["sh_addr"], s.data()) for s in e.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]}
        want_secs = set(SECTIONS[:2] if original else SECTIONS)
        need(set(sections) == want_secs and all(s["sh_flags"] == 6 for s in e.iter_sections() if s.name in sections),
             f"Different allocated sections: {sorted(sections)}")
        symbols = {
            v.name: dict(pc=v["st_value"], bytes=v["st_size"])
            for v in e.get_section_by_name(".symtab").iter_symbols()
            if v["st_info"]["type"] == "STT_FUNC" and v["st_size"]
        }
        need(set(symbols) == (ORIG_FUNCS if original else CAND_FUNCS), f"Unexpected function set: {sorted(symbols)}")
    return sections, symbols, sha(elf_path)


def validate(parent, child, ref, sec, sy, manifest):
    raw, old = parent
    code, data = child
    jal = cold.image.jal
    need(digest(raw) == PARENT and len(raw) == len(code) and len(old) == len(data), "Wrong direct parent or geometry")
    need(not prior.reservations(manifest, START, END - START) and not any(raw[START - BASE : END - BASE]),
         "Occupied W34 code island")

    # Verify reference matches W32 bit-for-bit at both 4-byte hook sites
    need(ref[".pop_pri_hook"] == (PRI_HOOK_PC, PRI_ORIG_BYTES)
         and raw[PRI_HOOK_PC - BASE : PRI_HOOK_PC - BASE + 4] == PRI_ORIG_BYTES,
         "Original primary pop instruction mismatch")
    need(ref[".pop_sec_hook"] == (SEC_HOOK_PC, SEC_ORIG_BYTES)
         and raw[SEC_HOOK_PC - BASE : SEC_HOOK_PC - BASE + 4] == SEC_ORIG_BYTES,
         "Original secondary pop instruction mismatch")

    # Verify candidate hooks jump cleanly to freestanding C / route
    need(sec[".pop_pri_hook"] == (PRI_HOOK_PC, jal(PRI_HOOK_PC, sy["w34_primary_pop_c"]["pc"], 0)),
         "Wrong primary pop JAL")
    need(sec[".pop_sec_hook"] == (SEC_HOOK_PC, jal(SEC_HOOK_PC, sy["w34_secondary_route"]["pc"], 0)),
         "Wrong secondary pop route JAL")

    # Preserve BOTH TX7 hooks inside 0x84004d80 byte-for-byte!
    need(code[SEC_TX7_HOOK1_PC - BASE : SEC_TX7_HOOK1_PC - BASE + 6]
         == raw[SEC_TX7_HOOK1_PC - BASE : SEC_TX7_HOOK1_PC - BASE + 6],
         "Changed TX7 hook 1 in secondary pop")
    need(code[SEC_TX7_HOOK2_PC - BASE : SEC_TX7_HOOK2_PC - BASE + 8]
         == raw[SEC_TX7_HOOK2_PC - BASE : SEC_TX7_HOOK2_PC - BASE + 8],
         "Changed TX7 hook 2 or head load in secondary pop")

    routes_pc, routes_b = sec[".pop_routes"]
    text_pc, text_b = sec[".pop_text"]
    need(routes_pc == START and routes_pc + len(routes_b) <= text_pc and text_pc + len(text_b) <= END,
         "W34 island layout violation")

    # Verify exact diff spans in CODE
    end = 0
    for pc, v in sorted(sec.values()):
        i = pc - BASE
        need(end <= i and code[end:i] == raw[end:i] and code[i : i + len(v)] == v, "Unapproved CODE edit")
        end = i + len(v)
    need(code[end:] == raw[end:], "Different CODE tail")

    # Verify W32 island and W31 island remain untouched
    need(code[prev.START - BASE : prev.END - BASE] == raw[prev.START - BASE : prev.END - BASE], "Changed W32 island")
    need(code[prev.prev.START - BASE : prev.prev.END - BASE] == raw[prev.prev.START - BASE : prev.prev.END - BASE], "Changed W31 island")

    off = cold.image.DESCRIPTOR_OFFSET + 64
    need(old[:off] == data[:off] and old[off + 32 :] == data[off + 32 :]
         and old[off : off + 32].hex() == digest(raw) and data[off : off + 32].hex() == digest(code),
         "Unexpected raw DATA change")


def build(td: Path):
    d = td / "parent"
    d.mkdir()
    prod, _, parent, b = prev.build(d)
    need(b == get(W32 / "PAIR.json")["build"], "Previous W32 experiment changed")
    rs, rsy, relf = link(td / "orig", True)
    need((rs, rsy, relf) == link(td / "orig2", True), "Reference hooks not reproducible")
    sec, sy, elf = link(td / "one", False)
    need((sec, sy, elf) == link(td / "two", False), "Candidate pops not reproducible")

    raw, old = parent
    tmp = bytearray(raw)
    for pc, v in rs.values():
        need(prod[0][pc - BASE : pc - BASE + len(v)] == v, "Unexpected shipping pop hook bytes")
    for pc, v in sec.values():
        tmp[pc - BASE : pc - BASE + len(v)] = v
    code = bytes(tmp)
    prefix = old[: cold.image.DESCRIPTOR_OFFSET]
    data = prefix + cold.image.descriptor(code, prefix)
    mf = cold.parent.i["RAW"] / "manifest.json"
    m = get(mf)
    need(sha(mf) == b["manifest"], "Changed reservation map")

    validate(parent, (code, data), rs, sec, sy, m)

    controls = {
        "pri-hook": PRI_HOOK_PC,
        "sec-hook": SEC_HOOK_PC,
        "sec-tx7-hook1": SEC_TX7_HOOK1_PC,
        "sec-tx7-hook2": SEC_TX7_HOOK2_PC,
        "sec-route": START,
        "c-primary": sy["w34_primary_pop_c"]["pc"],
        "c-secondary": sy["w34_secondary_pop_c"]["pc"],
        "island-tail": END - 4,
        "W32-island": prev.START,
        "W31-island": prev.prev.START,
        "W25-put": 0x84004BAA,
        "W27-sec-put": 0x84004D22,
        "RX-order": 0x8405402C,
    }
    refusals = []
    for k, pc in controls.items():
        v = bytearray(code)
        v[pc - BASE] ^= 4
        v = bytes(v)
        try:
            validate(parent, (v, prefix + cold.image.descriptor(v, prefix)), rs, sec, sy, m)
        except ValueError:
            refusals.append(k)
        else:
            raise ValueError("Structural check accepted " + k)

    lock = (ROOT / "firmware/source-lock.json").read_bytes()
    try:
        cold.parent.checker.selected_pair(code, data, "mt7996-native-cold-v3", lock, lock, b["source_lock"])
    except ValueError as e:
        need(str(e) == "Selected raw CODE/DATA pin mismatch", "Wrong shipping decision")
    else:
        raise ValueError("Experimental W34 firmware was selected")

    rec = dict(
        parent=sha(W32 / "PAIR.json"),
        parent_code=digest(raw),
        parent_data=digest(old),
        code=digest(code),
        data=digest(data),
        elf=elf,
        reference_elf=relf,
        source={f.name: sha(f) for f in sorted(FW.iterdir()) if f.is_file()},
        source_lock=digest(lock),
        manifest=sha(mf),
        symbols=sy,
        sections={k: dict(pc=pc, bytes=len(v), sha256=digest(v)) for k, (pc, v) in sec.items()},
        reference_sections={k: dict(pc=pc, bytes=len(v), sha256=digest(v)) for k, (pc, v) in rs.items()},
        tx7_preserved_hooks={
            "secondary_hook1": dict(pc=SEC_TX7_HOOK1_PC, bytes=6, sha256=digest(code[SEC_TX7_HOOK1_PC - BASE : SEC_TX7_HOOK1_PC - BASE + 6])),
            "secondary_hook2": dict(pc=SEC_TX7_HOOK2_PC, bytes=4, sha256=digest(code[SEC_TX7_HOOK2_PC - BASE : SEC_TX7_HOOK2_PC - BASE + 4])),
        },
        redigested_refusals=refusals,
        different_code_bytes=sum(x != y for x, y in zip(raw, code, strict=True)),
    )
    return prod, parent, (code, data), rec


def views():
    out = {}
    r = get(HERE / "PAIR.json")["loader"]["rows"]
    for k, row in (("selected", r["parent"]),
                   ("parent", get(W32 / "PAIR.json")["loader"]["rows"]["candidate"]),
                   ("child", r["candidate"])):
        data = tuple((CACHE / k / f).read_bytes() for f in ("CODE", "DATA"))
        need(tuple(map(digest, data)) == (row["copied"], row["runtime_data"]), f"Loader output changed: {k}")
        out[k] = data
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as t:
        td = Path(t)
        ims, raw, r = prev.prev.prev.prev.prev.prev.pairs.publish(td, build, W32 / "PAIR.json")
        f = HERE / "PAIR.json"
        s = json.dumps(r, sort_keys=True, indent=2) + "\n"
        if a.write:
            f.write_text(s)
        else:
            need(f.read_text() == s, "Different checked W34 pair")
        if a.export:
            if CACHE.exists():
                shutil.rmtree(CACHE)
            CACHE.mkdir(mode=0o700, exist_ok=False)
            for side, im in zip(("selected", "parent", "child"), ims, strict=True):
                d = CACHE / side
                d.mkdir()
                for n, v in zip(("CODE", "DATA"), im, strict=True):
                    (d / n).write_bytes(v)
            for side, v in zip(("parent", "child"), raw, strict=True):
                (CACHE / (side + ".data")).write_bytes(v)
            for label, dname in (("stock", "orig"), ("pops", "one")):
                (CACHE / (label + ".elf")).write_bytes((td / dname / "pops.elf").read_bytes())
            views()
    print("W34 checked CODE:", r["build"]["code"], "changed bytes vs W32:", r["build"]["different_code_bytes"], flush=True)
