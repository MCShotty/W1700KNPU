"""Build the source-owned bootstrap resource setters (txcheck, pkt, txpkt, ba) on top of W31."""
import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
W31 = HERE.with_name("2026-12-05-npu-resource-wait")
sys.path.insert(0, str(W31))
import wait_pair as prev
from wait_pair import ROOT, BASE, cold, prior, need, sha, get, digest

W30 = prev.W30
W29 = prev.W29
W28 = prev.W28
FW = ROOT / "firmware/npu/bootstrap-resources"
CACHE = prev.CACHE.with_name("w1700k-bootstrap-resources-32")
PARENT = "49403bd9b23398b805f1df16989d86c2c2c69cbeb954b12dd0c7bfd953decb26"

PKT_PC, PKT_LEN = 0x8400DBBE, 80
BA_PC, BA_LEN = 0x8400DC0E, 80
TXPKT_PC, TXPKT_LEN = 0x8400E2BC, 82
TXCHECK_PC, TXCHECK_LEN = 0x8400E30E, 34
START, END = 0x8405D800, 0x8405E000

SETTER_SPECS = {
    ".rs_pkt": (PKT_PC, PKT_LEN, 0x8400DBD2, "w32_pkt_route"),
    ".rs_ba": (BA_PC, BA_LEN, 0x8400DC22, "w32_ba_route"),
    ".rs_txpkt": (TXPKT_PC, TXPKT_LEN, 0x8400E2D0, "w32_txpkt_route"),
    ".rs_txcheck": (TXCHECK_PC, TXCHECK_LEN, 0x8400E320, "w32_txcheck_route"),
}
TXPKT_OOB_STORE_PC = 0x8400E304
SECTIONS = (".rs_pkt", ".rs_ba", ".rs_txpkt", ".rs_txcheck", ".rs_routes", ".rs_text")
ORIG_FUNCS = {"w32_pkt", "w32_ba", "w32_txpkt", "w32_txcheck"}
CAND_FUNCS = ORIG_FUNCS | {
    "w32_txcheck_route", "w32_pkt_route", "w32_ba_route", "w32_txpkt_route", "w32_txpkt_oob_route",
    "w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba",
}


def link(td: Path, original: bool):
    td.mkdir()
    flags = [
        "clang", "--target=riscv32", "-march=rv32imac", "-mabi=ilp32", "-Os",
        "-ffreestanding", "-Wextra", "-Wall", "-Werror", "-fno-builtin",
        "-fno-stack-protector", "-fno-pic", "-mno-relax", "-msmall-data-limit=0",
    ]
    files = ["setters.S"] if original else ["setters.S", "routes.S", "resources.c"]
    with patch.object(prior, "FW", FW):
        for f in files:
            prior.sandbox(td, [*flags, *(["-DW32_REFERENCE"] if original else []), "-c", "/buffer/" + f, "-o", f + ".o"])
        prior.sandbox(td, [
            *flags, "-nostdlib", "--ld-path=/linker/ld.lld",
            "-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/buffer/resources.ld",
            *[f + ".o" for f in files], "-o", "resources.elf",
        ])
    elf_path = td / "resources.elf"
    with elf_path.open("rb") as fp:
        e = ELFFile(fp)
        need((e.elfclass, e.little_endian, e["e_machine"], e["e_entry"]) == (32, True, "EM_RISCV", TXCHECK_PC),
             "Wrong W32 resources ELF")
        sections = {s.name: (s["sh_addr"], s.data()) for s in e.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]}
        want_secs = set(SECTIONS[:4] if original else SECTIONS)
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
         "Occupied W32 code island")

    # Reference assembly must match W31 parent bit-for-bit across all 4 setters (276 bytes)
    for sname, (pc, length, store_pc, route_sym) in SETTER_SPECS.items():
        r_pc, r_bytes = ref[sname]
        c_pc, c_bytes = sec[sname]
        need(r_pc == pc and c_pc == pc and len(r_bytes) == length and len(c_bytes) == length,
             f"Wrong setter extent: {sname}")
        need(raw[pc - BASE : pc - BASE + length] == r_bytes, f"Reference mismatch against W31 parent: {sname}")
        # Only the 4-byte store site(s) change inside each setter
        allowed = set(range(store_pc - pc, store_pc - pc + 4))
        if sname == ".rs_txpkt":
            allowed |= set(range(TXPKT_OOB_STORE_PC - pc, TXPKT_OOB_STORE_PC - pc + 4))
        for i in range(length):
            if i not in allowed:
                need(c_bytes[i] == r_bytes[i], f"Unexpected byte change inside {sname} +{hex(i)}")
        need(c_bytes[store_pc - pc : store_pc - pc + 4] == jal(store_pc, sy[route_sym]["pc"], 0),
             f"Wrong route JAL in {sname}")
        if sname == ".rs_txpkt":
            oob_off = TXPKT_OOB_STORE_PC - pc
            need(c_bytes[oob_off : oob_off + 4] == jal(TXPKT_OOB_STORE_PC, sy["w32_txpkt_oob_route"]["pc"], 0),
                 "Wrong OOB route JAL in .rs_txpkt")

    # Island sections must reside strictly inside [START, END)
    routes_pc, routes_bytes = sec[".rs_routes"]
    text_pc, text_bytes = sec[".rs_text"]
    need(routes_pc == START and routes_pc + len(routes_bytes) <= text_pc and text_pc + len(text_bytes) <= END,
         "W32 island layout violation")

    # Verify exact diff spans in CODE
    end = 0
    for pc, v in sorted(sec.values()):
        i = pc - BASE
        need(end <= i and code[end:i] == raw[end:i] and code[i : i + len(v)] == v, "Unapproved CODE edit")
        end = i + len(v)
    need(code[end:] == raw[end:], "Different CODE tail")

    # Verify W31 island and earlier sections remain untouched
    need(code[prev.START - BASE : prev.END - BASE] == raw[prev.START - BASE : prev.END - BASE], "Changed W31 island")
    need(code[prev.FIRST - BASE : prev.FIRST - BASE + 4] == raw[prev.FIRST - BASE : prev.FIRST - BASE + 4], "Changed W31 first")
    need(code[prev.RETRY - BASE : prev.RETRY - BASE + 4] == raw[prev.RETRY - BASE : prev.RETRY - BASE + 4], "Changed W31 retry")

    off = cold.image.DESCRIPTOR_OFFSET + 64
    need(old[:off] == data[:off] and old[off + 32 :] == data[off + 32 :]
         and old[off : off + 32].hex() == digest(raw) and data[off : off + 32].hex() == digest(code),
         "Unexpected raw DATA change")


def build(td: Path):
    d = td / "parent"
    d.mkdir()
    prod, _, parent, b = prev.build(d)
    need(b == get(W31 / "PAIR.json")["build"], "Previous W31 experiment changed")
    rs, rsy, relf = link(td / "orig", True)
    need((rs, rsy, relf) == link(td / "orig2", True), "Reference setters not reproducible")
    sec, sy, elf = link(td / "one", False)
    need((sec, sy, elf) == link(td / "two", False), "Candidate setters not reproducible")

    raw, old = parent
    tmp = bytearray(raw)
    for pc, v in rs.values():
        need(prod[0][pc - BASE : pc - BASE + len(v)] == v, "Unexpected shipping setter bytes")
    for pc, v in sec.values():
        tmp[pc - BASE : pc - BASE + len(v)] = v
    code = bytes(tmp)
    prefix = old[: cold.image.DESCRIPTOR_OFFSET]
    data = prefix + cold.image.descriptor(code, prefix)
    mf = cold.parent.i["RAW"] / "manifest.json"
    m = get(mf)
    need(sha(mf) == b["manifest"], "Changed reservation map")

    validate(parent, (code, data), rs, sec, sy, m)

    # Structural redigested refusal controls
    controls = {
        "pkt-store": 0x8400DBD2,
        "ba-store": 0x8400DC22,
        "txpkt-store": 0x8400E2D0,
        "txpkt-oob-store": 0x8400E304,
        "txcheck-store": 0x8400E320,
        "txcheck-route": START,
        "c-store-txcheck": sy["w32_store_txcheck"]["pc"],
        "c-store-pkt": sy["w32_store_pkt"]["pc"],
        "c-store-txpkt": sy["w32_store_txpkt"]["pc"],
        "c-store-ba": sy["w32_store_ba"]["pc"],
        "island-tail": END - 4,
        "W31-first": prev.FIRST,
        "W31-island": prev.START,
        "W30-force": 0x8400DAD4,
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
        raise ValueError("Experimental W32 firmware was selected")

    rec = dict(
        parent=sha(W31 / "PAIR.json"),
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
        redigested_refusals=refusals,
        different_code_bytes=sum(x != y for x, y in zip(raw, code, strict=True)),
    )
    return prod, parent, (code, data), rec


def views():
    out = {}
    r = get(HERE / "PAIR.json")["loader"]["rows"]
    for k, row in (("selected", r["parent"]),
                   ("parent", get(W31 / "PAIR.json")["loader"]["rows"]["candidate"]),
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
        ims, raw, r = prev.prev.prev.prev.prev.pairs.publish(td, build, W31 / "PAIR.json")
        f = HERE / "PAIR.json"
        s = json.dumps(r, sort_keys=True, indent=2) + "\n"
        if a.write:
            f.write_text(s)
        else:
            need(f.read_text() == s, "Different checked W32 pair")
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
            for label, dname in (("stock", "orig"), ("resources", "one")):
                (CACHE / (label + ".elf")).write_bytes((td / dname / "resources.elf").read_bytes())
            views()
    print("W32 checked CODE:", r["build"]["code"], "changed bytes vs W31:", r["build"]["different_code_bytes"], flush=True)
