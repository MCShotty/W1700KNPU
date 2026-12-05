"""Read-only W25/W26 CODE, linked ELF and receipt adapter for the incoming join."""
from __future__ import annotations

from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from typing import Mapping

from w26_routes import (BASE, CodeImage, EvidenceError, iter_instructions,
                        iter_transfers, join_routes, read_offline)

# pool_pair.LOOPS (s8:18-21), routes.S and pool.ld (s19/s20).
LOOPS = {
    "reset": (0x84004e42, 0x84004e4e, "2310f700", 0x4000),
    "small": (0x84004ed2, 0x84004ede, "2310f500", 0x4000),
    "regular": (0x84004ef6, 0x84004f02, "2310f500", 0x7000),
    "zero": (0x84004f1e, 0x84004f28, "23900700", 0x7000),
}
WINDOW = (0x84059000, 0x84059800)
COLD_LOOPS = ("small", "regular", "zero")
FIXTURE_LINK = 0x46510008  # CALLER+8 in s10; actual recorded value in s13:8-48.
BOOT_SCOPE = "two-loader-resets/normal-cold/pre-use-pool-initialization"


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise EvidenceError(message)


def _sha(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def actual_inputs(environ: Mapping[str, str] | None = None) -> dict[str, bytes]:
    """Load named local artifacts as immutable kwargs for join_actual; no producer imports."""
    env = os.environ if environ is None else environ

    def required(name: str) -> Path:
        value = env.get(name)
        _need(bool(value), f"set {name} to an existing offline artifact path")
        return Path(value)

    here = (Path(env["W26_HERE"]) if env.get("W26_HERE") else
            required("W26_ROOT") / "research/checkpoints/2026-12-05-npu-pool-init")
    w25 = (Path(env["W25_HERE"]) if env.get("W25_HERE") else
           here.with_name("2026-12-05-npu-id-return"))
    paths = dict(parent_code=required("W26_PARENT_CODE"), child_code=required("W26_CHILD_CODE"),
                 elf=required("W26_ELF"), pair=here / "PAIR.json", boot=here / "BOOT.json",
                 reset=here / "RESET.json", parent_pair=w25 / "PAIR.json", parent_boot=w25 / "BOOT.json")
    out = {}
    for key, path in paths.items():
        try:
            out[key] = read_offline(path, (128 if key.endswith("_code") else 8) << 20)
        except OSError as exc:
            raise EvidenceError(f"cannot read local {key} artifact {path}: {exc}") from exc
    return out


_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_SHDR = struct.Struct("<10I")
_SYM = struct.Struct("<IIIBBH")


def _bounded(raw: bytes, off: int, size: int) -> bytes:
    _need(0 <= off <= off + size <= len(raw), "ELF slice exceeds file bounds")
    return raw[off:off + size]


def _name(table: bytes, off: int) -> str:
    end = table.find(b"\0", off)
    _need(0 <= off <= end < len(table), "invalid ELF string offset or terminator")
    return table[off:end].decode("ascii")


def _body(label: str) -> str:
    return "w26_zero_fill" if label == "zero" else "w26_index_fill"


def _elf_parts(elf: bytes) -> tuple[dict, dict]:
    """Read just section/symbol records for the linked little-endian RV32 W26 ELF."""
    ident, kind, machine, vers, entry, _, shoff, _, ehsize, _, _, shsize, n, names_i = (
        _EHDR.unpack(_bounded(elf, 0, _EHDR.size)))
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, vers, entry) ==
          (2, 243, 1, LOOPS["small"][0]) and (ehsize, shsize) == (_EHDR.size, _SHDR.size)
          and shoff >= ehsize and 0 < names_i < n < 0xff00, "not a supported linked W26 ELF32/RISC-V")
    headers = list(_SHDR.iter_unpack(_bounded(elf, shoff, n * shsize)))

    def payload(h: tuple) -> bytes:
        return _bounded(elf, h[4], h[5])

    def strings(i: int) -> bytes:
        _need(0 < i < n and headers[i][1] == 3, "expected ELF string table")
        return payload(headers[i])

    names = strings(names_i)
    labels = [_name(names, h[0]) for h in headers]
    _need(len(set(labels)) == n, "duplicate ELF section name")
    hook_sections = {f"w26_{k}_hook": f".hook_{k}" for k in LOOPS}
    owners = {**hook_sections, **{f"w26_{k}_route": ".pool_routes" for k in LOOPS},
              "w26_index_fill": ".pool_text", "w26_zero_fill": ".pool_text"}
    alloc = {name: h for name, h in zip(labels, headers) if h[2] & 2 and h[5]}
    _need(set(alloc) == set(owners.values()) and all(h[1:3] == (1, 6) for h in alloc.values()),
          "unexpected allocated ELF sections")
    sections = {name: (h[3], payload(h)) for name, h in alloc.items()}
    _need(".symtab" in labels, "ELF is missing .symtab")
    symtab = headers[labels.index(".symtab")]
    _need(symtab[1] == 2 and symtab[9] == _SYM.size and symtab[5] % _SYM.size == 0,
          "invalid ELF symbol table")
    strtab = strings(symtab[6])
    symbols, spans = {}, []
    for off, at, size, info, _, owner in _SYM.iter_unpack(payload(symtab)):
        name = _name(strtab, off)
        if name in owners:
            section = owners[name]
            start, data = sections[section]
            _need(name not in symbols and owner < n and labels[owner] == section and info & 15 == 2
                  and start <= at < at + size <= start + len(data) and (at | size) & 1 == 0,
                  f"unbounded or duplicate ELF function: {name}")
            symbols[name] = dict(pc=at, bytes=size)
            spans.append((at, at + size))
    spans.sort()
    _need(set(symbols) == set(owners) and all(a[1] <= b[0] for a, b in zip(spans, spans[1:])),
          "missing or overlapping linked functions")
    return sections, symbols


def _bindings(parent: CodeImage, child: CodeImage, elf: bytes, build: dict, native: dict) -> tuple[dict, dict]:
    sections, symbols = _elf_parts(elf)
    _need(build["sections"] == {k: dict(pc=at, bytes=len(buf), sha256=_sha(buf))
                               for k, (at, buf) in sections.items()}, "ELF sections differ from PAIR")
    _need(build["symbols"] == {k: v for k, v in symbols.items() if not k.endswith("_hook")},
          "ELF symbols differ from PAIR")
    _need(build["loops"] == {k: dict(site=at, join=resume, old_word=old, halfwords=count)
                             for k, (at, resume, old, count) in LOOPS.items()}, "wrong PAIR loop sites")
    lo, hi = WINDOW
    route_base, route_bytes = sections[".pool_routes"]
    text_base, text_bytes = sections[".pool_text"]
    _need(route_base == lo and lo + len(route_bytes) <= text_base < text_base + len(text_bytes) <= hi
          and parent.span(lo, hi) == bytes(hi - lo), "linked sections do not fit the unused parent window")

    end, differences = 0, 0
    _need(len(parent.data) == len(child.data), "CODE snapshots differ in length")
    for at, blob in sorted(sections.values()):
        off = at - BASE
        _need(end <= off and parent.data[end:off] == child.data[end:off]
              and child.span(at, at + len(blob)) == blob, "CODE differs outside sections or from ELF")
        old = parent.span(at, at + len(blob))
        differences += sum(a != b for a, b in zip(old, blob))
        end = off + len(blob)
    _need(parent.data[end:] == child.data[end:] and differences == build["different_code_bytes"],
          "wrong CODE diff or trailing bytes")

    def boundaries(image: CodeImage, side: str) -> dict:
        return {pc: width for r in native[side]["ranges"]
                for pc, width, _ in iter_instructions(image, r["start"], r["end"])}

    old_width, new_width = boundaries(parent, "parent"), boundaries(child, "child")
    hooks, stores = {}, {}
    for label, (at, resume, old, count) in LOOPS.items():
        section = f".hook_{label}"
        hook = f"w26_{label}_hook"
        route = f"w26_{label}_route"
        c_name = _body(label)
        _need(old_width.get(at) == new_width.get(at) == 4 and resume in old_width and resume in new_width
              and parent.span(at, at + 4).hex() == old and sections[section][0] == at
              and len(sections[section][1]) == 4 and symbols[hook] == dict(pc=at, bytes=4),
              f"wrong native store, instruction boundary, or ELF hook for {label}")
        start, size = symbols[route]["pc"], symbols[route]["bytes"]
        c_pc, c_size = symbols[c_name]["pc"], symbols[c_name]["bytes"]
        dispatch = list(iter_transfers(child, at, at + 4))
        edges = list(iter_transfers(child, start, start + size))
        _need(len(dispatch) == 1 and len(edges) == 2, f"unexpected hook/route transfers for {label}")
        jump, = dispatch
        call, rejoin = edges
        _need([(e.mnemonic, e.width, e.rd, e.target) for e in (jump, call, rejoin)] ==
              [("jal", 4, 0, start), ("jal", 4, 1, c_pc), ("jal", 4, 0, resume)]
              and rejoin.pc + 4 == start + size, f"wrong dispatch, C link, or no-link rejoin for {label}")
        if c_name not in stores:
            stores[c_name] = {pc for pc, width, w in iter_instructions(child, c_pc, c_pc + c_size)
                              if width == 4 and w & 0x707f == 0x1023}
        hooks[label] = dict(elf_section=section, parent_sh_bytes_le=old, halfwords=count, route_symbol=route,
                            route_span=[start, start + size], c_symbol=c_name, dispatch=jump.evidence(),
                            c_call=call.evidence(), rejoin=rejoin.evidence())
    return hooks, stores


def _c_sources(hooks: dict, labels: tuple[str, ...]) -> list[dict]:
    return [dict(loop=k, entry=hooks[k]["c_call"]["target"], link=hooks[k]["c_call"]["link_value"],
                 count=hooks[k]["halfwords"]) for k in labels]


@lru_cache(maxsize=3)
def _fill_hashes(count: int, zero: bool) -> tuple[str, str]:
    # LoopTrace uses <IH for (relative byte offset, halfword) in s11:61.
    ordered, contents = sha256(), sha256()
    for i in range(count):
        word = struct.pack("<H", 0 if zero else i)
        ordered.update(struct.pack("<I", 2 * i) + word)
        contents.update(word)
    return ordered.hexdigest(), contents.hexdigest()


_STORES = {f"{pool}-{op}-{field}": [4, value if field == "selector" else 0]
           for pool, op, value in (("secondary", "pop", 0x1c), ("secondary", "put", 0x1d),
                                   ("regular", "pop", 0x13), ("regular", "put", 0x14))
           for field in ("selector", "companion")}
_STORES.update({"secondary-pointer": [4, "8a"], "regular-pointer": [4, "12"], "last-pointer": [4, "1d"]})
_STORES.update({f"{pool}-{cursor}": [2, 0] for pool in ("secondary", "regular")
                for cursor in ("producer", "consumer")})


def _sequence(seq: list, getters: list, loops: dict, reads: list, waits: int) -> dict:
    groups: dict[str, list] = {}
    for event in seq:
        _need(isinstance(event, list) and len(event) >= 3 and isinstance(event[0], str),
              "malformed cold sequence event")
        groups.setdefault(event[0], []).append(event[1:])
    _need(set(groups) == {"getter", "fill", "resident", "wait", "store"}
          and groups["getter"] == getters and groups["resident"] == reads
          and groups["wait"] == [[100, 0x84004f16]] * waits
          and groups["fill"] == [[k, loops[k]["halfwords"], loops[k]["ordered"]] for k in COLD_LOOPS]
          and len(groups["store"]) == 15 and {e[0]: e[1:] for e in groups["store"]} == _STORES,
          "expanded cold sequence has wrong counts or events")
    return {k: len(v) for k, v in groups.items()}


def _cold(boot: dict, native: dict, hooks: dict, stores: dict, loaders: dict) -> dict:
    """Join s9's pool_boot.inner rows, with or without its expanded sequence."""
    _need(boot["schema"] == "w26-pool-cold/v1" and boot["scope"] == BOOT_SCOPE
          and all(boot[k] is False for k in ("physical", "forced_ready", "observer_writes")),
          "not a normal observer-only cold receipt")
    parent, child = (boot["initializer"][side] for side in ("parent", "child"))
    _need(("sequence" in parent) == ("sequence" in child) and parent.get("sequence") == child.get("sequence"),
          "cold sequence differs between images")
    out = {}
    for side, row in (("parent", parent), ("child", child)):
        prefix = f"cold {side}: "
        pre = boot["cohorts"][side]["pre"]
        _need((pre["code"]["sha256"], pre["runtime_data"]["sha256"]) ==
              (loaders[side]["copied"], loaders[side]["runtime_data"]), prefix + "published pair identity mismatch")
        wrapper, *getter_edges, _ = native[side]["routes"]
        ret = wrapper["return_address"]
        getters = [[r["argument_on_shown_path"]["value"], r["return_address"]] for r in getter_edges]
        _need(row["public"] == [["entry", 0, wrapper["target"], ret], ["returned", 0, ret, 0]],
              prefix + "missing public builder entry/return at the real caller link")
        _need(type(row["reinit_public_entries"]) is int and row["reinit_public_entries"] == 0,
              prefix + "unexpected reinitializer entry")
        _need([g[:2] for g in row["getters"]] == getters
              and all(len(g) == 3 and type(g[2]) is int and 0 < g[2] < 2**32 and g[2] % 16 == 0 for g in row["getters"])
              and row["pointer_publications_match"] is True, prefix + "wrong getter args, links, or results")
        want_c = _c_sources(hooks, COLD_LOOPS) if side == "child" else []
        loops = row["loops"]
        _need(row["sources"] == want_c and set(loops) == set(COLD_LOOPS) and row["rejoin_order"] == list(COLD_LOOPS),
              prefix + "wrong source entry/link/count or missing native rejoin")
        for key in COLD_LOOPS:
            loop = loops[key]
            site, resume, _, count = LOOPS[key]
            pcs = loop["store_pcs"]
            _need(loop["all_registers_matched"] is True and loop["halfwords"] == count and loop["rejoin"] == resume
                  and (loop["ordered"], loop["contents"]) == _fill_hashes(count, key == "zero"),
                  prefix + f"wrong fill count, digest, or rejoin for {key}")
            _need(pcs == [site] if side == "parent" else
                  bool(pcs) and pcs == sorted(set(pcs)) and set(pcs) <= stores[_body(key)],
                  prefix + f"wrong halfword store PCs for {key}")
        reads, waits = row["resident_reads"], row["wait_entries"]
        _need(type(waits) is int and 1 <= waits == len(reads) - 1 and reads[0] == [0x84004f0a, False]
              and all(pc == 0x84004f16 and flag is (i == waits) for i, (pc, flag) in enumerate(reads[1:], 1)),
              prefix + "wrong recorded resident-read/wait counts")
        counts = _sequence(row["sequence"], getters, loops, reads, waits) if "sequence" in row else None
        out[side] = dict(public=row["public"], getters=getters, sources=row["sources"],
                         halfwords={k: loops[k]["halfwords"] for k in COLD_LOOPS}, wait_entries=waits,
                         reinit_public_entries=0, sequence_counts=counts)
    return out


def _standalone(reset: dict, native: dict, hooks: dict) -> dict:
    """Join s10 run('reset') receipts; not a path from the outer wait or cold boot."""
    n = LOOPS["reset"][3]
    _need(reset["kind"] == "reset" and reset["physical"] is False and reset["device_owned_ids"] == 0
          and reset["modeled_callees"] == [] and reset["secondary_entries"] == n
          and reset["regular_fixture_limit"] == 0x7000, "not a standalone pre-use reset receipt")
    acq_a, acq_b, rel_a, rel_b = native["reinitializer_context"]
    a, b = acq_a["return_address"], acq_b["return_address"]
    entry = native["routes"][-1]["target"]  # Same public entry, not the caller in this receipt.
    marks = [["reset", entry, FIXTURE_LINK], ["acquire-A", acq_a["target"], a], ["acquired-A", a, a],
             ["acquire-B", acq_b["target"], b], ["acquired-B", b, b],
             ["release-A", rel_a["target"], rel_a["return_address"]],
             ["release-B", rel_b["target"], FIXTURE_LINK], ["reset-return", FIXTURE_LINK, 0]]
    sources = _c_sources(hooks, ("reset",))
    cases = reset["cases"]
    _need(set(cases) == {f"h{h}:{s}" for h in (0, 2, 7) for s in (0, 1)}, "wrong standalone reset case set")
    for key, row in cases.items():
        _need(row["marks"] == marks and row["sources"] == sources and row["returned"] == 0
              and row["parent_pc"] is None and row["child_pc"] is None and row["events"] == n + 13
              and row["index_stores"] == n and row["status_reads"] == [1, 1]
              and row["secondary_cursor"] == [0, 0] and row["regular_table_unchanged"] is True,
              f"wrong paired public reset evidence in {key}")
    return dict(entry=entry, caller_link=FIXTURE_LINK, caller_kind="ordinary synthetic public caller",
                cases=sorted(cases), marks=marks, index_stores_per_case=n, child_sources_per_case=sources,
                parent_sources="empty per pool_reset.compare; RESET.json serializes child sources only")


def join_actual(*, parent_code: bytes, child_code: bytes, elf: bytes, pair: bytes,
                parent_pair: bytes, boot: bytes, parent_boot: bytes, reset: bytes) -> dict:
    """Check matching local artifacts, without generating or replaying observations."""
    _need(all(type(x) is bytes and x for x in (parent_code, child_code, elf, pair, parent_pair,
                                              boot, parent_boot, reset)), "artifacts must be immutable bytes")
    try:
        new, old, cold, reinit = map(json.loads, (pair, parent_pair, boot, reset))
        build, prev = new["build"], old["build"]
        pins = dict(pair=_sha(pair), parent_pair=_sha(parent_pair), boot=_sha(boot),
                    parent_boot=_sha(parent_boot), reset=_sha(reset), elf=_sha(elf))
        _need(build["parent"] == pins["parent_pair"] and build["elf"] == pins["elf"]
              and cold["pair"] == reinit["pair"] == pins["pair"] and cold["previous"] == pins["parent_boot"],
              "receipt pairing or ELF digest mismatch")
        _need(new["physical"] is False and new["production_selected"] is False
              and (build["parent_code"], build["parent_data"]) == (prev["code"], prev["data"]),
              "not the scoped W25 predecessor / W26 experimental pair")
        loaders = {k: r["loader"]["rows"]["candidate"] for k, r in (("parent", old), ("child", new))}
        parent, child = CodeImage(parent_code), CodeImage(child_code)
        native = {}
        for side, image, metadata in (("parent", parent, prev), ("child", child, build)):
            row = loaders[side]
            _need(row["checked_pair"] is True and row["published"] is True and row["result"] == 0
                  and type(row["copied"]) is str and row["code"] == row["copied"] == metadata["code"]
                  and row["data"] == metadata["data"], f"wrong {side} candidate loader binding")
            native[side] = join_routes(image, expect_sha256=row["copied"])
        hooks, stores = _bindings(parent, child, elf, build, native)
        cold_report = _cold(cold, native, hooks, stores, loaders)
        reset_report = _standalone(reinit, native["child"], hooks)
    except EvidenceError:
        raise
    except (KeyError, IndexError, TypeError, AttributeError, ValueError) as exc:
        raise EvidenceError(f"malformed ELF or receipt: {exc}") from exc
    return dict(schema="w26-actual-routes/v1", artifact_sha256=pins, images=native, hooks=hooks,
                cold=cold_report, standalone_reset=reset_report,
                scope=dict(execution_performed=False, all_callers_known=False, outer_caller=None,
                           outer_route="static no-link tail; no observation of entry or completion",
                           cold_reinitializer="zero public entries in these two recorded cold cohorts only"))


if __name__ == "__main__":
    try:
        print(json.dumps(join_actual(**actual_inputs()), indent=2, sort_keys=True))
    except EvidenceError as exc:
        raise SystemExit(f"actual_routes: {exc}") from exc
