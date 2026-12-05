"""Read-only adapter for the canonical outer_run CPU fixtures (not unit-test dependencies)."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from importlib import import_module
from io import BytesIO
from pathlib import Path

from rx_pc_profile import CodeLayout, Counts, Extent, Span, compare_profiles

CASES = ("one-r0", "mixed-eight", "empty-on-eighth", "delay-empty")
PUBLIC, NATIVE_END = 0x84009DA4, 0x84009FC8                       # s2, s5
DISPATCH, BODY, LIMIT = 0x84058800, 0x84058814, 0x84058C00         # s5
POP, POP_END = 0x84004C16, 0x84004CCC                            # s2, s3
DIAG, DIAG_END = 0x8400BAD6, 0x8400BAE6                          # s4
FORWARD, PUBLISH = 0x84057400, 0x84057200                        # s1, s3
CSR = bytes.fromhex("732640f1")                                  # s4: csrrs a2,mhartid,x0
ROLES = ("outer", "selector", "pop", "forward", "publish", "empty-delay")


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _sha(data):
    return sha256(data).hexdigest()


def _slice(code, base, start, end):
    _need(base <= start < end <= base + len(code), "linked extent is outside CODE")
    return code[start - base:end - base]


@dataclass(frozen=True)
class _Section:
    name: str
    pc: int
    size: int
    sha256: str

    @property
    def end(self):
        return self.pc + self.size

    def verify(self, code, base):
        _need(_sha(_slice(code, base, self.pc, self.end)) == self.sha256,
              f"linked section {self.name} does not match CODE")


def _stage_sections(stage):
    return {r["name"]: _Section(r["name"], r["start"], r["end"] - r["start"], r["sha256"])
            for r in stage["sections"]}


def _build_sections(build):
    return {n: _Section(n, r["pc"], r["bytes"], r["sha256"]) for n, r in build["sections"].items()}


def _elf_binding(source, expected_sha, entry, sections, code, base, symbol=None):
    """Verify the container too when a local export is available. Never build it."""
    binding = {"elf_sha256": expected_sha, "elf_file_verified": False,
               "linked_code_sections_verified": True}
    if source is None:
        return binding
    content = source if isinstance(source, bytes) else Path(source).read_bytes()
    _need(_sha(content) == expected_sha, "linked ELF SHA-256 mismatch")
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(BytesIO(content))
    _need((elf.elfclass, elf.little_endian, elf["e_machine"]) == (32, True, "EM_RISCV")
          and (entry is None or elf["e_entry"] == entry), "wrong linked RV32 ELF")
    for spec in sections:
        sec = elf.get_section_by_name(spec.name)
        flags = 2 if spec.name == ".forward_constants" else 6
        _need(sec is not None and (sec["sh_addr"], sec["sh_size"], sec["sh_flags"] & 7)
              == (spec.pc, spec.size, flags)
              and sec.data() == _slice(code, base, spec.pc, spec.end),
              f"ELF section {spec.name} does not match bound CODE")
    if symbol is not None:
        label, spec, size = symbol
        table = elf.get_section_by_name(".symtab")
        found = (table.get_symbol_by_name(label) or ()) if table is not None else ()
        _need(len(found) == 1, f"expected one linked {label} symbol")
        sym = found[0]
        index = sym["st_shndx"]
        _need((sym["st_value"], sym["st_size"]) == (spec.pc, size)
              and isinstance(index, int) and 0 < index < elf.num_sections()
              and elf.get_section(index).name == spec.name, f"wrong linked {label} extent")
    return {**binding, "elf_file_verified": True}


def _describe(e):
    return dict(pc=hex(e.start), end_exclusive=hex(e.end), bytes=e.end - e.start)


def _bind_layouts(p, images, outer_elf, forward_elf, publisher_elf):
    base = p.BASE
    parent, child = (images[k][0] for k in ("parent", "child"))
    w24 = p.get(p.HERE / "PAIR.json")["build"]                    # s6
    w24_link = p.get(p.HERE / "LINKED.json")                       # s8
    w23 = p.get(p.W23 / "FULL_PAIR.json")["build"]                # s1, s5
    w23_link = p.get(p.W23 / "LINKED.json")                        # s3
    composition = w23_link["composition"]
    stages = {s["stage"]: s for s in composition["stages"]}
    full, publication = stages["full"], stages["publication"]
    _need(w24["parent_code"] == w23["code"] == full["candidate"]["code"]
          and w23["elf"] == full["candidate"]["elf"]
          and w24["elf"] == w24_link["elf"] and len(parent) == len(child),
          "W23/W24 link receipts disagree")
    _need(_sha(parent) == w23["code"] and _sha(child) == w24["code"],
          "W23/W24 CODE SHA-256 mismatch")

    sections = _build_sections(w24)
    _need(set(sections) == {".outer_entry", ".outer_dispatch", ".outer_text"}, "unexpected W24 sections")
    entry, selector, body = (sections[n] for n in (".outer_entry", ".outer_dispatch", ".outer_text"))
    _need((entry.pc, entry.size, selector.pc, selector.size, body.pc) == (PUBLIC, 4, DISPATCH, 20, BODY)
          and 0 < body.size <= LIMIT - BODY, "wrong W24 entry, selector or body extent")
    for spec, label in zip((entry, selector, body), ("w24_public_rx", "w24_dispatch", "w24_rx_service")):
        ev = w24_link["ghidra"][label]
        _need((ev["pc"], ev["bytes"], ev["section_sha"]) == (spec.pc, spec.size, spec.sha256),
              f"wrong link evidence for {label}")
        spec.verify(child, base)
    # Check the unchanged native continuation, helper and caller bytes as well.
    off = 0
    for spec in (entry, selector, body):
        pos = spec.pc - base
        _need(parent[off:pos] == child[off:pos], "CODE changed outside linked W24 sections")
        off = spec.end - base
    _need(parent[off:] == child[off:], "CODE changed after linked W24 body")

    forward_sections = _build_sections(w23)
    _need(forward_sections == _stage_sections(full), "wrong W23 forward link sections")
    writer = forward_sections[".forward_text"]
    pub = _stage_sections(publication)[".band_publish"]
    writer_size = w23["function_bytes"]
    symbols = w23_link["ghidra"]
    for spec, label, size, elf_sha, pc in (
        (writer, "w23_band_forward", writer_size, w23["elf"], FORWARD),
        (pub, "w23_band_publish", pub.size, publication["candidate"]["elf"], PUBLISH),
    ):
        ev = symbols[label]
        _need(spec.pc == pc and 0 < size <= spec.size
              and (ev["pc"], ev["bytes"], ev["elf"]) == (pc, size, elf_sha),
              f"wrong executable helper extent for {label}")
    pop = composition["baseline"]["original_pop"]
    _need((pop["start"], pop["end"]) == (POP, POP_END), "wrong native pop extent")
    for code in (parent, child):
        for spec in (*forward_sections.values(), pub):
            spec.verify(code, base)
        _need(_sha(_slice(code, base, POP, POP_END)) == pop["sha256"]
              and _slice(code, base, POP, POP + 4) == CSR, "wrong linked pop or mhartid instruction")

    helpers = (Extent("pop", POP, POP_END), Extent("forward", writer.pc, writer.pc + writer_size),
               Extent("publish", pub.pc, pub.end), Extent("empty-delay", DIAG, DIAG_END))
    native = Extent("outer", PUBLIC, NATIVE_END)
    relocated = Extent("outer", body.pc, body.end)
    normal_selector = (Extent("selector", entry.pc, entry.end), Extent("selector", selector.pc, DISPATCH + 12))
    layouts = {"parent": CodeLayout(parent, base, PUBLIC, (native, *helpers)),
               "child": CodeLayout(child, base, PUBLIC, (*normal_selector, relocated, *helpers))}
    bindings = dict(
        parent=dict(code_sha256=layouts["parent"].code_sha256, body=_describe(native)),
        child=dict(code_sha256=layouts["child"].code_sha256, body=_describe(relocated),
                   normal_selector=[_describe(s) for s in normal_selector]),
        helper_bodies={h.role: _describe(h) for h in helpers},
        links=dict(
            outer=_elf_binding(outer_elf, w24["elf"], PUBLIC, sections.values(), child, base,
                               ("w24_rx_service", body, body.size)),
            forward=_elf_binding(forward_elf, w23["elf"], FORWARD, forward_sections.values(), parent, base,
                                 ("w23_band_forward", writer, writer_size)),
            publish=_elf_binding(publisher_elf, publication["candidate"]["elf"], None, (pub,), parent, base),
        ),
    )
    return layouts, body.size, bindings


def _capture_runtime(host):
    stop = host.ins.CALLER + 8                                      # s4:64–67

    class Capture(host.Runtime):
        def __init__(self, *args):
            self.pc_spans = []
            self.reached_continuation = False
            super().__init__(*args)

        def code(self, vm, pc, size, user_data):
            # Dynamic dispatch from Machine.run's single guarded code hook.
            # Keep Runtime's checks/CSR handling and record raw PCs and widths,
            # not its role names, events, or Counter increments.
            super().code(vm, pc, size, user_data)
            if pc == stop:
                self.reached_continuation = True
            elif self.outer_call is not None:
                self.pc_spans.append(Span.visit(pc, size))

    return Capture


def _verify_counter(profile, expected, tag):
    for key, value in expected.items():
        _need(isinstance(key, tuple) and len(key) == 2 and key[0] in (*ROLES, "caller")
              and key[1] in (2, 4) and type(value) is int and value >= 0,
              f"{tag}: unexpected Runtime.profile counter")
    _need((expected.get(("caller", 2), 0), expected.get(("caller", 4), 0)) == (0, 2),
          f"{tag}: expected two caller visits outside the service")
    for role in ROLES:
        got = profile.by_role.get(role, Counts())
        for width, n in ((2, got.narrow), (4, got.wide)):
            want = expected.get((role, width), 0)
            _need(n == want, f"{tag}: {role}/{width}: captured {n}, Runtime.profile {want}")
    want_outer = Counts(*(sum(expected.get((r, w), 0) for r in ("outer", "selector")) for w in (2, 4)))
    _need(profile.outer_exclusive == want_outer, f"{tag}: exclusive outer incl. selector differs")
    _need(profile.inclusive.total == sum(expected.values()) - 2,
          f"{tag}: inclusive service total differs")


def _export_if_present(directory, name):
    if directory is not None:
        path = Path(directory) / name
        if path.is_file():
            return path
    return None


def actual_inputs(*, cache=None, outer_elf=None, forward_elf=None, publisher_elf=None):
    """Check four real canonical W23/W24 emulated calls; return JSON-safe totals.

    `outer_run` and its canonical dependencies must be available on the host.
    Use its checked views, or pass an already-local outer_pair export as `cache`.
    ELF arguments, if given, name local exports or contain their immutable bytes.
    Raises on an invalid binding, failed return or counter mismatch.
    """
    host = import_module("outer_run")
    p = host.p
    images = p.views() if cache is None else p.views(Path(cache))
    if outer_elf is None:
        outer_elf = _export_if_present(cache if cache is not None else getattr(p, "CACHE", None), "outer.elf")
    if forward_elf is None:
        forward_elf = _export_if_present(getattr(getattr(p, "parent", None), "CACHE", None), "forward.elf")
    layouts, size, bindings = _bind_layouts(p, images, outer_elf, forward_elf, publisher_elf)
    capture = _capture_runtime(host)
    scenes = host.scenes()
    rows = {}
    for name in CASES:
        case = scenes[name]
        _need(case.fixture.ring in (0, 1), f"{name}: not an ordinary selector input")
        initial = host.setup(case)
        profiles = {}
        csr_visits = {}
        for side in ("parent", "child"):
            tag = f"{name}/{side}"
            integrated = side == "child"
            m = capture(images[side][0], integrated, case, initial, size).run()
            _need(not m.error and m.reached_continuation and m.result is not None and not m.csr_resume,
                  f"{tag}: no verified outer return")
            entry = (PUBLIC, DISPATCH, DISPATCH + 4, DISPATCH + 8, BODY) if integrated else (PUBLIC,)
            _need(tuple(s.start for s in m.pc_spans[:len(entry)]) == entry, f"{tag}: wrong public entry route")
            profile = layouts[side].profile(m.pc_spans, returned=m.reached_continuation)
            _verify_counter(profile.invocation, m.profile, tag)
            delay = profile.invocation.by_role["empty-delay"].total
            _need(bool(delay) == (name == "delay-empty"), f"{tag}: wrong empty-delay coverage")
            profiles[side] = profile
            csr_visits[side] = sum(s.start == POP for s in m.pc_spans)
        rows[name] = dict(**compare_profiles(profiles["parent"], profiles["child"]),
                          matches_runtime_profile={"parent": True, "child": True}, mhartid_visits=csr_visits)
    return dict(passed=True, unit="guest instruction visits", bindings=bindings,
                compared_with="outer_run.Runtime.profile", cases=rows,
                modeled_instruction_inputs={"mhartid": host.f.HART}, modeled_callees=[], physical=False)
