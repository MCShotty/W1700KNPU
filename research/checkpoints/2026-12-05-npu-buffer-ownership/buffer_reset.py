"""Passively follow the unchanged RX caller through both checked-loader publications."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from buffer_pair import HERE, ROOT, PARENT, ORIGINAL, TARGET, CALL, BASE, views, get, sha, digest, need
import startup_reset as parent_boot
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import riscv_const as rv

MARK = "W22_BUFFER_RESET "
SCOPE = "loader-published-cold-owner/no-device-grant-inference"
PORT = 0x1ec03000
X = [getattr(rv, "UC_RISCV_REG_X" + str(i)) for i in range(32)]


def load_rd(code, pc):
    off = pc - BASE
    insn = int.from_bytes(code[off:off+4], "little")
    if insn & 3 == 0 and (insn >> 13) & 7 == 2:
        return 2, 8 + ((insn >> 2) & 7)
    need(insn & 0x707f == 0x2003, "Unexpected status load")
    return 4, (insn >> 7) & 31


def observe(name, boot, rb, prior, parent, peer, w20, loaded, symbols, manifest, expected):
    code, data = loaded[name]
    entry = ORIGINAL if name == "parent" else TARGET
    other = TARGET if entry == ORIGINAL else ORIGINAL
    state = {}
    original_observers, original_hooks = rb.observers, boot.hooks
    counts, pcs, ports, series = Counter(), {}, [], []
    def observers(*args, **kwargs):
        h, f = original_observers(*args, **kwargs)
        state["machine"] = h
        return h, f

    @contextmanager
    def hooks(cpu):
        with original_hooks(cpu) as add:
            h = state["machine"]
            if cpu is h.cpu and not state.get("installed"):
                state["installed"] = True
                def reg(i):
                    return cpu.reg_read(X[i])
                def call(u, pc, size, _):
                    need(h.hart == 0 and reg(25) == entry and "sp" not in state and not ports, "Wrong actual caller or nested pop")
                    state["sp"] = reg(2)
                    counts["call"] += 1
                def enter(u, pc, size, _):
                    if "sp" not in state:
                        counts["outside_startup"] += 1
                        return
                    need(pc == entry and reg(1) == CALL + 2 and reg(2) == state["sp"], "Wrong entry or genuine link")
                    counts["entry"] += 1
                def returned(u, pc, size, _):
                    need("sp" in state and reg(2) == state.pop("sp") and "pending" not in state, "Missing retirement or changed SP")
                    need([p[0] for p in ports] == ["request", "status", "release"] and reg(10) == len(series), "Wrong pop lifecycle")
                    need(ports[0][1] == ports[1][1] == ports[2][1] and ports[0][2] == 0x40 and ports[2][2] == 0,
                         "Normal reset did not use one hart-0 slot")
                    series.append([reg(10), *[p.copy() for p in ports]])
                    ports.clear()
                    counts["return"] += 1
                def mem(u, op, address, size, value, _):
                    if "sp" not in state:
                        return
                    pc = cpu.reg_read(rv.UC_RISCV_REG_PC)
                    need(h.hart == 0 and size == 4, "Unexpected pop port access")
                    if op == UC_MEM_READ:
                        slot = address - PORT
                        need(0 <= slot <= 124 and slot % 4 == 0 and "pending" not in state, "Not an unbanked status read")
                        step, rd = load_rd(code, pc)
                        dest = pc + step
                        state["pending"] = (dest, rd, slot)
                        if not state.get(("rd", dest)):
                            state[("rd", dest)] = True
                            def retired(vm, target, n, _):
                                if "pending" not in state:return
                                at, register, off = state.pop("pending")
                                need(target == at, "Load did not retire at the expected PC")
                                ports.append(["status", off, reg(register) if register else None])
                            add(UC_HOOK_CODE, retired, begin=dest, end=dest)
                        label = "status"
                    else:
                        label, start = ("release", 0x200) if address >= PORT + 0x200 else ("request", 0x180)
                        slot = address - PORT - start
                        need(0 <= slot <= 124 and slot % 4 == 0, "Unexpected request/release bank")
                        ports.append([label, slot, value & 0xffffffff])
                    pcs.setdefault(label, set()).add(pc)
                for pc, fn in ((CALL, call), (entry, enter), (CALL + 2, returned)):
                    add(UC_HOOK_CODE, fn, begin=pc, end=pc)
                def elsewhere(u, pc, n, _):
                    if "sp" in state:raise ValueError("Startup reached the other pop implementation")
                    counts["other_entry_outside_call"] += 1
                if other == ORIGINAL:
                    add(UC_HOOK_CODE, elsewhere, begin=other, end=other)
                add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem, begin=PORT, end=PORT+0xfff)
            yield add
    view = lambda x: SimpleNamespace(code=x[0], data=x[1])
    with patch.object(rb, "observers", observers), patch.object(boot, "hooks", hooks), patch.object(parent_boot, "POP", entry):
        row = parent_boot.run_view("final", "startup", boot, rb, prior, parent, peer, w20,
                                   {"selected": view(loaded["selected"]), "startup": view((code, data))}, symbols, manifest, expected)
    need(counts["call"] == counts["return"] == counts["entry"] == len(series) == 2048 and not ports and "sp" not in state, "Incomplete call/port trace")
    common = [[ticket, request, status[:2], release] for ticket,request,status,release in series]
    return row, dict(entry=entry, call=CALL, link=CALL+2, counts=dict(counts), port_accesses=len(series)*3,
                     port_pcs={k: sorted(v) for k,v in pcs.items()},
                     normalized=digest(json.dumps(common, separators=(",", ":")).encode()), first=series[0], last=series[-1],
                     status_values=sorted({r[2][2] for r in series if r[2][2] is not None}),
                     status_discarded=sum(r[2][2] is None for r in series), observer_writes=False, hardware_grant_observed=False)


def inner():
    co = parent_boot.co
    rt = co.project_runtime(ROOT)
    boot = rt.stage_boot_module(ROOT)
    boot.check_sandbox(ROOT, HERE)
    import reader_boot as rb
    ip = co.scoped(rb, ROOT, boot.INGRESS, "ingress_inputs")
    prior = co.scoped(rb, ROOT, boot.DELIVERY, "boot_candidate")
    parent = ip.parent
    peer = prior.raw.composition
    _, _, expected = rb.read_reference(ROOT, parent)
    symbols, manifest = parent_boot.paths(parent)
    w20, images = get(PARENT/"PAIR.json"), views()
    rows, pops = {}, {}
    for name in ("parent","child"):
        rows[name], pops[name] = observe(name, boot, rb, prior, parent, peer, w20, images, symbols, manifest, expected)
    need(rows["parent"] == get(PARENT/"BOOT.json")["views"]["startup"], "Parent differs from historical cold owner")
    need({k:v for k,v in rows["parent"].items() if k != "pre"} == {k:v for k,v in rows["child"].items() if k != "pre"},
         "Visible startup behavior changed")
    need(pops["parent"]["normalized"] == pops["child"]["normalized"], "Ordered port/returned-ID chronology changed")
    return dict(schema="w22-buffer-cold/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),parent_boot=sha(PARENT/"BOOT.json"),
                views=rows,pops=pops,physical=False,production_selected=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--root",type=Path,default=ROOT)
    p.add_argument("--inner",action="store_true")
    p.add_argument("--write",action="store_true")
    a = p.parse_args()
    need(a.root.resolve() == ROOT, "Wrong checkout")
    if a.inner:
        print(MARK + json.dumps(inner(),sort_keys=True),flush=True)
    else:
        co = parent_boot.co
        rt = co.project_runtime(ROOT)
        paths = (HERE,PARENT,parent_boot.LEAVES,parent_boot.COLD,parent_boot.OBSERVER)
        result = rt.sandbox_run(ROOT,Path(__file__),label="rx-buffer-pop",marker=MARK,schema="w22-buffer-cold/v1",scope=SCOPE,
                                extra_paths=tuple(p.relative_to(ROOT) for p in paths))
        text = json.dumps(result,sort_keys=True,indent=2)+"\n"
        if a.write:(HERE/"BOOT.json").write_text(text)
        else:need((HERE/"BOOT.json").read_bytes() == text.encode(),"Different cold traces")
        print("Fresh parent and child matched 2048 pop calls and 6144 actual semaphore-port accesses each")
