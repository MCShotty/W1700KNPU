"""Probe stock G2 with the shipping profile and an isolated feature-bit control.

Only guest data is varied. Linux services, FE hook transport, table contents
and MMIO are modeled. No calls to these routines are made on the router.
"""

from hashlib import sha256
import subprocess

import unicorn as uc
from unicorn import arm64_const as arm

from factory import get, put, section, sym, target
from wifi_accounting import FOE, PRIV, SKB, STACK, STOP, TEXT, X, machine, profile, run

BSS = 0x1B0000
FLAG = 1 << 35  # bit 3 in the second DP word in WXK001-05.00.30.82
UTILS = {
    "lan": "fa84eea7baa9f40907b1bc2a4c78d896c082462f12d5d32982f47d94fe39ecd7",
    "wan": "137519f2fccb3f7143843af504e560a53c193a99b1102bc5939ce57344c2f6be",
}


def feature(words):
    assert not words["TCSUPPORT_DP_MVAL"] & FLAG
    return {**words, "TCSUPPORT_DP_MVAL": words["TCSUPPORT_DP_MVAL"] | FLAG}


def service_hook(u, hooks, handler):
    def dispatch(cpu, pc, size, data):
        args = [cpu.reg_read(r) for r in X[:3]]
        if hooks[pc] == "memset":
            dest, value, n = args
            assert value == 0 and 0 < n <= 256
            cpu.mem_write(dest, bytes(n))
            result = dest
        else:
            result = handler(hooks[pc], *args)
        cpu.reg_write(X[0], result)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    u.hook_add(uc.UC_HOOK_CODE, dispatch, begin=STOP + 4, end=STOP + 4095)


def initialization(elf, words, side, image):
    # Factory CLI descriptions identify what qdma_set_flow_cntr_cfg toggles.
    tool = subprocess.check_output(
        [
            "unsquashfs",
            "-processors",
            "1",
            "-o",
            "3565872",
            "-cat",
            image,
            "userfs/bin/qdmamgr_" + side,
        ]
    )
    assert sha256(tool).hexdigest() == UTILS[side]
    assert b"inc_drop_enable" in tool and b"QDMA FLOW CNT GROUP%d INC DROP PKT" in tool
    u, hooks, _ = machine(elf, words, ["qdma_dev_sdn_cntr_init"])
    base = 0xBFB54000 if side == "lan" else 0xBFB56000
    state = [0x105]  # distinct policy and unrelated bits
    clear = []

    def service(name, a, b, n):
        if name == "qdma_clear_flow_cntr_value":
            ptr = get(u, a + 8)
            clear.append((get(u, ptr, 1), get(u, ptr + 1, 1), get(u, ptr + 4, 4)))
            return 0
        assert a == base + 0x800
        if name == "get_frame_engine_data":
            return state[-1]
        assert name == "set_frame_engine_data"
        state.append(b)
        return 0

    service_hook(u, hooks, service)
    u.reg_write(X[0], base)
    assert run(u, sym(elf, "qdma_dev_sdn_cntr_init")[0]) == 0
    assert state == [0x105, 0x80000105, 0x8000010D]
    assert clear == [(0, 63, 2), (1, 31, 2), (2, 127, 2)]
    return dict(
        config_words=[hex(n) for n in state],
        clear_requests_intercepted=clear,
        utility_sha256=UTILS[side],
    )


def allocation(elf, words):
    names = [
        "find_first_unused_acnt_index",
        "set_acnt_status_enable",
        "set_acnt_status_disable",
        "qdma_allocate_acnt",
    ]
    u, hooks, _ = machine(elf, feature(words), names, sections={".rodata.str1.8": 0x190000})
    sites = {name: sym(elf, name)[0] for name in names}
    low, high = PRIV + 0x3078, PRIV + 0x3080

    def service(name, a, b, n):
        if name == "printk":
            return 0
        assert name == "strlcpy" and n == 16
        return 0

    service_hook(u, hooks, service)

    def call(name, *args):
        for r, value in zip(X, args):
            u.reg_write(r, value)
        return run(u, sites[name], count=4500)

    put(u, SKB + 8, FOE)
    put(u, FOE + 0x14, 2, 4)
    for i in range(65):
        assert call("qdma_allocate_acnt", SKB) == 0
        assert get(u, FOE + 0x10, 4) == (i if i < 64 else 127)
    assert get(u, low) == (1 << 64) - 1 and get(u, high) == 0
    # The writer can set/clear the upper word, but the stock search
    # still returns exhausted when only the lower word is full.
    for i in range(64, 127):
        call("set_acnt_status_enable", i, 2, FOE)
        assert get(u, high) == 1 << (i - 64)
        call("set_acnt_status_disable", i, 2)
        assert get(u, high) == 0
    call("set_acnt_status_disable", 17, 2)
    assert call("find_first_unused_acnt_index", 2) == 17
    return dict(
        forced_low_allocations=64,
        first_failed_request=65,
        exhausted_value=127,
        upper_bits_written_and_released=63,
        lower_hole_reused=17,
    )


def modes(elf):
    # The initializer lives in .text.unlikely. Execute its mode assignment
    # block using an already allocated and zeroed resource table.
    code = section(elf, ".text.unlikely")
    start, size = sym(elf, "fe_api_init_resource_manage")
    assert start <= 0x1DD4 < 0x1DFC < start + size
    u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    u.mem_map(TEXT, 0x150000)
    u.mem_write(TEXT, code)
    u.reg_write(X[2], PRIV)
    u.reg_write(arm.UC_ARM64_REG_SP, STACK)
    run(u, 0x1DD4, TEXT + 0x1DFC)
    values = [get(u, PRIV + 0xAB8 + 4 * i, 4) for i in range(8)]
    assert values == [8, 8, 5, 5, 0, 0, 1, 1]
    return values


def steering(modules, words):
    """Bridge stock hw_nat requests to stock FE handlers in separate guests."""
    fe, nat = modules["fe_core"], modules["hw_nat"]
    initial = modes(fe)
    operations = {
        0x52: "fe_api_get_meter_idx",
        0x53: "fe_api_get_acnt1_idx",
        0x54: "fe_api_get_acnt0_idx",
        0x63: "fe_api_get_acnt2_idx",
    }
    dispatch, _ = sym(fe, "fe_operation")
    offsets = {op: sym(fe, name)[0] for op, name in operations.items()}
    update = sym(nat, "ppeUpdateAcntInfo")[0]
    for op, name in operations.items():
        assert target(fe, ".data", dispatch + op * 8) == (".text", sym(fe, name)[0])
    u, hooks, _ = machine(
        nat, {**feature(words), "DebugLevel": 0}, ["ppeUpdateAcntInfo"], [(0x3A850, 0x3AA60)]
    )
    engine, _, _ = machine(
        fe, words, list(operations.values()) + ["fe_api_get_flow_cnt"], sections={".bss": BSS}
    )
    for cpu in (u, engine):
        cpu.reg_write(arm.UC_ARM64_REG_SP_EL0, 0x200000)
    put(engine, BSS + 0xAD0, PRIV)
    for i, val in enumerate(initial):
        put(engine, PRIV + 0xAB8 + 4 * i, val, 4)
    # Distinct fixture IDs make replacement of existing G0/G1 and
    # meter selections visible. The service model does not choose IDs.
    put(engine, PRIV + 0xD66, 11, 1)
    put(engine, PRIV + 0xCA0, 7, 1)
    put(engine, PRIV + 0xAE0, 0x7F, 1)
    calls = []

    def service(name, a, b, n):
        if name == "GET_HIR":
            return 14
        assert name == "__ECNT_HOOK" and (a, b) == (0x13, 0)
        op = get(u, n, 4)
        assert op in operations and get(u, n + 0x38) == SKB
        calls.append(op)
        engine.mem_write(FOE, bytes(u.mem_read(n, 256)))
        engine.mem_write(SKB, bytes(u.mem_read(SKB, 0x300)))
        engine.reg_write(X[0], FOE)
        assert run(engine, offsets[op]) == 0
        u.mem_write(n, bytes(engine.mem_read(FOE, 256)))
        u.mem_write(SKB, bytes(engine.mem_read(SKB, 0x300)))
        return 0

    service_hook(u, hooks, service)
    # Mode 5 is the real initializer value. For the second run, model a
    # switched interface table and inject its contents, one ID at a time.
    rows = []
    for mode, ids in ((5, [1]), (2, range(127))):
        put(engine, PRIV + 0xAC4, mode, 4)
        for index in ids:
            put(engine, PRIV + 0xC08, index, 1)
            for kind in (0, 1, 4, 5):
                calls.clear()
                u.mem_write(FOE, bytes(80))
                put(u, FOE, kind << 25, 4)
                ib2 = FOE + (0x10 if kind < 2 else 0x2C)
                put(u, ib2, 0x45000020 | (9 << 13) | (3 << 19), 4)
                put(u, FOE + 0x40, 0xABCD0000, 4)
                put(u, SKB + 0xA0, 16, 4)
                put(u, SKB + 0x25C, (1 << 6) | (1 << 12) | (1 << 17), 4)
                u.reg_write(X[0], FOE)
                u.reg_write(X[1], SKB)
                assert run(u, update) == 0
                assert calls == [0x63, 0x53, 0x54, 0x52, 0x52, 0x52]
                assert get(u, ib2, 4) == 0x45000020 | (11 << 13) | (7 << 19)
                assert get(u, FOE + 0x2A, 1) == 127
                meter = get(u, FOE + 0x40, 4)
                assert (meter & 0xFFFF01FF) == 0xABCD01FF
                tag = (meter >> 9) & 127
                assert tag == (127 if mode == 5 else index | 64)
            if mode == 2:
                # Same lookup slot read through the stock FE-to-QDMA dispatch.
                for reg, value in [
                    (0, PRIV),
                    (19, FOE),
                    (20, STACK + 0x54),
                    (22, 2),
                    (23, 0),
                    (26, 0),
                ]:
                    engine.reg_write(X[reg], value)
                run(engine, 0x1C31C, TEXT + 0x1C3B8)
                arg = engine.reg_read(X[2])
                desc = get(engine, arg + 8)
                assert engine.reg_read(X[0]) == 0x12 and get(engine, arg, 4) == 0x7B
                assert get(engine, desc, 1) == 2 and get(engine, desc + 1, 1) == index
                rows.append(tag)
    assert rows[0:63] == rows[64:127] and rows[63] == 127
    return dict(
        default_mode=initial[3],
        forced_flag_only_tag=127,
        forced_mode=2,
        linked_entry_checks=512,
        table_ids=len(rows),
        unique_tags=len(set(rows)),
        alias_pairs=63,
        no_count_input=63,
        example=dict(table_id=1, tag=rows[1], read_id=1),
        meter_calls_per_entry=3,
    )


def verify(modules, folder, getters):
    image = folder / "factory.bin"
    words = profile(image)
    banks = {}
    for side, base in (("lan", 0xBFB54000), ("wan", 0xBFB56000)):
        elf = modules["qdma_" + side]
        banks[side] = dict(
            initialization=initialization(elf, words, side, image),
            allocation=allocation(elf, words),
            reads=getters(elf, base, [(2, 127)]),
        )
    return dict(
        banks=banks,
        modes=modes(modules["fe_core"]),
        steering=steering(modules, words),
        physical=False,
    )
