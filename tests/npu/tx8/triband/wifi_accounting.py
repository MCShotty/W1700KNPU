"""Execute the W1700K feature initializer, Wi-Fi PPE tagging and QDMA allocators.

The input is the factory FIT already authenticated by factory.inputs. Only
selected ARM64 functions run, inside Unicorn. HIR, device memory, skb and
flow-table entries are fixtures. No Linux module is loaded on the host.
"""

from hashlib import sha256
import lzma
import struct

import unicorn as uc
from unicorn import arm64_const as arm
import factory
from factory import get, put

TEXT, STOP, STACK = 0x100000, 0x1E0000, 0x1FF000
GLOBALS, PRIV, SKB, FOE = 0x210000, 0x220000, 0x230000, 0x240000
X = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
PC = arm.UC_ARM64_REG_PC
KERNEL = "028762c18c69b62a9e5ffca7c5c460e7d560adcd4d5c50238a733b9b0d5af0d0"


def profile(image):
    compressed = image.read_bytes()[0x5674 : 0x5674 + 3543486]
    assert (
        sha256(compressed).hexdigest()
        == "97f9eca3ec950079dc348e16a33cdd50a9812435e62a429e41f75ca25d869398"
    )
    raw = lzma.decompress(compressed, format=lzma.FORMAT_ALONE)
    assert sha256(raw).hexdigest() == KERNEL
    # Relative kernel export entries identify where the actual initializer
    # puts the feature words consumed by the out-of-tree modules.
    u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    u.mem_map(0x3F000, 4096)
    u.mem_write(0x3F000, raw[0x3F000:0x40000])
    u.mem_map(0xBE1000, 4096)
    u.mem_write(0xBE1000, b"\xa5" * 4096)
    u.reg_write(arm.UC_ARM64_REG_LR, STOP)
    u.emu_start(0x3F320, STOP, count=80)
    assert u.reg_read(PC) == STOP
    words = {}
    for pos, label in [
        (0x8EE350, "CMCC"),
        (0x8EE398, "FH"),
        (0x8EE38C, "DP"),
        (0x8EE3B0, "NPU"),
        (0x8EE3C8, "PON"),
        (0x8EE404, "WIFI_COMMON"),
    ]:
        value, name = struct.unpack_from("<ii", raw, pos - 4)
        symbol = f"TCSUPPORT_{label}_MVAL"
        assert raw.startswith(symbol.encode() + b"\0", pos + name)
        words[symbol] = get(u, pos - 4 + value)
    assert words["TCSUPPORT_DP_MVAL"] == 0x4665A361
    assert words["TCSUPPORT_NPU_MVAL"] == 0xD
    return words


def machine(elf, words, functions, slices=(), *, sections=None):
    """Apply AArch64 ADRP, low-offset and call relocations for selected code."""
    reloc = elf.get_section_by_name(".rela.text")
    syms = elf.get_section(reloc["sh_link"])
    addresses = {n: GLOBALS + 16 * i for i, n in enumerate([*words, "gpQdmaPriv"])}
    if sections:
        addresses.update(sections)
    ranges = list(slices)
    for name in functions:
        p, n = factory.sym(elf, name)
        ranges.append((p, p + n))
    code = bytearray(factory.section(elf, ".text"))
    hooks = {}
    calls = {}
    for off, info, addend in struct.iter_unpack("<QQq", reloc.data()):
        if not any(a <= off < b for a, b in ranges):
            continue
        kind = info & 0xFFFFFFFF
        symbol = syms.get_symbol(info >> 32)
        name = symbol.name
        if not name and sections and symbol["st_info"]["type"] == "STT_SECTION":
            name = elf.get_section(symbol["st_shndx"]).name
        ins = struct.unpack_from("<I", code, off)[0]
        if kind == 283:
            calls[off] = name
            if name in functions:
                target = TEXT + factory.sym(elf, name)[0]
            else:
                target = hooks.setdefault(name, STOP + 4 * (1 + len(hooks)))
            assert addend == 0 and ins >> 26 == 37
            ins = 0x94000000 | (((target - TEXT - off) >> 2) & 0x3FFFFFF)
        elif name in addresses:
            addr = addresses[name] + addend
            if kind == 275:
                page = ((addr >> 12) - ((TEXT + off) >> 12)) & 0x1FFFFF
                ins = (ins & 0x9F00001F) | ((page & 3) << 29) | ((page >> 2) << 5)
            else:
                scale = {277: 0, 285: 2, 286: 3}[kind]
                assert addr % (1 << scale) == 0
                ins = (ins & ~(4095 << 10)) | (((addr & 4095) >> scale) << 10)
        else:
            # Other global references are outside the selected control path.
            # Abort if such an instruction is reached.
            ins = 0
        struct.pack_into("<I", code, off, ins)
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    cpu.mem_map(TEXT, 0x150000)
    cpu.mem_write(TEXT, bytes(code))
    for name, value in words.items():
        put(cpu, addresses[name], value)
    put(cpu, addresses["gpQdmaPriv"], PRIV)
    cpu.reg_write(arm.UC_ARM64_REG_SP, STACK)
    return cpu, {v: k for k, v in hooks.items()}, calls


def run(u, start, stop=STOP, count=3000):
    u.reg_write(arm.UC_ARM64_REG_LR, STOP)
    u.emu_start(TEXT + start, stop, count=count)
    assert u.reg_read(PC) == stop, hex(u.reg_read(PC))
    return u.reg_read(X[0]) & 0xFFFFFFFF


def tagging(elf, words):
    # Use the actual 0x7274 Wi-Fi branch and then the common post-port
    # accounting call. Routing and packet classification are preconditions.
    u, hooks, calls = machine(
        elf,
        words,
        ["PpeSetInfoBlk2", "ppeUpdateAcntInfo"],
        [(0x421F4, 0x42218), (0x42338, 0x4235C), (0x45990, 0x45A14)],
    )
    assert [calls[n] for n in [0x459A0, 0x459B4, 0x459CC, 0x45A00, 0x45A10]] == [
        "PpeSetForcePortInfo",
        "PpeSetExtIfNum",
        "ppeUpdateAcntInfo",
        "isValidPpeEntry",
        "PpeSetEntryBind",
    ]
    assert calls[0x42358] == "PpeSetInfoBlk2"

    def service(cpu, pc, size, data):
        assert hooks[pc] == "GET_HIR", hooks[pc]
        cpu.reg_write(X[0], 0xE)
        cpu.reg_write(PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    u.hook_add(uc.UC_HOOK_CODE, service, begin=STOP + 4, end=STOP + 4095)
    count = 0
    tags = [(0, 0), (1, 0), (1, 1), (31, 15), (62, 30), (63, 31)]
    tags.extend((i, 31) for i in range(1, 63) if i != 31)
    tags.extend((63, i) for i in range(1, 31))
    assert len(set(tags)) == 97
    for kind in (0, 1, 4, 5):
        ib2 = FOE + (0x10 if kind < 2 else 0x2C)
        data = FOE + 0x28
        etype = FOE + (0x2E if kind < 2 else 0x32)
        for band in (0, 1, 2):
            for a, b in tags:
                u.mem_write(FOE, bytes(80))
                put(u, FOE, kind << 25, 4)
                put(u, ib2, 0xA5000000 | (band != 0), 4)
                put(u, etype, 0x125 | ((band != 0) << 11), 2)
                put(u, data, (12 + band) << 24, 4)
                for reg, val in [(19, 0x7274), (20, FOE), (25, 0x7F), (26, 31)]:
                    u.reg_write(X[reg], val)
                run(u, 0x421F4, TEXT + 0x4235C)
                before = get(u, ib2, 4)
                assert ((before >> 5) & 15) == 7
                put(u, SKB + 0x25C, (a << 6) | (b << 12) | (53 << 17), 4)
                u.reg_write(X[19], SKB)
                u.reg_write(X[20], FOE)
                run(u, 0x459BC, TEXT + 0x459D0)
                assert get(u, ib2, 4) == (before & ~(2047 << 13)) | (a << 13) | (b << 19)
                assert get(u, FOE + 0x40, 2) >> 9 == 0
                assert get(u, data, 4) >> 24 == 12 + band
                assert get(u, etype, 2) == 0x125 | ((band != 0) << 11)
                count += 1
    return count


def fast_hook(elf, side):
    # The separate host-injection descriptors use both all-ones IDs.
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    cpu.mem_map(TEXT, 0x150000)
    cpu.mem_write(TEXT, factory.section(elf, ".text"))
    if side == "lan":
        cpu.reg_write(arm.UC_ARM64_REG_SP, STACK)
        put(cpu, STACK + 0x48, FOE)
        run(cpu, 0x7C08, TEXT + 0x7C24)
    else:
        cpu.reg_write(X[1], PRIV)
        put(cpu, PRIV + 0x608, SKB)
        put(cpu, SKB, FOE)
        run(cpu, 0x7FD0, TEXT + 0x7FF4)
    assert get(cpu, FOE + 0x10) == 0x7F4007FF00000038
    return hex(get(cpu, FOE + 0x14, 4))


def selection(elf, words):
    """Follow fe_api_get_flow_cnt from its populated lookup inputs to ECNT."""
    u, _, calls = machine(elf, words, ["fe_api_get_flow_cnt"])
    assert calls[0x1C3B8] == "__ECNT_HOOK"
    cases = 0
    # Mode 1 selects a traffic class. Mode 0 here selects the WAN interface
    # lookup. Seed distinguishable IDs in each directional resource table.
    for mode, limit, offsets in [(1, 30, (0xD66, 0xD48)), (0, 8, (0xCA0, 0xC18))]:
        for direction in (0, 1):
            for index in range(limit):
                counter = 1 + (index + direction * 5) % limit
                put(u, PRIV + offsets[direction] + index, counter, 1)
                for reg, val in [
                    (0, PRIV),
                    (19, SKB),
                    (20, STACK + 0x54),
                    (22, mode),
                    (23, direction),
                    (26, index),
                ]:
                    u.reg_write(X[reg], val)
                run(u, 0x1C31C, TEXT + 0x1C3B8)
                arg = u.reg_read(X[2])
                assert u.reg_read(X[0]) == (0x11 if direction else 0x12)
                assert get(u, arg, 4) == 0x7B
                desc = get(u, arg + 8)
                assert (get(u, desc, 1), get(u, desc + 1, 1)) == (1 - mode, counter)
                cases += 1
    return cases


def configuration(elf, words, side):
    u, hooks, _ = machine(elf, words, ["qdma_set_flow_cntr_cfg"])
    base = 0xBFB54000 if side == "lan" else 0xBFB56000
    put(u, PRIV, base, 4)
    put(u, SKB + 8, FOE)
    state = [0x100]

    def service(cpu, pc, size, data):
        assert cpu.reg_read(X[0]) == base + 0x800
        if hooks[pc] == "get_frame_engine_data":
            cpu.reg_write(X[0], state[-1])
        else:
            assert hooks[pc] == "set_frame_engine_data"
            state.append(cpu.reg_read(X[1]))
        cpu.reg_write(PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    u.hook_add(uc.UC_HOOK_CODE, service, begin=STOP + 4, end=STOP + 4095)
    off, _ = factory.sym(elf, "qdma_set_flow_cntr_cfg")
    for family, enable in ((0, 1), (1, 1), (0, 0), (1, 0)):
        put(u, FOE, family | (enable << 8), 2)
        u.reg_write(X[0], SKB)
        assert run(u, off) == 0
    assert state == [256, 257, 259, 258, 256]
    return state


def allocator(elf, words, side):
    u, _, _ = machine(elf, words, ["find_first_unused_acnt_index"])
    ops, _ = factory.sym(elf, "qdma_operation")
    hook, _ = factory.sym(elf, "ecnt_driver_qdma_op")
    assert factory.section(elf, ".data")[hook + 0x30] == (0x12 if side == "lan" else 0x11)
    for index, name in [
        (0x79, "qdma_set_flow_cntr_cfg"),
        (0x7B, "qdma_get_flow_cntr_value"),
        (0x8E, "qdma_allocate_acnt"),
    ]:
        assert factory.target(elf, ".data", ops + index * 8) == (".text", factory.sym(elf, name)[0])
    start, _ = factory.sym(elf, "find_first_unused_acnt_index")
    for family, offset, end in [(0, 0x2A88, 63), (1, 0x2E80, 31)]:
        for first in range(end + 1):
            put(u, PRIV + offset, (1 << first) - 1, 8 if family == 0 else 4)
            u.reg_write(X[0], family)
            assert run(u, start) == (first if first < end else 127)
    u.reg_write(X[0], 2)
    assert run(u, start) == 127
    return dict(
        g0=63,
        g1=31,
        g2=0,
        exhausted=127,
        config_words=configuration(elf, words, side),
        host_message=fast_hook(elf, side),
    )


def verify(modules, folder):
    words = profile(folder / "factory.bin")
    return dict(
        kernel=KERNEL,
        feature_words={k: hex(v) for k, v in words.items()},
        directional_lookups=selection(modules["fe_core"], words),
        wifi_tag_cases=tagging(modules["hw_nat"], words),
        banks={side: allocator(modules["qdma_" + side], words, side) for side in ("lan", "wan")},
        hir_modeled=14,
        physical=False,
    )
