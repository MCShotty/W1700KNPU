"""Check the AArch64 EHT RU dispatch in the Clang 21 r6 linked wireless replay.

The reference uses the integer units and order of operations of
net/wireless/util.c. It does not read rates or divisors out of the ELF.
No radio or network device is used.
"""

import argparse
import hashlib
import json
import struct
from itertools import product
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X11,
    UC_ARM64_REG_X12,
)

FUNCTION = "_cfg80211_calculate_bitrate_eht_uhr"
DIVISOR = (
    102399,
    51201,
    34134,
    25599,
    17067,
    12801,
    11377,
    10239,
    8532,
    7680,
    6828,
    6144,
    5690,
    5120,
    409600,
    204800,
)
TONES = {
    26: (9411111, 8888888, 8000000),
    52: (18820000, 17777777, 16000000),
    106: (40000000, 37777777, 34000000),
    242: (114711111, 108333333, 97500000),
    484: (229411111, 216666666, 195000000),
    996: (480388888, 453700000, 408333333),
}
ALLOCATIONS = (
    (26,),
    (52,),
    (52, 26),
    (106,),
    (106, 26),
    (242,),
    (484,),
    (484, 242),
    (996,),
    (996, 484),
    (996, 484, 242),
    (996,) * 2,
    (996, 996, 484),
    (996,) * 3,
    (996, 996, 996, 484),
    (996,) * 4,
)


def verify(path):
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(0x200000, 0x300000)
    with path.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_AARCH64"
        for seg in elf.iter_segments("PT_LOAD"):
            cpu.mem_write(seg["p_vaddr"], seg.data())
        (symbol,) = elf.get_section_by_name(".symtab").get_symbol_by_name(FUNCTION)
        entry, size = symbol["st_value"], symbol["st_size"]
    stop, ptr, stack = 0x600000, 0x601000, 0x6FF000
    cpu.mem_map(stop, 0x100000)
    code = bytes(cpu.mem_read(entry, size))
    # One indirect branch (br x12), bounded by the earlier RU < 16 check.
    (offset,) = [i for i in range(0, size, 4) if code[i : i + 4] == bytes.fromhex("80011fd6")]
    branch = entry + offset
    assert bytes.fromhex("5f400071") in code[:offset]  # cmp w2, #16
    table, targets = set(), {}

    def dispatch(machine, pc, _size, _context):
        slot = machine.reg_read(UC_ARM64_REG_X2)
        base = machine.reg_read(UC_ARM64_REG_X11)
        target = machine.reg_read(UC_ARM64_REG_X12)
        assert slot < 16 and entry <= target < entry + size and target % 4 == 0
        (relative,) = struct.unpack("<i", machine.mem_read(base + 4 * slot, 4))
        assert pc - 12 + relative == target
        table.add(base)
        assert targets.setdefault(slot, target) == target

    cpu.hook_add(UC_HOOK_CODE, dispatch, begin=branch, end=branch)
    count = 0
    for ru, gi, nss, mcs in product(range(16), range(3), range(1, 9), range(16)):
        if mcs == 14 and ru not in (8, 11, 15):
            continue
        # r6 rate_info, EHT_RU bandwidth. The helper takes no EHT-specific flags.
        data = bytearray(16)
        data[4:7] = bytes([mcs, nss, 8])
        data[11:13] = bytes([gi, ru])
        cpu.mem_write(ptr, bytes(data))
        cpu.reg_write(UC_ARM64_REG_SP, stack)
        cpu.reg_write(UC_ARM64_REG_LR, stop)
        cpu.reg_write(UC_ARM64_REG_X0, ptr)
        cpu.emu_start(entry, stop, count=256)
        assert cpu.reg_read(UC_ARM64_REG_PC) == stop
        rate = sum(TONES[part][gi] for part in ALLOCATIONS[ru])
        expected = ((rate * 6144 // DIVISOR[mcs] * nss // 8) & 0xFFFFFFFF) // 10000
        actual = cpu.reg_read(UC_ARM64_REG_X0)
        assert actual == expected, (ru, gi, nss, mcs, actual, expected)
        count += 1
    assert count == 5832 and len(table) == 1 and set(targets) == set(range(16))
    return {
        "input_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "function": FUNCTION,
        "entry": hex(entry),
        "branch": hex(branch),
        "table": hex(table.pop()),
        "ru_destinations": [hex(targets[i]) for i in range(16)],
        "eht_cases": count,
        "physical": False,
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    print(json.dumps(verify(parser.parse_args().elf), indent=2))
