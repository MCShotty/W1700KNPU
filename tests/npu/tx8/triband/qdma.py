"""Check Gemtek's group selectors, the wireless stats stub and the r6 driver.

Execute pinned instructions in Unicorn. Frame-engine helpers and status/data
registers are synthetic. This cannot establish physical packet attribution.
"""

from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

import unicorn as uc
from unicorn import arm64_const as arm, riscv_const as rv

from test_host_queue_publication import function, declaration
import factory
import tx8_candidate
import wifi_accounting
import g2


TEXT, STOP, STACK = 0x100000, 0x1E0000, 0x1FF000
X = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]


def guest(elf):
    u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    u.mem_map(TEXT, 0x100000)
    u.mem_write(TEXT, factory.section(elf, ".text"))
    return u


def getters(elf, base, families=((0, 63), (1, 31))):
    u = guest(elf)
    reloc = elf.get_section_by_name(".rela.text")
    symbols = elf.get_section(reloc["sh_link"])
    calls = {
        TEXT + r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name
        for r in reloc.iter_relocations()
        if r["r_info_type"] == 283
    }
    reads, writes = [], []
    values = {0x808: 0xABC00034, 0x80C: 0x12345678}

    def service(cpu, pc, size, data):
        name = calls.get(pc)
        if name is None:
            return
        addr = cpu.reg_read(X[0]) - base
        if name == "get_frame_engine_data":
            reads.append(addr)
            val = ack if addr == 0x804 else values[addr]
            cpu.reg_write(X[0], val)
        elif name == "set_frame_engine_data":
            writes.append((addr, cpu.reg_read(X[1])))
        else:
            assert name in ("printk", "__const_udelay"), name
        cpu.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    u.hook_add(uc.UC_HOOK_CODE, service)
    tests = errors = 0
    for suffix, mask, reg in [
        ("ByteLow", 0, 0x808),
        ("ByteHigh", 0, 0x80C),
        ("Pkt", 1 << 16, 0x808),
        ("PktHigh", 1 << 16, 0x80C),
    ]:
        off, _ = factory.sym(elf, "qdmaGetFlowCnt" + suffix)
        for family, limit in families:
            for group in range(limit + 1):
                reads.clear()
                writes.clear()
                ack = 1 << 30 if group < limit else 0
                index = group if ack else 1
                for i, arg in enumerate((base, family, index)):
                    u.reg_write(X[i], arg)
                u.reg_write(arm.UC_ARM64_REG_SP, STACK)
                u.reg_write(arm.UC_ARM64_REG_LR, STOP)
                u.emu_start(TEXT + off, STOP, count=600)
                assert u.reg_read(arm.UC_ARM64_REG_PC) == STOP
                assert writes == [(0x804, mask | (family << 17) | index)], writes
                result = u.reg_read(X[0]) & 0xFFFFFFFF
                if ack:
                    assert reads == [0x804, reg] and result == values[reg], (reads, result)
                    tests += 1
                else:
                    assert reads == [0x804] * 3 and result == (-62 & 0xFFFFFFFF), (reads, result)
                    errors += 1
    return dict(reads=tests, timeouts=errors)


def packing(nat, fe):
    calls, size = factory.sym(fe, "fe_operation")
    assert size >= (0x5A + 1) * 8
    assert factory.target(fe, ".data", calls + 0x5A * 8) == (
        ".text",
        factory.sym(fe, "fe_api_get_flow_cnt")[0],
    )
    pos, size = factory.sym(nat, "ppeUpdateAcntInfo")
    assert pos <= 0x3FDA0 < 0x3FDBC <= pos + size
    u = guest(nat)
    # HIR 0xe branch at +0x3fd90. x22 already points to IB2.
    u.reg_write(X[22], STACK)
    count = 0
    for group1 in (0, 1, 30, 31):
        for group0 in range(64):
            old = 0xA571CB7E
            u.mem_write(STACK, struct.pack("<I", old))
            u.reg_write(X[0], group1)
            u.reg_write(X[1], group0)
            u.emu_start(TEXT + 0x3FDA0, TEXT + 0x3FDBC, count=7)
            actual = int.from_bytes(u.mem_read(STACK, 4), "little")
            assert actual == (old & ~(2047 << 13)) | (group1 << 19) | (group0 << 13)
            count += 1
    return count


def setup_stub(pair, spec):
    code, data = [(pair / (n + ".bin")).read_bytes() for n in ("CODE", "DATA")]
    assert [sha256(b).hexdigest() for b in (code, data)] == [
        spec["checked_npu_pair"][n] for n in ("code", "data")
    ]
    callback = struct.unpack_from("<I", data, 0x13C)[0]
    base = 0x84000000
    assert callback == base + 0x5DF2
    assert code[0x5DF2:0x5DF6] == bytes.fromhex("01 45 82 80")
    u = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV32)
    u.mem_map(base, (len(code) + 4095) & ~4095)
    u.mem_write(base, code)
    u.mem_map(STOP, 0x20000)
    pkt = struct.pack("<7I", 1, 4, 0, 0x88000000, 0, 0, 0)
    u.mem_write(STACK, pkt)
    u.reg_write(rv.UC_RISCV_REG_A0, STACK)
    u.reg_write(rv.UC_RISCV_REG_RA, STOP)
    u.emu_start(callback, STOP, count=3)
    assert u.reg_read(rv.UC_RISCV_REG_PC) == STOP and u.reg_read(rv.UC_RISCV_REG_A0) == 0
    assert u.mem_read(STACK, len(pkt)) == pkt
    return dict(callback=hex(callback), result=0, dma_configured=False)


def driver(folder, spec):
    patch = (factory.ROOT / "firmware/tx8" / tx8_candidate.PPE).read_bytes()
    assert sha256(patch).hexdigest() == spec["ppe_patch_sha256"]
    added = "\n".join(
        line[1:]
        for line in patch.decode().splitlines()
        if line.startswith(("+", " ")) and not line.startswith("+++")
    )
    assert "tx8_claim(ppe, e, &copy, hash, rx_wlan);" in added
    assert "airoha_tx8_migrate(eth->ppe);" in added
    assert '"qdma-probe"' in added
    assert "packets=n/a bytes=n/a source=unavailable" in added
    start = added.index("#define TX8_G0_MASK")
    end = added.index(function(added, "tx8_sample")) + len(function(added, "tx8_sample"))
    (folder / "accounting.inc").write_text(
        declaration(added, "struct", "airoha_tx8_report")
        + "\n"
        + added[start:end]
        + "\n"
        + function(added, "tx8_flow_delta")
    )
    exe = folder / "accounting"
    subprocess.run(
        [
            "gcc",
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-no-pie",
            "-I",
            folder,
            Path(__file__).with_suffix(".c"),
            "-o",
            exe,
        ],
        check=True,
    )
    return json.loads(subprocess.check_output([exe], cwd=folder))


def verify(modules, folder, spec, pair):
    return dict(
        factory_lan=getters(modules["qdma_lan"], 0xBFB54000),
        factory_wan=getters(modules["qdma_wan"], 0xBFB56000),
        wifi=wifi_accounting.verify(modules, folder),
        g2=g2.verify(modules, folder, getters),
        packing=packing(modules["hw_nat"], modules["fe_core"]),
        wireless_setup_stub=setup_stub(pair, spec) if pair else None,
        driver=driver(folder, spec),
        physical=False,
    )
