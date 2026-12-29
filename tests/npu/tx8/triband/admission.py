"""Execute the Gemtek profile parser, WMM element and EDCA command construction.

Only the named, pinned ARM64 slices are loaded. The OS, allocation, debug sink
and enclosing device structures are fixtures. No modules run in the host kernel.
"""

from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile

import unicorn as uc
from unicorn import arm64_const as arm
import factory

TEXT, STRINGS, BSS, DATA, RODATA = 0x1000000, 0x2000000, 0x2200000, 0x2300000, 0x2700000
STUBS, STOP = 0x2900000, 0x2910000
STACK, TASK, PROFILE, BUFFER, HEAP, COUNT, CONF, IE = (0x3010000 + i * 0x10000 for i in range(8))
ADAPTER = 0x4000000
AP = ADAPTER + 0x1083358
ORDER = ("BE", "BK", "VI", "VO")
FIELDS = ("Aifsn", "Cwmin", "Cwmax", "Txop", "ACM")
OFFSETS = (7, 11, 15, 20, 28)
NATIVE = (
    "RTMPGetKeyParameter",
    "rstrtok",
    "rtstrstr",
    "os_str_tol",
    "wlan_config_set_edca_valid",
    "wlan_config_set_edca_valid_all",
    "wlan_config_get_ht_edca",
    "build_wmm_cap_ie",
    "MtAsicUniCmdSetEdcaParm",
    "mt_dynamic_wmm_be_tx_op",
    "mt_detect_wmm_traffic",
    "enable_tx_burst",
    "disable_tx_burst",
)
X = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]


def put(u, p, n, width=8):
    u.mem_write(p, int(n).to_bytes(width, "little"))


def word(u, p, width=8):
    return int.from_bytes(u.mem_read(p, width), "little")


def wdev(i):
    return ADAPTER + 0xC720 + 0x9C00 * i


def decode(u, addr):
    return {
        name: list(
            struct.unpack(
                "<4H" if name == "Txop" else "<4B",
                u.mem_read(addr + offset, 8 if name == "Txop" else 4),
            )
        )
        for name, offset in zip(FIELDS, OFFSETS)
    }


def record_bytes(row):
    return b"".join(
        struct.pack(
            "<BBH",
            i << 5 | row["ACM"][i] << 4 | row["Aifsn"][i],
            row["Cwmax"][i] << 4 | row["Cwmin"][i],
            row["Txop"][i],
        )
        for i in range(4)
    )


class Parser:
    def __init__(self, elf):
        self.elf = elf
        assert factory.sym(elf, "RTMPSetProfileParameters") == (0x179C90, 0xEDB4)
        self.helpers = {s: factory.sym(elf, s) for s in NATIVE}
        self.hooks = {}
        self.sections = {
            ".text": TEXT,
            ".data": DATA,
            ".bss": BSS,
            ".rodata": RODATA,
            ".rodata.str1.8": STRINGS,
        }
        text = bytearray(factory.section(elf, ".text"))
        # Apply ELF relocations for the original instruction ranges, including
        # both formerly failed call sites. Kernel imports go to isolated stubs.
        ranges = [
            (0x183D30, 0x183F74),
            (0x184168, 0x1843BC),
            (0x184E00, 0x184EEC),
            (0x186A04, 0x186BC8),
            (0x187288, 0x1873C8),
            (0x18764C, 0x187764),
            (0x187878, 0x187904),
            (0x187A00, 0x187D80),
        ]
        ranges.extend((p, p + n) for p, n in self.helpers.values())
        reloc = elf.get_section_by_name(".rela.text")
        symbols = elf.get_section(reloc["sh_link"])
        for off, info, addend in struct.iter_unpack("<QQq", reloc.data()):
            if not any(a <= off < b for a, b in ranges):
                continue
            sym = symbols.get_symbol(info >> 32)
            kind = info & 0xFFFFFFFF
            ins = struct.unpack_from("<I", text, off)[0]
            if kind == 283:
                if sym.name in self.helpers:
                    target = TEXT + self.helpers[sym.name][0]
                else:
                    target = self.hooks.setdefault(sym.name, STUBS + 4 * len(self.hooks))
                assert addend == 0 and (ins >> 26) == 37
                ins = 0x94000000 | (((target - (TEXT + off)) >> 2) & 0x3FFFFFF)
            else:
                sec = elf.get_section(sym["st_shndx"]).name
                address = self.sections[sec] + sym["st_value"] + addend
                if kind == 275:
                    delta = ((address >> 12) - ((TEXT + off) >> 12)) & 0x1FFFFF
                    ins = (ins & 0x9F00001F) | ((delta & 3) << 29) | ((delta >> 2) << 5)
                else:
                    scale = {277: 0, 278: 0, 284: 1, 285: 2, 286: 3}[kind]
                    assert address % (1 << scale) == 0
                    ins = (ins & ~(4095 << 10)) | (((address & 4095) >> scale) << 10)
            struct.pack_into("<I", text, off, ins)
        self.text = bytes(text)
        self.handlers = {p: name for name, p in self.hooks.items()}
        # The two factory callers load 200 as the threshold.
        for site in (0x9C170, 0x1B0400):
            assert struct.unpack_from("<I", text, site - 4)[0] == 0xD2801901
        calls = {
            o
            for o, i, a in struct.iter_unpack("<QQq", reloc.data())
            if o in (0x9C170, 0x1B0400)
            and (i & 0xFFFFFFFF) == 283
            and symbols.get_symbol(i >> 32).name == "mt_dynamic_wmm_be_tx_op"
        }
        assert len(calls) == 2

    def OS(self, u, pc, size, data):
        op = self.handlers[pc]
        a, b, n = (u.reg_read(X[i]) for i in range(3))

        def string(p):
            return bytes(u.mem_read(p, 8192)).split(b"\0", 1)[0]

        if op == "os_alloc_mem":
            assert n == 4096
            put(u, b, HEAP)
            a = 0
        elif op == "os_free_mem":
            assert a == HEAP
        elif op == "memset":
            assert n <= 4096
            u.mem_write(a, bytes([b]) * n)
        elif op == "memmove":
            assert n < 2048
            u.mem_write(a, bytes(u.mem_read(b, n)))
        elif op == "strlen":
            a = len(string(a))
        elif op == "strlcpy":
            s = string(b)
            u.mem_write(a, s[: n - 1] + b"\0")
            a = len(s)
        elif op == "strncat":
            u.mem_write(a + len(string(a)), string(b)[:n] + b"\0")
        elif op == "memcmp":
            a = int(u.mem_read(a, n) != u.mem_read(b, n))
        elif op in ("strpbrk", "strspn"):
            chars = string(b)
            s = string(a)
            if op == "strpbrk":
                a = next((a + i for i, x in enumerate(s) if x in chars), 0)
            else:
                a = len(s) - len(s.lstrip(chars))
        elif op == "simple_strtol":
            assert n == 10 and b == 0
            a = int(string(a), 10)
        elif op == "os_zero_mem":
            assert b == 196
            u.mem_write(a, bytes(b))
        elif op in (
            "hc_get_chip_cap",
            "physical_device_get_first_up_mac_adapter",
            "hc_get_asic_cap",
        ):
            a = 0
        elif op == "hc_get_hif_type":
            a = 2
        elif op == "HW_SET_TX_BURST":
            assert a == ADAPTER and b == wdev(0) and n == 2 and u.reg_read(X[3]) == 5
            assert u.reg_read(X[4]) == 0
            self.bursts.append(u.reg_read(X[5]))
            a = 0
        elif op == "mtwf_dbg_prt":
            if u.reg_read(arm.UC_ARM64_REG_LR) == TEXT + 0x183F70:
                assert (a, b, n, u.reg_read(X[4])) == (0, 12, 4, 1899)
                self.debug.append(u.reg_read(X[6]))
            a = 0
        else:
            raise AssertionError(op)
        u.reg_write(X[0], a)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    def machine(self):
        u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        for name, addr in self.sections.items():
            sec = self.elf.get_section_by_name(name)
            u.mem_map(addr, (sec["sh_size"] + 0x2FFF) & ~4095)
            if name in (".text", ".rodata.str1.8"):
                u.mem_write(addr, self.text if name == ".text" else sec.data())
        for addr, n in [(STUBS, 0x11000), (STACK - 0x10000, 0x90000), (ADAPTER, 0x1500000)]:
            u.mem_map(addr, n)
        u.reg_write(arm.UC_ARM64_REG_SP_EL0, TASK)
        u.hook_add(uc.UC_HOOK_CODE, self.OS, begin=STUBS, end=STUBS + 4095)
        return u

    def dynamic(self):
        u = self.machine()
        self.bursts = []
        detector = TEXT + self.helpers["mt_detect_wmm_traffic"][0]
        decide = TEXT + self.helpers["mt_dynamic_wmm_be_tx_op"][0]

        def invoke(site, *args):
            for i, v in enumerate((ADAPTER, *args)):
                u.reg_write(X[i], v)
            u.reg_write(arm.UC_ARM64_REG_SP, STACK)
            u.reg_write(arm.UC_ARM64_REG_LR, STOP)
            u.emu_start(site, STOP, count=10000)
            assert u.reg_read(arm.UC_ARM64_REG_PC) == STOP

        count = ADAPTER + 0x1306058
        busy = ADAPTER + 0x1306048
        mode = ADAPTER + 0x10832D0
        put(u, mode, 1, 2)
        for up in range(8):
            before = word(u, count)
            invoke(detector, 0, up, 0)
            assert word(u, count) - before == int(up not in (0, 3))
        put(u, count, 0)
        for n, extra, flags, expected in [
            (200, 0, 1, [0]),
            (201, 0, 1, [1]),
            (201, 0, 1, []),
            (200, 0, 1, [0]),
            (0, 2, 1, [1]),
            (0, 0, 1, [0]),
            (0, 0, 0x101, [1]),
            (0, 0, 1, [0]),
        ]:
            put(u, busy, extra, 1)
            put(u, mode, flags, 2)
            for _ in range(n):
                invoke(detector, 0, 6, 0)
            before = len(self.bursts)
            invoke(decide, 200)
            assert self.bursts[before:] == expected, (n, extra, flags, self.bursts)
            assert not word(u, count) and not word(u, busy, 1)
        return dict(
            threshold=200,
            priority_inputs_counted=[1, 2, 4, 5, 6, 7],
            txop_level=0,
            priority=5,
            burst_requests=self.bursts,
            scope="Modeled HIF type 2 and chip capabilities. Stops at HW_SET_TX_BURST.",
        )

    def run(self, profile, debug=False):
        u = self.machine()
        self.debug = []
        key_reads = []

        def lookup(cpu, pc, size, data):
            assert bytes(cpu.mem_read(cpu.reg_read(X[0]), 7)) == b"BSSACM\0"
            assert (cpu.reg_read(X[2]), cpu.reg_read(X[4])) == (32, 1)
            key_reads.append(cpu.reg_read(X[20]))

        u.hook_add(uc.UC_HOOK_CODE, lookup, begin=TEXT + 0x183F20, end=TEXT + 0x183F20)
        if debug:
            for symbol, offset, mask in [
                ("DebugCategory", 0, 1 << 12),
                ("DebugSubCategory", 0x230, 1 << 5),
            ]:
                put(u, DATA + factory.sym(self.elf, symbol)[0] + offset, mask, 4)

        def execute(start, end, *args):
            for i, v in enumerate(args):
                u.reg_write(X[i], v)
            u.reg_write(arm.UC_ARM64_REG_SP, STACK)
            u.reg_write(arm.UC_ARM64_REG_LR, STOP)
            try:
                u.emu_start(TEXT + start, end, count=5000000)
            except uc.UcError as e:
                raise RuntimeError(hex(u.reg_read(arm.UC_ARM64_REG_PC))) from e
            assert u.reg_read(arm.UC_ARM64_REG_PC) == end, hex(u.reg_read(arm.UC_ARM64_REG_PC))

        put(u, COUNT + 0x71A, 4, 1)
        u.mem_write(ADAPTER + 0x144720, bytes(range(4)))
        for i in range(4):
            put(u, wdev(i) + 0x2A58, CONF + i * 4096)
            put(u, ADAPTER + 0x13128C8 + 16 + i * 32, CONF + i * 4096)
        u.mem_write(PROFILE, profile + b"\0")
        for reg, v in [(19, ADAPTER), (21, PROFILE), (22, COUNT), (26, BUFFER), (4, 1)]:
            u.reg_write(X[reg], v)
        # No numbered Edca overrides in the selected profiles. Enter the
        # WmmCapable and AP/BSS blocks with the outer profile state supplied.
        execute(0x183D30, TEXT + 0x183D50)
        execute(0x183D80, TEXT + 0x183F74)
        assert key_reads == list(range(4))
        assert self.debug == (list(range(4)) if debug else [])
        result = []
        for i in range(4):
            addr = CONF + i * 4096 + 0x3E
            assert word(u, addr, 1) == 1 and word(u, wdev(i) + 0x2574, 1) == 1
            put(u, IE, IE + 0x100)
            put(u, IE + 24, wdev(i))
            execute(self.helpers["build_wmm_cap_ie"][0], STOP, 0, IE)
            assert u.reg_read(X[0]) == 26
            frame = bytes(u.mem_read(IE + 0x100, 26))
            bss = decode(u, addr)
            assert frame[:8] == bytes.fromhex("dd180050f2020101") and frame[10:] == record_bytes(
                bss
            )
            result.append((bss, frame[10:].hex()))
        assert all(r == result[0] for r in result)
        ap = decode(u, AP)
        # Stop at the unified MCU command sender. No device ACK is modeled.
        execute(self.helpers["MtAsicUniCmdSetEdcaParm"][0], TEXT + 0x3828CC, ADAPTER, 0, 0, 0, AP)
        ptr = u.reg_read(X[2])
        assert word(u, ptr, 1) == 4
        for i in range(4):
            rec = struct.unpack("<BBBBHH", u.mem_read(ptr + 4 + i * 8, 8))
            assert rec == (i, 15, *(ap[k][i] for k in FIELDS[:4])), rec
        return dict(
            ap=ap,
            bss=result[0][0],
            wmm_ac_hex=result[0][1],
            key_reads=len(key_reads),
            debug_calls=len(self.debug),
        )


def verify(elf, profiles):
    parser = Parser(elf)
    dynamic = parser.dynamic()
    observed = {}
    for band, profile in zip(("2g", "5g", "6g"), profiles, strict=True):
        values = dict(line.split(b"=", 1) for line in profile.splitlines() if b"=" in line)
        assert values[b"WmmCapable"] == b"1;1;1;1" and values[b"BssidNum"] == b"4"
        assert values[b"TxBurst"] == b"1" and not any(
            k.lower().startswith((b"apedca", b"bssedca")) for k in values
        )
        normal = parser.run(profile)
        for prefix in ("ap", "bss"):
            actual = normal[prefix]
            for key, v in actual.items():
                assert v == list(map(int, values[(prefix.upper() + key).encode()].split(b";")))
            assert actual["ACM"] == [0] * 4
        noisy = parser.run(profile, True)
        assert normal == dict(noisy, debug_calls=0)
        observed[band] = dict(
            normal,
            profile_sha256=sha256(profile).hexdigest(),
            debug_calls_enabled=noisy["debug_calls"],
        )
    # Only non-sensitive WMM fields enter the synthetic one-hot cases.
    count = 0
    for name in ("APACM", "BSSACM"):
        for i in range(4):
            raw = [0] * 4
            raw[i] = 1
            sample = (
                b"Default\n"
                + b"\n".join(
                    k + b"=" + v
                    for k, v in values.items()
                    if k == b"WmmCapable"
                    or k.decode("ascii", "ignore")
                    in [prefix + field for prefix in ("AP", "BSS") for field in FIELDS]
                )
                + b"\n"
            )
            test = sample.replace(
                name.encode() + b"=0;0;0;0",
                name.encode() + b"=" + b";".join(str(n).encode() for n in raw),
            )
            assert sample != test
            row = parser.run(test)
            expected = bytearray.fromhex(observed["6g"]["wmm_ac_hex"])
            if name == "BSSACM":
                expected[4 * i] |= 16
            assert row["wmm_ac_hex"] == expected.hex()
            assert row["ap"]["ACM"] == (raw if name == "APACM" else [0] * 4)
            count += 1
    return dict(
        module_sha256=factory.PINS["mt_wifi"],
        profiles=observed,
        access_categories=ORDER,
        one_hot_cases=count,
        burst=dynamic,
        physical=False,
        scope="ARM64 profile lookup, tokenization, writes, IE and EDCA payload. Modeled allocation, strings, numeric conversion, logging and device records. No MCU execution.",
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    profiles = []
    with tempfile.TemporaryDirectory() as tmp:
        elf = factory.inputs(Path(tmp), profiles)["mt_wifi"]
    print(json.dumps(verify(elf, profiles), indent=2))
