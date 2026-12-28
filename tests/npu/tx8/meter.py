"""Guest basic-block accounting for the mailbox deadline. No wall-time conversion."""

import ctypes as C
from pathlib import Path
import subprocess
import unicorn


class Meter:
    def __init__(self, cpu, folder):
        root = Path(unicorn.__file__).parent
        library = folder / "meter.so"
        if not library.exists():
            subprocess.run(
                [
                    "cc",
                    "-O3",
                    "-std=c11",
                    "-Wall",
                    "-Werror",
                    "-shared",
                    "-fPIC",
                    "-I" + str(root / "include"),
                    Path(__file__).with_name("blocks.c"),
                    "-L" + str(root / "lib"),
                    "-l:libunicorn.so.2",
                    "-o",
                    library,
                ],
                check=True,
            )
        lib = self.lib = C.CDLL(str(library))
        lib.meter_start.argtypes = [C.c_void_p]
        lib.meter_start.restype = C.c_void_p
        lib.meter_read.argtypes = [C.c_void_p]
        lib.meter_read.restype = C.c_uint64
        lib.meter_stop.argtypes = [C.c_void_p, C.c_void_p]
        self.cpu = cpu
        self.handle = lib.meter_start(cpu._uch)
        assert self.handle
        cpu.ctl_flush_tb()

    def read(self):
        count = self.lib.meter_read(self.handle)
        if count == 2**64 - 1:
            raise ValueError("Undecodable translation block")
        return count

    def close(self):
        assert self.lib.meter_stop(self.cpu._uch, self.handle) == 0


def report(entries):
    """Budget the RV32 envelope only. Clock, CPI and bus timing are unknown."""
    kinds = {}
    for seq, name, work in entries:
        row = kinds.setdefault(name, {"calls": 0, "max_instructions": 0, "max_sequence": 0})
        row["calls"] += 1
        if work > row["max_instructions"]:
            row.update(max_instructions=work, max_sequence=seq)
    seq, name, peak = max(entries, key=lambda row: row[2])
    # 400 ms of guest work at a hypothetical sustained 250 MIPS, with
    # 100 ms remaining for clocks, contention, interrupt and host latency.
    # This is a regression ceiling, never a claim about silicon timing.
    return dict(
        counted_requests=len(entries),
        worst_command=name,
        sequence=seq,
        peak_instructions=peak,
        by_command=kinds,
        deadline_us=500000,
        regression_limit=100000000,
        minimum_mips_without_overhead=round(peak / 500000, 3),
        scenario_ms={str(rate): round(peak / (rate * 1000), 3) for rate in (150, 200, 250, 400)},
        scope="RV32 instructions in entered blocks. No cycle-accurate silicon, memory or IRQ timing.",
        physical_timing_verified=False,
    )
