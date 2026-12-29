"""Connect the actual Linux lease and live-reset functions to the RV32 mailbox."""

import ctypes as C
from pathlib import Path
import subprocess
import test_provider_session as provider
from test_host_queue_publication import function
from test_rro_wire_native_pair import words, packed

WIRE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint)


def build(driver, tmp):
    src = driver.read_text()
    header = provider.loader.queue_header(driver, src)
    provider.prepare(tmp, src, header.read_text())
    preamble = provider.HARNESS.read_text().split("static struct airoha_npu_priv priv;")[0]
    names = (
        "wlan_session_snapshot",
        "wlan_rx_event_valid",
        "wlan_tx_buffer_valid",
        "wlan_tail_lifetime_valid",
        "wlan_cold_command",
        "rro_status",
        "rro_hold",
        "rro_plan",
        "rro_runtime_ready",
        "wlan_validate_tx_buffers_locked",
        "rro_guard",
        "rro_exchange",
        "wlan_rro_reset_npu_session",
        "wlan_rro_reset_mcu_begin_session",
        "wlan_rro_reset_mcu_complete_session",
        "wlan_rro_close_session",
    )
    code = preamble + "\n" + provider.loader.extract.macro(src, "W1700K_V3_COLD_STEPS") + "\n"
    code += "\n".join(function(src, "airoha_npu_" + name) for name in names)
    (tmp / "provider.inc").write_text(code)
    cmd = [
        "gcc",
        "-std=gnu11",
        "-O2",
        "-Werror",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-shared",
        "-fPIC",
        "-pthread",
        "-I" + str(tmp),
        "-I" + str(tmp / "shims"),
        "-I" + str(provider.SOURCE),
        Path(__file__).with_suffix(".c"),
        *[provider.SOURCE / name for name in provider.CLIENTS],
        provider.SOURCE / "rro-lifetime.c",
        "-o",
        tmp / "control.so",
    ]
    subprocess.run(cmd, check=True)
    lib = C.CDLL(str(tmp / "control.so"))
    lib.journal_bytes.restype = C.c_void_p
    lib.start_control.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_uint, WIRE]
    return lib


class Control:
    def __init__(self, live, plan, journal, client, driver, work):
        self.live = live
        self.lib = build(driver, work / "host-control")
        self.journal_size = len(journal)
        self.errors = []
        self.calls = []
        self.send = WIRE(self.transfer)
        assert self.lib.start_control(plan, journal, client, live.seq() - 1, self.send) == 0

    def transfer(self, ptr, n):
        try:
            assert n in (80, 256)
            request = words(C.string_at(ptr, n))
            assert request[6 if n == 80 else 5] == self.live.seq()
            response = self.live.msg(request)
            self.calls.append((request, response))
            C.memmove(ptr, packed(response), n)
            return 0
        except BaseException as e:
            self.errors.append(e)
            return -5

    def call(self, fn, *args, expected=0):
        rc = getattr(self.lib, fn)(*args)
        if self.errors:
            raise self.errors[0]
        assert rc == expected, (fn, args, rc, expected)
        if not expected and fn != "close_session":
            assert self.lib.serial() == self.live.seq() - 1

    def compare(self):
        actual = self.live.c.mem_read(
            self.live.broker + self.live.journal_offset, self.journal_size
        )
        assert actual == C.string_at(self.lib.journal_bytes(), self.journal_size)
