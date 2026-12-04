import contextlib
from copy import deepcopy
import io
import json
import unittest

import allocator_binding as v


RA = 0x84001002  # unrelated, halfword aligned
START_RA = 0x8400148A  # synthetic bridge fixture only, not a recovered pairing
END = (0xFFFF, 0, 0)
LOW = v.NativeSnapshot(0x8401CFC8, ((1, 1, 0x30), END), 0x11)
BRIDGE = v.CheckedOK(START_RA, 0x81, "hart7-bridge", 0x40)


def event(op, **fields):
    return dict(op=op, **fields)


def call(kind, *body, ra=RA, retail=False):
    return dict(schema="allocator-binding/v1", events=[event(
        "entry", pc=0x84005200, ra=ra, a0=kind,
        symbol="FUN_ram_84005200" if retail else "npu_emulation_allocator_startup_dispatch"), *body])


def resume(kind, ra=RA):
    return event("resume", pc=0x84005204, ra=ra, a0=kind, a4=0x80)


def dynamic(kind, selector, raw, public, *, ra=RA, retail=False):
    return call(kind, resume(kind, ra),
                event("fallback", pc=0x84004FF8, ra=0x8400521C, a0=kind, a1=selector),
                event("fallback-return", pc=0x8400521C, a0=raw),
                event("return", pc=ra, a0=public), ra=ra, retail=retail)


def fixed(kind, pc, pointer):
    return call(kind, resume(kind), event("fixed", pc=pc), event("return", pc=RA, a0=pointer))


def tail(kind, ra=START_RA, symbol="npu_emulation_startup_allocate"):
    return event("tail", symbol=symbol, ra=ra, a0=kind, a1=ra)


def checked(pointer, status=0):
    return call(0x81, tail(0x81), event("core-result", symbol="npu_allocator_allocate", a0=status, a1=pointer),
                event("return", pc=START_RA, a0=pointer), ra=START_RA)


class AllocatorBindingTests(unittest.TestCase):
    def test_dispatch_uses_raw_return_address_not_id(self):
        for ra in (0x84005A34, 0x84004ECA, 0x84004EEE, 0x84004F2C,
                   0x8400B932, 0x8400A376, 0x8400BAB8, 0x8400148A):
            with self.subTest(ra=hex(ra)):
                # This is a dispatch classification, not approval of a fixed-range ID.
                projected = call(0x181, tail(0x181, ra), ra=ra)
                result = v.verify(projected)
                self.assertEqual((result["lane"], result["status"]), ("checked-startup", "unknown"))
                self.assertNotIn("native_path", result)
                projected["events"][1]["a1"] = ra - 2
                with self.assertRaisesRegex(v.Rejected, "tail a1"):
                    v.verify(projected)
        self.assertEqual(v.verify(call(0x81, ra=0x84005A36))["lane"], "selected-native-passthrough")
        self.assertIn("control-word", v.verify(call(1, ra=0x84005A34))["role_evidence"][0])

    def test_callback_is_distinct_and_unresolved(self):
        for ra in (0x8400A3AE, 0x8400A39A):
            with self.subTest(ra=hex(ra)):
                projected = call(1, tail(1, ra, "npu_emulation_callback_allocate"),
                                 event("return", pc=ra, a0=0x3E800000), ra=ra)
                result = v.verify(projected)
                self.assertEqual((result["lane"], result["status"], result["expected_a0"]),
                                 ("checked-callback", "unknown", None))
                projected["events"][1]["symbol"] = "npu_emulation_startup_allocate"
                with self.assertRaisesRegex(v.Rejected, "tail symbol"):
                    v.verify(projected)

    def test_native_route_boundaries_including_signed_high_bit(self):
        cases = ((0, "dynamic-low", 1), (0x80, "dynamic-low", 1), (0x81, "dynamic-high", 0),
                 (0xFF, "dynamic-high", 0), (0x100, "fixed-low", None), (0x180, "fixed-low", None),
                 (0x181, "fixed-high", None), (0x7FFFFFFF, "fixed-high", None),
                 (0x80000000, "dynamic-low", 1), (0xFFFFFFFF, "dynamic-low", 1))
        for kind, path, selector in cases:
            with self.subTest(kind=hex(kind)):
                info = v.verify(call(kind))
                self.assertEqual((info["native_path"], info["selector"], info["status"]),
                                 (path, selector, "unknown"))

    def test_selected_passthrough_and_separate_retail_comparison(self):
        result = v.verify(dynamic(1, 1, 0x3E800020, 0x3E800020), reference=LOW)
        self.assertEqual((result["lane"], result["status"], result["expected_a0"]),
                         ("selected-native-passthrough", "verified", 0x3E800020))
        retail = dynamic(1, 1, 0x3E800020, 0x3E800020, ra=START_RA, retail=True)
        self.assertEqual(v.verify(retail, "retail", reference=LOW)["lane"], "retail-native")
        with self.assertRaisesRegex(v.Rejected, "entry symbol"):
            v.verify(retail)
        with self.assertRaisesRegex(v.Rejected, "expected tail"):
            v.verify(dynamic(1, 1, 0x3E800020, 0x3E800020, ra=START_RA))

    def test_fixed_lookup_sentinel_width_and_high_first_implicit_tag(self):
        low = v.NativeSnapshot(0x8401CF70, ((0x100, 0, 0x3E878000), END))
        high = v.NativeSnapshot(0x8401B20C, ((0xFFFF, 0, 0x3E902000), (0x220, 0, 0x3E902400), END))
        for kind, pc, pointer, ref in ((0x100, 0x84005234, 0x3E878000, low),
                                       (0x180, 0x84005234, 0, low),
                                       (0x181, 0x84005272, 0x3E902000, high),
                                       (0x220, 0x84005272, 0x3E902400, high),
                                       (0xFFFF, 0x84005272, 0, high),
                                       (0x10000, 0x84005272, 0, None)):
            with self.subTest(kind=hex(kind)):
                self.assertEqual(v.verify(fixed(kind, pc, pointer), reference=ref)["status"], "verified")
        with self.assertRaisesRegex(v.Rejected, "wrong public"):
            v.verify(fixed(0x100, 0x84005234, 0), reference=low)  # fixed does NOT normalize FAIL
        with self.assertRaisesRegex(v.Rejected, "fixed pc"):
            v.verify(fixed(0x181, 0x84005234, 0x3E902000), reference=high)
        self.assertEqual(v.verify(fixed(0x181, 0x84005272, 0x3E902000))["status"], "unknown")

    def test_fallback_alignments_and_start_only_bound(self):
        for flag, offset, raw, public in (
                (0, 0x21, 0x3E800040, 0x3E800040), (1, 0x21, 0x3E800030, 0x3E800030),
                (2, 0x21, 0x3E800021, 0x3E800021), (0, 0, 0x3E800000, 0x3E800000),
                (2, 0x77FFE, 0x3E877FFE, 0x3E877FFE), (1, 0x77FFE, 0x3E878000, 0),
                (2, 0x77FFF, 0x3E878000, 0)):
            with self.subTest(flag=flag, offset=hex(offset)):
                ref = v.NativeSnapshot(0x8401B224, ((0x81, flag, 0x30), END), offset)
                self.assertEqual(v.verify(dynamic(0x81, 0, raw, public), reference=ref)["status"], "verified")

    def test_fallback_capacity_is_and_and_precedes_duplicate_check(self):
        hundred = tuple((i, 0x3E820000 + i * 0x20) for i in range(2, 101)) + ((1, 0x3E800040),)
        for offset, cache, raw, public, reason in (
                (0x78000, hundred, 0x3E878000, 0, "fallback capacity stop"),
                (0x100, hundred, 0x3E800040, 0x3E800040, "fallback cache hit"),
                (0x78000, hundred[-1:], 0x3E800040, 0x3E800040, "fallback cache hit")):
            with self.subTest(offset=offset, count=len(cache)):
                ref = v.NativeSnapshot(0x8401CFC8, offset=offset, cache=cache)
                result = v.verify(dynamic(1, 1, raw, public), reference=ref)
                self.assertEqual((result["status"], result["reason"]), ("verified", reason))
        with self.assertRaisesRegex(v.Rejected, "normalize"):
            v.verify(dynamic(1, 1, 0x3E878000, 0x3E878000))

    def test_fallback_keys_are_not_truncated_and_unknown_is_not_verified(self):
        ref = v.NativeSnapshot(0x8401CFC8, ((1, 0, 4), END), 0, ((1, 0x3E800000),))
        for kind in (2, 0x80000001):
            self.assertEqual(v.verify(dynamic(kind, 1, 0, 0), reference=ref)["status"], "verified")
        for raw in (0, 0x3E878000):
            self.assertEqual(v.verify(dynamic(0x80000001, 1, raw, 0))["status"], "verified")
        with self.assertRaisesRegex(v.Rejected, "impossible raw"):
            v.verify(dynamic(0x80000001, 1, 0x3E800000, 0x3E800000))
        self.assertEqual(v.verify(dynamic(1, 1, 0x3E800020, 0x3E800020))["status"], "unknown")
        with self.assertRaisesRegex(v.Rejected, "wrong raw"):
            v.verify(dynamic(1, 1, 0x3E800030, 0x3E800030), reference=LOW)

    def test_checked_pointer_handoff_requires_independent_case_to_verify(self):
        projected = checked(0x3E800040)
        self.assertEqual(v.verify(projected)["status"], "unknown")
        result = v.verify(projected, reference=BRIDGE)
        self.assertEqual((result["status"], result["expected_a0"], result["fixture_role"]),
                         ("verified", 0x3E800040, "hart7-bridge"))
        with self.assertRaisesRegex(v.Rejected, "wrong public"):
            v.verify(checked(0x3E800050), reference=BRIDGE)  # even consistent a1/a0 can't define truth
        with self.assertRaisesRegex(v.Rejected, "does not bind"):
            v.verify(projected, reference=v.CheckedOK(0x84004ECA, 0x81, "hart7-bridge", 0x40))
        with self.assertRaisesRegex(v.Rejected, "does not bind"):
            v.verify(projected, reference=v.CheckedOK(START_RA, 0x81, "core0-cold-test", 0x40))
        with self.assertRaisesRegex(v.Rejected, "without a checked OK"):
            v.verify(checked(0x3E800040, status=1), reference=BRIDGE)
        with self.assertRaisesRegex(v.Rejected, "SRAM pointer"):
            v.verify(checked(0x80001234))
        projected["events"][-1]["a0"] = 0  # wrapper confuses status with pointer
        with self.assertRaisesRegex(v.Rejected, "SRAM pointer"):
            v.verify(projected)

    def test_prefix_and_startup_stop_do_not_claim_return(self):
        projected = checked(0x3E800040)
        projected["events"].pop()
        result = v.verify(projected, reference=BRIDGE)
        self.assertEqual(result["status"], "unknown")
        self.assertNotIn("observed_a0", result)
        for stop in ("npu_emulation_allocator_startup_hold", "npu_emulation_idle_irq_window"):
            prefix = call(0x80, tail(0x80), event("stop", symbol=stop), ra=START_RA)
            self.assertEqual(v.verify(prefix)["status"], "bounded-stop")
            prefix["events"].append(event("return", pc=START_RA, a0=0))
            with self.assertRaisesRegex(v.Rejected, "after terminal"):
                v.verify(prefix)

    def test_reject_call_around_spliced_or_host_pointers(self):
        good = dynamic(1, 1, 0x3E800020, 0x3E800020)
        for index, field, value in ((0, "pc", 0x84005204), (0, "pc", 0x84004FF8),
                                     (0, "a0", True), (0, "a1", 0x3E800020),
                                     (1, "a4", 0x81), (2, "a1", 0), (2, "ra", RA),
                                     (3, "pc", RA), (4, "pc", RA + 2)):
            with self.subTest(index=index, field=field, value=value):
                broken = deepcopy(good)
                broken["events"][index][field] = value
                with self.assertRaises(v.Rejected):
                    v.verify(broken, reference=LOW)
        spliced = call(1, tail(1), ra=START_RA)
        spliced["events"].extend(good["events"][1:])
        with self.assertRaises(v.Rejected):
            v.verify(spliced)
        with self.assertRaises(v.Rejected):
            v.verify(dict(good, expected_pointer=0x3E800020), reference=LOW)
        good["events"].append(event("host-pointer", a0=0x3E800020))
        with self.assertRaises(v.Rejected):
            v.verify(good, reference=LOW)

    def test_budgets_schema_and_reference_validation(self):
        with self.assertRaisesRegex(v.Rejected, "event count"):
            v.verify(call(1, *(resume(1) for _ in range(8))))
        with self.assertRaisesRegex(v.Rejected, "byte budget"):
            v.read_trace(io.BytesIO(b" " * (v.MAX_BYTES + 1)))
        with self.assertRaisesRegex(v.Rejected, "duplicate"):
            v.read_trace(io.BytesIO(b'{"schema": "a", "schema": "b"}'))
        with self.assertRaisesRegex(v.Rejected, "trace only"):
            v.verify({"schema": "cold-init-leaf-reset/v1", "sequence": []})
        for ref in (v.NativeSnapshot(0x8401B224, LOW.rows, LOW.offset),
                    v.NativeSnapshot(0x8401CFC8, ((1, 1, 4),), 0),
                    v.NativeSnapshot(0x8401CFC8, ((1, 1, 4),) * v.MAX_ROWS + (END,), 0)):
            with self.assertRaises(v.Rejected):
                v.verify(call(1), reference=ref)

    def test_cli_exit_codes_and_read_only_demo(self):
        trace = dynamic(1, 1, 0x3E800020, 0x3E800020)
        for args, status, code in ((["--demo", "dynamic-low"], "verified", 0), ([], "unknown", 1),
                                   (["--selection", "retail"], "rejected", 2)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                actual = v.main(args, io.BytesIO(json.dumps(trace).encode()))
            self.assertEqual((actual, json.loads(out.getvalue())["status"]), (code, status))


if __name__ == "__main__":
    unittest.main()
