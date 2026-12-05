"""Synthetic metadata unit tests, not captures or firmware invocations.

Negative controls change copies of observations only. Literal PCs and links in
this fixture come from the native listings and the reference delivery ABI, not
from the checker's constants or a trace generator.
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace

from diagnostics import (
    CallbackComplete,
    DiagnosticMismatch,
    FlagAccess,
    ImplementationEntry,
    ImplementationReturn,
    NativeLogEntry,
    NativeLogReturn,
    check,
)


def _fixture():
    band_caller, force_caller, binding_link = 2214657940, 2214657816, 2214873776
    band = (
        ImplementationEntry(2, 0x8400DCC0, band_caller),
        NativeLogEntry(8, 0x8400DCD6, 0x840048F4, band_caller,
                       0x8401CA88, 0x8401C158, 0x232B),
        NativeLogReturn(16, band_caller),
        CallbackComplete(22, binding_link),
    )
    flag = 0x3E902A78
    force = (
        ImplementationEntry(100, 0x8400DACE, force_caller, a0=0),
        FlagAccess(110, 0x8400DAD4, "store", flag, 1, 0),
        FlagAccess(120, 0x8400DAE0, "load", flag, 1, 0),
        NativeLogEntry(140, 0x8400DB06, 0x840048F4, 0x8400DB0A,
                       0x8401C9BC, 0x8401C9B4),
        NativeLogReturn(160, 0x8400DB0A),
        FlagAccess(170, 0x8400DB0A, "load", flag, 1, 0),
        FlagAccess(180, 0x8400DB0E, "load", flag, 1, 0),
        ImplementationReturn(195, 0x8400DB1E, force_caller),
        CallbackComplete(220, binding_link),
    )
    return band, force


def _changed(events, index, **fields):
    return events[:index] + (replace(events[index], **fields),) + events[index + 1:]


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.band, self.force = _fixture()

    def _reject_changes(self, role, cases):
        for index, fields in cases:
            with self.subTest(role=role, index=index, fields=fields):
                band, force = self.band, self.force
                if role == "band0":
                    band = _changed(band, index, **fields)
                else:
                    force = _changed(force, index, **fields)
                with self.assertRaises(DiagnosticMismatch):
                    check(band, force)

    def test_nominal_chains_are_distinct_without_rendering_console_text(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = check(self.band, self.force)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(result["band0"], {
            "transfer": "tail", "logger_return": "original_caller_ra",
            "line": 0x232B, "callback_completed": True,
        })
        self.assertEqual(result["force"], {
            "transfer": "returning_call", "logger_return": "native_log_link",
            "implementation_return": "original_caller_ra", "boolean_string": "false",
            "callback_completed": True,
        })

    def test_band_tail_is_not_a_linking_call_or_a_dispatcher_return(self):
        self._reject_changes("band0", (
            (0, {"ra": 0x84044AB0}),
            (1, {"source_pc": 0x8400DB06}),
            (1, {"target_pc": 0x840048F8}),
            (1, {"ra": 0x8400DCDA}),  # a hypothetical link at the band jump
            (2, {"resume_pc": 0x8400DCDA}),
            (2, {"resume_pc": 0x84044AB0}),
            (3, {"resume_pc": 0x8400FF94}),
        ))

    def test_force_requires_both_the_log_resume_and_the_original_caller_resume(self):
        self._reject_changes("force", (
            (0, {"ra": 0x8400DB0A}),
            (3, {"source_pc": 0x8400DB2E}),  # not the error tail
            (3, {"target_pc": 0x840048F8}),
            (3, {"ra": 0x8400FF18}),
            (4, {"resume_pc": 0x8400FF18}),
            (7, {"source_pc": 0x8400DB2E}),
            (7, {"resume_pc": 0x8400DB0A}),
            (8, {"resume_pc": 0x8400FF18}),
        ))

    def test_argument_line_and_native_string_identity(self):
        self._reject_changes("band0", (
            (1, {"a0": 0x8401CA89}),
            (1, {"a1": 0x8401C159}),
            (1, {"a2": 0x232A}),
            (1, {"a2": None}),
        ))
        self._reject_changes("force", (
            (3, {"a0": 0x8401C9BD}),
            (3, {"a1": 0x8401C9AC}),  # native true object, not the normal false object
        ))
        check(self.band, _changed(self.force, 3, a2=0x232B))  # unused by force

    def test_scalar_byte_width_identity_value_and_site_are_independent(self):
        self._reject_changes("force", (
            (0, {"a0": False}), (0, {"a0": 1}),
            (1, {"operation": "load"}),
            (6, {"site_pc": 0x8400DB0A}),  # second read cannot stand in for the third
        ))
        self._reject_changes("force", (
            (index, change)
            for index in (1, 2, 5, 6)
            for change in ({"address": 0x3E902A79}, {"width_bytes": 4}, {"value": 1})
        ))

    def test_missing_or_extra_observations_do_not_pass(self):
        for index in range(len(self.band)):
            with self.subTest(missing_band=index), self.assertRaises(DiagnosticMismatch):
                check(self.band[:index] + self.band[index + 1:], self.force)
        for index in range(len(self.force)):
            with self.subTest(missing_force=index), self.assertRaises(DiagnosticMismatch):
                check(self.band, self.force[:index] + self.force[index + 1:])
        extra_log = replace(self.force[3], order=150)
        with self.assertRaises(DiagnosticMismatch):
            check(self.band, self.force[:4] + (extra_log,) + self.force[4:])

    def test_observed_order_not_roles_alone_controls_acceptance(self):
        self._reject_changes("band0", (
            (0, {"order": False}),
            (3, {"order": 15}),  # callback completed before logger returned
        ))
        self._reject_changes("force", (
            (1, {"order": 121}),  # store after first read
            (2, {"order": 141}),  # first read after logger entry
            (5, {"order": 159}),  # second read before logger return
            (5, {"order": 160}),  # return cut cannot double as memory access
            (6, {"order": 169}),  # third read before second read
            (7, {"order": 179}),  # ret before third read
            (8, {"order": 194}),  # completion before normal ret
        ))


if __name__ == "__main__":
    unittest.main()
