import json
import unittest

import actual


class ActualEvidenceTests(unittest.TestCase):
    def test_actual(self):
        result = actual.check()  # Missing mounts are failures, not skips.
        json.dumps(result, allow_nan=False)
        pci = result["nominal_pci"]
        self.assertEqual(pci["cohorts"], ["parent", "child"])
        self.assertEqual(pci["backend"], "modeled-logger")
        self.assertEqual(pci["band0"], {
            "transfer": "tail", "link_and_resume": "original_caller", "line": 9003,
        })
        self.assertEqual(pci["force"], {
            "transfer": "nested_call", "link_and_resume": "native_continuation",
            "argument": "false", "log_between_reads": [1, 2], "reads": 3,
        })
        self.assertEqual(result["isolated_cpu"], {
            "programs_per_image": 3, "calls_per_program": 6, "mailbox": False,
            "force_arguments": {"parent": ["false", "true"], "child": ["false", "true"]},
        })
        self.assertIs(result["logger_output_established"], False)
        self.assertIs(result["hardware_change_established"], False)

    def test_metadata_true_input_is_not_a_true_notice(self):
        # Invented metadata only; no fixtures from the local capture or mounts.
        pcs = (16, 20, 24, 28)

        def band(value):
            return {
                "function": "band0", "value": value, "before": value, "after": value,
                "accesses": [], "notice": {
                    "format": "%s L%d not support on eagle\n",
                    "argument": "wifi_mail_set_wait_npu_band0_on_cpu_wrapper",
                    "line": 9003, "link": actual._ISOLATED_BAND_LINK,
                },
            }

        def force(before, value, argument):
            return {
                "function": "force", "value": value, "before": before, "after": value,
                "accesses": [{"op": "write", "pc": pcs[0], "prior": before, "value": value}]
                + [{"op": "read", "pc": pc, "prior": value, "value": value} for pc in pcs[1:]],
                "notice": {"format": "isForceToCpu=%s\n", "argument": argument,
                           "line": None, "link": actual._FORCE_LINK},
            }

        program = {"initial": 0, "rows": [
            band(0), force(0, 0, "false"), force(0, 1, "true"),
            band(1), force(1, 1, "true"), force(1, 0, "false"),
        ]}
        self.assertEqual(actual._check_scalar_program(program, pcs), ["false", "true"])
        # Preserve the 1 inputs, matching byte accesses, and modeled link. A
        # false-only notice trace cannot establish both observed branches.
        for index in (2, 4):
            program["rows"][index]["notice"]["argument"] = "false"
        with self.assertRaisesRegex(actual.EvidenceMismatch, "isolated force literal notice"):
            actual._check_scalar_program(program, pcs)


if __name__ == "__main__":
    unittest.main()
