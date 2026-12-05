"""Original capture qualification and read-only, metadata-only controls."""
import copy
import json
import unittest

from command_returns import EvidenceError, check, check_window, classify, read_inputs


class CapturedCommandReturns(unittest.TestCase):
    def test_real_positive(self):
        result = check()  # The actual reports under W29_HERE are required.
        self.assertEqual(result["commands_by_cohort"], {"parent": 6, "child": 6})
        self.assertIn("reply-store", result["guest_reply_publication"])
        self.assertIn("modeled bus-return", result["bus_completion"])
        self.assertEqual(result["checked_status"], {
            "command": "airoha_npu_wlan_cmd_with_retry",
            "event": "regmap-status",
            "flag_reads_per_command_after_bus_return": [7],
        })
        ret = result["host_return"]
        self.assertEqual(ret["caller"], "airoha_npu_wlan_init_memory")
        self.assertEqual(ret["status"], 0)
        self.assertIs(ret["caller_resumed_at_link"], True)
        self.assertIs(ret["return_sp_matches_entry"], True)
        self.assertEqual(result["post_reply_source_reads"], {
            "observed_count": 0,
            "scope": "CPU instructions in the 12-byte shared source after bus return until command caller resumes",
            "includes_modeled_kernel_memcpy": False,
        })
        self.assertEqual(result["returned_bytes"]["bytes"], 12)
        self.assertIs(result["returned_bytes"]["identical_by_recorded_sha256"], True)
        self.assertEqual(result["delay_entries_by_cohort"], {"parent": 60, "child": 60})
        self.assertIs(result["new_messages"], False)
        self.assertEqual(result["physical_retirement"], "not established")
        json.dumps(result, allow_nan=False)

    def test_actual_metadata_join_controls(self):
        completion, delivery, provider = read_inputs()
        for label, d, p in (("DELIVERY", delivery + b"\n", provider),
                            ("PROVIDER", delivery, provider + b"\n")):
            with self.subTest(label=label):
                # Even a JSON-equivalent byte edit breaks the original file binding.
                with self.assertRaisesRegex(EvidenceError, label + ": original SHA-256"):
                    classify(completion, d, p)

        wrong_frame = copy.deepcopy(completion)
        rows = wrong_frame["cohorts"]["child"]
        rows[1]["bus_reply"] = rows[0]["bus_reply"]
        with self.assertRaisesRegex(EvidenceError, r"HOST_COMPLETION\.child/32\.bus_reply"):
            classify(wrong_frame, delivery, provider)

        for key, value in (("includes_modeled_kernel_memcpy", True),
                           ("buffer_read_scope", "all CPU instructions"),
                           ("new_messages", True), ("physical", True)):
            with self.subTest(key=key):
                with self.assertRaisesRegex(EvidenceError, r"HOST_COMPLETION\." + key):
                    classify(dict(completion, **{key: value}), delivery, provider)


class MetadataOnlyWindow(unittest.TestCase):
    def test_missing_or_disagreeing_observation_fails_closed(self):
        # Isolated metadata for the window checker, not a substitute for check().
        command = "airoha_npu_wlan_cmd_with_retry"
        pc, link, sp = 302004008, 302004908, 1096871520
        token = "a" * 64  # Opaque digest token, no frame data.
        row = dict(api=18, entry=pc, link=link, sp=sp, phase="replied", bus_reply=token,
                   events=["bus-return", "regmap-status", "command-ret", "caller-resume"],
                   post_reply_flag_reads=[7], post_reply_source_reads=[],
                   real_return=[302004172, link, sp, 0], resume=link, delay_entries=10)

        def qualify(metadata):
            check_window(metadata, api=18, context=[command, pc, link, sp], reply_sha256=token)

        qualify(row)
        for key in ("real_return", "resume", "post_reply_flag_reads", "post_reply_source_reads"):
            with self.subTest(missing=key):
                incomplete = dict(row)
                del incomplete[key]
                with self.assertRaisesRegex(EvidenceError, r"\." + key):
                    qualify(incomplete)

        controls = (
            ("real_return", []),
            ("real_return", [302004168, link, sp, 0]),  # Another word in the same function.
            ("real_return", [302004172, link + 4, sp, 0]),
            ("real_return", [302004172, link, sp + 16, 0]),
            ("real_return", [302004172, link, sp, False]),
            ("resume", link + 4),
            ("post_reply_flag_reads", []),
            ("post_reply_flag_reads", [7.0]),
            ("post_reply_source_reads", None),
            ("post_reply_source_reads", ["one observed read"]),
            ("events", row["events"][1:]),  # No observed bus return.
            ("events", row["events"][1::-1] + row["events"][2:]),  # Status too early.
            ("bus_reply", "b" * 64),
        )
        for key, value in controls:
            with self.subTest(field=key, value=value):
                with self.assertRaisesRegex(EvidenceError, r"\." + key):
                    qualify(dict(row, **{key: value}))


if __name__ == "__main__":
    unittest.main()
