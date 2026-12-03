import unittest

from qual_radio import qualify_runs


def sha(n):
    return f"{n:064x}"


def fixture():
    rows = {}
    for i, (name, parses, lengths, request) in enumerate((
        ("accepted", [2], [44], True),
        ("stale-then-accepted", [-11, 2], [44, 44], True),
        ("short-then-accepted", [2], [40, 41, 43, 44], True),
        ("already-loaded", [1], [44], False),
        ("denied", [0], [44], False),
        ("patch-release", [2], [44], True),
        ("patch-release-denied", [2], [44], True),
    ), 1):
        rows[name] = dict(mode="native-reset", result_hash=sha(i), wire_hash=sha(11),
                          source_lock=sha(12), rom_sha256=sha(13), parser_results=parses,
                          ingress_lengths=lengths, requests_file=request,
                          patch_check=0 if request else None, download_cmd=5 if request else None,
                          next_request_seq=2 if request else None, physical_reply=False,
                          physical_irq=False, transfer=None)
    for name, status in (("patch-release", 3), ("patch-release-denied", 0)):
        rows[name]["transfer"] = dict(
            bytes=37056, sha256=sha(14), chunk_lengths=[4096] * 9 + [192],
            chunk_hashes=[sha(i) for i in range(20, 30)], radio_parses=[2, 0, 0, status],
            wm_cids=[5, 7, 16], wm_seqs=[2, 13, 14], release_status=status,
            next_file="mediatek/mt7996/mt7996_wm.bin" if status else None,
            linux_file_released=True, fwdl_consumer_idx=0, physical_completion=False)
    return rows


class QualificationTest(unittest.TestCase):
    def test_summary(self):
        result = qualify_runs(fixture())
        self.assertEqual(result, dict(
            profiles=7, wire_hash=sha(11), source_lock=sha(12), rom_sha256=sha(13),
            queued_payload_sha256=sha(14), queued_bytes=37056, chunks=10,
            physical_reply=False, physical_completion=False))
        self.assertIs(result["physical_reply"], False)
        self.assertIs(result["physical_completion"], False)

    def test_rejects_bad_evidence(self):
        missing = object()
        for path, value in (
            (("accepted", "physical_reply"), 0),
            (("denied", "parser_results", 0), False),
            (("accepted", "patch_check"), False),
            (("stale-then-accepted", "parser_results"), [2]),
            (("short-then-accepted", "parser_results"), [-11, 2]),
            (("short-then-accepted", "ingress_lengths", 2), 42),
            (("patch-release", "transfer", "chunk_lengths", -1), 191),
            (("patch-release-denied", "transfer", "next_file"), "mediatek/mt7996/mt7996_wm.bin"),
            (("patch-release-denied", "transfer", "chunk_hashes", 0), sha(31)),
            (("patch-release-denied", "transfer", "sha256"), sha(31)),
            (("patch-release-denied", "transfer", "release_status"), False),
            (("patch-release-denied", "transfer"), fixture()["patch-release"]["transfer"]),
            (("denied", "requests_file"), True),
            (("denied", "patch_check"), missing),
            (("denied", "mode"), "replayed-prefix"),
            (("already-loaded", "source_lock"), sha(31)),
            (("stale-then-accepted", "result_hash"), sha(1)),
            (("accepted", "result_hash"), "A" * 64),
        ):
            rows = target = fixture()
            for part in path[:-1]:
                target = target[part]
            if value is missing:
                del target[path[-1]]
            else:
                target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                qualify_runs(rows)
