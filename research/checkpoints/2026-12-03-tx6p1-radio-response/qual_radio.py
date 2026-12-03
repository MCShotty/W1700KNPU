"""Validate normalized replay metadata without inferring device execution."""
import re

_ACCEPTED = ([2], [44], True)
_INITIAL = {
    "accepted": _ACCEPTED,
    "stale-then-accepted": ([-11, 2], [44, 44], True),
    "short-then-accepted": ([2], [40, 41, 43, 44], True),
    "already-loaded": ([1], [44], False),
    "denied": ([0], [44], False),
    "patch-release": _ACCEPTED,
    "patch-release-denied": _ACCEPTED,
}
_RELEASE = {"patch-release": 3, "patch-release-denied": 0}
_SHARED = ("wire_hash", "source_lock", "rom_sha256")
_ROW_FIELDS = {*_SHARED, "mode", "result_hash", "parser_results", "ingress_lengths",
               "requests_file", "patch_check", "download_cmd", "next_request_seq",
               "physical_reply", "physical_irq", "transfer"}
_TRANSFER_FIELDS = {"bytes", "sha256", "chunk_lengths", "chunk_hashes", "radio_parses",
                    "wm_cids", "wm_seqs", "release_status", "next_file", "linux_file_released",
                    "fwdl_consumer_idx", "physical_completion"}
_CHUNKS = [4096] * 9 + [192]
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _fields(obj, keys, where):
    if type(obj) is not dict or any(type(k) is not str for k in obj) or obj.keys() != keys:
        raise ValueError(f"{where}: unexpected or missing fields")


def _check(obj, where, **expected):
    for key, want in expected.items():
        got = obj[key]
        if (type(got) is not type(want)
                or (type(want) is list and any(type(x) is not int for x in got))
                or got != want):
            raise ValueError(f"{where}.{key}: invalid value")


def _hash(value, where):
    if type(value) is not str or not _SHA256.fullmatch(value):
        raise ValueError(f"{where}: expected lowercase SHA256")
    return value


def qualify_runs(rows: dict[str, dict]) -> dict:
    """Return the queued-payload summary or raise ValueError on invalid metadata."""
    _fields(rows, _INITIAL.keys(), "profiles")
    results, sources, payloads = set(), set(), set()
    for profile, (parses, lengths, request) in _INITIAL.items():
        row = rows[profile]
        _fields(row, _ROW_FIELDS, profile)
        _check(row, profile, mode="native-reset", parser_results=parses, ingress_lengths=lengths,
               requests_file=request, patch_check=0 if request else None,
               download_cmd=5 if request else None, next_request_seq=2 if request else None,
               physical_reply=False, physical_irq=False)
        results.add(_hash(row["result_hash"], f"{profile}.result_hash"))
        sources.add(tuple(_hash(row[k], f"{profile}.{k}") for k in _SHARED))
        if profile not in _RELEASE:
            _check(row, profile, transfer=None)
            continue
        where, transfer, status = f"{profile}.transfer", row["transfer"], _RELEASE[profile]
        _fields(transfer, _TRANSFER_FIELDS, where)
        _check(transfer, where, bytes=sum(_CHUNKS), chunk_lengths=_CHUNKS,
               radio_parses=[2, 0, 0, status], wm_cids=[5, 7, 16], wm_seqs=[2, 13, 14],
               release_status=status, next_file="mediatek/mt7996/mt7996_wm.bin" if status == 3 else None,
               linux_file_released=True, fwdl_consumer_idx=0, physical_completion=False)
        hashes = transfer["chunk_hashes"]
        if type(hashes) is not list or len(hashes) != len(_CHUNKS):
            raise ValueError(f"{where}.chunk_hashes: invalid list")
        payloads.add((_hash(transfer["sha256"], f"{where}.sha256"),
                      tuple(_hash(h, f"{where}.chunk_hashes[{i}]") for i, h in enumerate(hashes))))

    if len(results) != len(_INITIAL) or len(sources) != 1 or len(payloads) != 1:
        raise ValueError("duplicate result_hash or inconsistent wire/source/ROM/payload hashes")
    return {"profiles": len(_INITIAL), **dict(zip(_SHARED, sources.pop())),
            "queued_payload_sha256": payloads.pop()[0], "queued_bytes": sum(_CHUNKS),
            "chunks": len(_CHUNKS), "physical_reply": False, "physical_completion": False}
