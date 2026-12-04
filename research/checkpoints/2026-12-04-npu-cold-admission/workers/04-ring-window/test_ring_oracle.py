"""Deterministic, host-only C/Python differential vectors. No captured inputs."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
PAGE = 0x1000
LENGTHS = (0x34000, 0x1A000, 0x3000, 0x3000)  # s2:56-58, bytes
MB = (0x87100100, 0x100)
SELECTED = (0x87000000, 0x87034000, 0x87068000, 0x8706B000, 1024, 512)
SPACED = (0x87010000, 0x87050000, 0x87090000, 0x870C0000, 1024, 512)
OK = ("ok", -1, -1)


def edit(words, slot, value):
    return words[:slot] + (value,) + words[slot + 1:]


RETAIL = edit(SELECTED, 5, 1024)  # only the TX1 count from s6:1567
MOVED = edit(SELECTED, 3, 0x8706C000)  # still valid with the same mailbox


def geometry_cases():
    yield "selected", MB, SELECTED, OK
    yield "moved-selected", MB, MOVED, OK
    yield "retail-tx1", MB, RETAIL, ("tx-count", 1, -1)
    yield "wrong-tx0", MB, edit(SELECTED, 4, 512), ("tx-count", 0, -1)
    yield "request-size", (MB[0], 252), SELECTED, ("request-size", -1, -1)
    yield "request-align", (MB[0] + 2, 256), SELECTED, ("request-align", -1, -1)
    yield "request-page-exact", (0x87100F00, 256), SELECTED, OK
    yield "request-page-plus-word", (0x87100F04, 256), SELECTED, ("request-page", -1, -1)

    low_rings = (0x80001000, 0x80035000, 0x80069000, 0x8006C000, 1024, 512)
    yield "request-raw-low", (0x80000000, 256), low_rings, OK
    yield "request-before-raw", (0x7FFFFF00, 256), low_rings, ("request-window", -1, -1)
    high_rings = (0xBFF00000, 0xBFF34000, 0xBFFF9000, 0xBFFFC000, 1024, 512)
    yield "request-raw-end", (0xBFFFFF00, 256), high_rings, OK
    yield "request-raw-end-plus-word", (0xBFFFFF04, 256), high_rings, ("request-window", -1, -1)
    end_rings = (0xBFF00000, 0xBFF34000, 0xBFFFA000, 0xBFFFD000, 1024, 512)
    yield "ring-raw-end", (0xBF000100, 256), end_rings, OK
    yield "ring-raw-end-plus-page", (0xBF000100, 256), edit(end_rings, 3, 0xBFFFE000), ("pool-end", 3, -1)
    yield "ring-below-pool", MB, edit(SELECTED, 0, 0x86FFF000), ("pool-low", 0, -1)
    yield "ring-at-next-pool", MB, edit(SELECTED, 3, 0x88000000), ("pool-end", 3, -1)
    yield "ring-end-wider-than-u32", MB, edit(SELECTED, 3, 0xFFFFF000), ("pool-end", 3, -1)

    for i, length in enumerate(LENGTHS):
        last = 0x88000000 - length
        yield f"pool-end-exact-{i}", MB, edit(SELECTED, i, last), OK
        yield f"pool-end-plus-page-{i}", MB, edit(SELECTED, i, last + PAGE), ("pool-end", i, -1)
        yield f"ring-align-{i}", MB, edit(SELECTED, i, SELECTED[i] + 4), ("ring-align", i, -1)

    yield "touch-mailbox-before", MB, edit(SELECTED, 3, 0x870FD000), OK
    yield "touch-mailbox-after", MB, edit(SELECTED, 3, 0x87101000), OK
    yield "cross-mailbox-from-below", MB, edit(SELECTED, 3, 0x870FE000), ("mailbox", 3, -1)
    yield "start-on-mailbox", MB, edit(SELECTED, 3, 0x87100000), ("mailbox", 3, -1)

    # Space the fixed rings so no third ring can account for the rejection.
    for i in range(4):
        for j in range(i):
            edge = SPACED[j] + LENGTHS[j]
            yield f"touch-{i}-{j}", MB, edit(SPACED, i, edge), OK
            yield f"overlap-{i}-{j}", MB, edit(SPACED, i, edge - PAGE), ("overlap", i, j)
    yield "reverse-address-touch", MB, edit(SPACED, 3, SPACED[2] - 3 * PAGE), OK
    yield "reverse-address-overlap", MB, edit(SPACED, 3, SPACED[2] - 2 * PAGE), ("overlap", 3, 2)


EPOCH = 7
OPEN_RUN = dict(action="run", tag=EPOCH, closed=0, request=EPOCH,
                released=EPOCH, armed=EPOCH, confirmed=None)
INSTALL = ("refresh-publish", 2, "ok")
UNSTABLE = ("window-unstable", 2, "ok")
BAD_COUNT = ("window-geometry", 2, "tx-count")
REFRESH_DRIFT = ("fault-refresh-drift", 2, None)
RUN_DRIFT = ("fault-run-drift", 1, None)
OPEN_FAULT = ("fault-open-state", 0, None)


def session_cases():
    # All phase fields are test-only transcript inputs, not barrier operations.
    yield "fresh-epoch", INSTALL, {}
    yield "reuse-cached-epoch", ("refresh-reuse", 2, "ok"), {"tag": EPOCH}
    yield "new-epoch-same-words", INSTALL, dict(epoch=8, tag=EPOCH)
    yield "new-epoch-changed-words", INSTALL, dict(epoch=8, tag=EPOCH, observed=MOVED, confirmed=MOVED)
    yield "same-epoch-stable-but-changed", REFRESH_DRIFT, dict(tag=EPOCH, observed=MOVED, confirmed=MOVED)
    yield "same-epoch-only-first-changed", REFRESH_DRIFT, dict(tag=EPOCH, observed=MOVED)
    yield "same-epoch-drift-before-geometry", REFRESH_DRIFT, dict(tag=EPOCH, observed=RETAIL)
    yield "stable-retail-count", BAD_COUNT, dict(observed=RETAIL, confirmed=RETAIL)
    yield "bad-first-before-unstable", BAD_COUNT, dict(epoch=8, tag=EPOCH, observed=RETAIL)

    # Each alternative base is still geometrically valid. The last two
    # alternatives change an entry count, so the comparison must see it too.
    alternatives = (0x87080000, 0x87035000, 0x87065000, 0x8706C000, 512, 1024)
    for slot, value in enumerate(alternatives):
        changed = edit(SELECTED, slot, value)
        yield f"new-epoch-confirm-changed-{slot}", UNSTABLE, dict(epoch=8, tag=EPOCH, confirmed=changed)
        yield f"same-epoch-confirm-changed-{slot}", REFRESH_DRIFT, dict(tag=EPOCH, confirmed=changed)
        yield f"run-drift-{slot}", RUN_DRIFT, {**OPEN_RUN, "observed": changed}

    yield "run-one-matching-sample", ("run-match", 1, None), OPEN_RUN
    yield "run-stale-epoch", ("fault-run-prerequisite", 0, None), {**OPEN_RUN, "epoch": 8}
    yield "run-session-mismatch", ("fault-run-prerequisite", 0, None), {**OPEN_RUN, "bound": 0}
    yield "run-binding-unavailable", ("unavailable-bound", 0, None), {**OPEN_RUN, "bound": None}
    yield "run-sample-unavailable", ("unavailable-samples", 0, None), {**OPEN_RUN, "observed": None}
    yield "refresh-session-mismatch", ("window-refresh-prerequisite", 0, None), {"bound": 0}
    yield "refresh-binding-unavailable", ("unavailable-bound", 0, None), {"bound": None}
    yield "refresh-first-unavailable", ("unavailable-samples", 0, None), {"observed": None}
    yield "refresh-confirm-unavailable", ("unavailable-samples", 0, None), {"confirmed": None}
    yield "other-does-not-check-geometry", ("window-other", 0, None), dict(action="other", observed=RETAIL)
    yield "open-without-cache", OPEN_FAULT, dict(closed=0)
    yield "refresh-while-open", ("window-refresh-prerequisite", 0, None), {**OPEN_RUN, "action": "refresh"}
    for field in ("request", "released", "armed"):
        yield f"open-with-wrong-{field}", OPEN_FAULT, {**OPEN_RUN, field: 6}
    for field in ("active", "afault", "bfault"):
        yield f"window-before-open-check-{field}", ("window-busy-or-fault", 0, None), {"closed": 0, field: 1}


def vector_argv(*fields):
    return ["-" if x is None else hex(x) if isinstance(x, int) else x for x in fields]


def sample_fields(words):
    return (None,) if words is None else words


class Differential(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="ring-oracle-")
        cls.addClassCleanup(tmp.cleanup)
        cls.binary = Path(tmp.name) / "ring_oracle"
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run([*cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                        str(HERE / "ring_oracle.c"), "-o", str(cls.binary)], check=True)

    def agree(self, *fields):
        args = vector_argv(*fields)
        c = json.loads(subprocess.check_output([str(self.binary), *args], text=True))
        py = json.loads(subprocess.check_output([sys.executable, str(HERE / "ring_oracle.py"), *args], text=True))
        self.assertEqual(c, py)
        return c

    def test_geometry(self):
        for name, mailbox, words, diagnosis in geometry_cases():
            with self.subTest(case=name):
                out = self.agree("geom", *mailbox, *words)
                self.assertEqual((out["code"], out["ring"], out["peer"]), diagnosis)
                self.assertEqual(out["tx_counts"], list(words[4:]))
                self.assertEqual(out["request"], [mailbox[0], sum(mailbox)])
                self.assertEqual(out["ranges"], [[a, a + n] for a, n in zip(words, LENGTHS)])
                if name == "selected":
                    self.assertEqual(out["pool"], [0x87000000, 0x88000000])
                    self.assertEqual(out["mailbox_page"], [0x87100000, 0x87101000])
                if name == "ring-raw-end":
                    self.assertEqual(out["ranges"][3], [0xBFFFD000, 0xC0000000])
                    self.assertEqual(out["aliases"][3], [0x7FFFD000, 0x80000000])
                if name in ("ring-raw-end-plus-page", "ring-end-wider-than-u32"):
                    self.assertIsNone(out["aliases"][3])

    def assert_step(self, expected, *, action="refresh", epoch=EPOCH, tag=0,
                    observed=SELECTED, confirmed=SELECTED, closed=1, request=None,
                    released=0, armed=0, bound=1, active=0, afault=0, bfault=0):
        saved = SELECTED if tag else None
        out = self.agree("step", action, epoch, tag, *MB, active, afault, bfault, closed,
                         epoch if request is None else request, released, armed, bound,
                         *sample_fields(saved), *sample_fields(observed), *sample_fields(confirmed))
        code, samples, geom = expected
        events = []
        if code == "refresh-publish":
            # Golden publication values for the two selected layouts, not from either oracle.
            cells = (0x3E904718, 0x3E904714, 0x3E904710, 0x3E90470C, 0x3E904728, 0x3E904724)
            rx1 = {SELECTED: 0x4706B000, MOVED: 0x4706C000}[observed]
            values = (0x47000000, 0x47034000, 0x47068000, rx1, 1024, 512)
            events = [["save-raw"], *[["write32", a, v] for a, v in zip(cells, values)],
                      ["fence", "iorw", "iorw"], ["write8", 0x3E90472C, 1], ["cache-epoch", epoch]]
            tag, saved = epoch, observed
        self.assertEqual(out, dict(code=code, samples=samples, geometry=geom, cached_epoch=tag,
                                   saved=None if saved is None else list(saved), events=events))

    def test_session_stability(self):
        for name, expected, fields in session_cases():
            with self.subTest(case=name):
                self.assert_step(expected, **fields)


if __name__ == "__main__":
    unittest.main()
