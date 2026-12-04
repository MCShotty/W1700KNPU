"""Read-only W1700K snapshot classifier. See phase-field-schema.md.

Results are source branch predictions on frozen input, not hardware witnesses.
The module does not acquire snapshots, encode requests, or write state.
"""
from collections.abc import Mapping

WORKERS = 8
DOMAINS = ("INGRESS", "COPY", "PPE_TUNNEL", "WIFI_DMA", "IRQ_PUBLICATION")
MAX_WORD = (1 << 32) - 1
POOL_BYTES = 16 << 20
PAGE = 4096
RING_BYTES = (1024 * 208, 512 * 208, 512 * 24, 512 * 24)
_ARRAY_LEN = {"parked": WORKERS, "ready": WORKERS, "drained": len(DOMAINS),
              "deferred": 6, "base": 4, "tx_count": 2}


def _label(path):
    return "".join(f"[{p}]" if isinstance(p, int) else ("." if i else "") + p
                   for i, p in enumerate(path))


class _Gap(Exception):
    def __init__(self, path, kind="UNOBSERVED"):
        self.report = {"field": _label(path), "kind": kind}
        super().__init__(self.report["field"])


class _View:
    def __init__(self, snapshot):
        self.snapshot = snapshot

    def _get(self, path):
        node = self.snapshot
        for i, key in enumerate(path):
            if node is None:
                break
            if isinstance(key, int):
                size = _ARRAY_LEN[path[i - 1]]
                if not isinstance(node, (list, tuple)) or len(node) != size:
                    raise ValueError(f"{_label(path[:i])}: expected {size} slots")
                node = node[key]
            else:
                if not isinstance(node, Mapping):
                    raise ValueError(f"{_label(path[:i])}: expected object")
                node = node.get(key)
        if node is None:
            raise _Gap(path)
        return node

    def u(self, *path):
        value = self._get(path)
        high = 255 if path == ("native", "mode") else MAX_WORD
        if type(value) is not int or not 0 <= value <= high:
            raise ValueError(f"{_label(path)}: expected unsigned integer <= {high}")
        return value

    def tag(self, *path):
        value = self._get(path)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{_label(path)}: expected nonempty iteration tag")
        return value


def _maybe(check):
    try:
        return check()
    except _Gap:
        return None


def _poll(s, hart):
    # s4:63–83; ack_path describes the branch, not a write performed here.
    u = s.u
    epoch = _maybe(lambda: u("barrier", "request"))

    def result(action, reason, ack=False, gap=None):
        return {"epoch": epoch, "action": action, "reason": reason,
                "park_ack_path": ack, "gap": gap}

    try:
        if hart >= WORKERS:
            return result("FAULT", "INVALID_HART")
        if epoch is None:
            raise _Gap(("barrier", "request"))
        if not epoch:
            return result("FAULT", "ZERO_REQUEST")
        if u("barrier", "fault"):
            return result("FAULT", "BARRIER_FAULT_LATCHED")
        if u("barrier", "released") != epoch:
            return result("PARK", "UNRELEASED", True)
        if u("barrier", "ready", hart) != epoch:
            return result("REFRESH", "NOT_READY")
        if u("barrier", "armed") != epoch:
            return result("PARK", "NOT_ARMED")
        return result("RUN", "READY_AND_ARMED")
    except _Gap as gap:
        return result("UNKNOWN", "INSUFFICIENT_EVIDENCE", None, gap.report)


def _relation(value, epoch):
    if value is None:
        return "UNOBSERVED"
    if value == 0:
        return "UNRECORDED"
    if epoch is None:
        return "UNRESOLVED_EPOCH"
    if epoch == 0:
        return "NO_CURRENT_EPOCH"
    return "MATCH" if value == epoch else "WRONG_EPOCH"


def _barrier(s):
    u = s.u
    epoch = _maybe(lambda: u("barrier", "request"))
    released = _maybe(lambda: u("barrier", "released"))
    if epoch == 0:
        generation = "NO_EPOCH"
    elif epoch is None or released is None:
        generation = "UNKNOWN"
    elif epoch == released:
        generation = "RELEASED"
    elif epoch == 1 and released == 0:
        generation = "INITIAL_UNRELEASED"
    else:
        generation = "UNRELEASED"

    def slots(name, size, target):
        return all(u("barrier", name, i) == target for i in range(size))

    def stopped():
        return bool(u("barrier", "request") and not u("barrier", "fault")
                    and u("barrier", "released") != epoch)

    def parked():
        # Final stopped() rechecks in C see the same words in this model.
        return stopped() and slots("parked", WORKERS, epoch)

    def reclaimable():
        return parked() and slots("drained", len(DOMAINS), epoch)

    def arm_checks():
        return bool(u("barrier", "request") and not u("barrier", "fault")
                    and u("barrier", "released") == epoch
                    and u("barrier", "prepared") == epoch
                    and slots("ready", WORKERS, epoch))

    def init_shape():
        return (u("barrier", "request") == 1
                and all(not u("barrier", key) for key in ("released", "armed", "prepared", "fault"))
                and slots("parked", WORKERS, 0) and slots("ready", WORKERS, 0)
                and slots("drained", len(DOMAINS), 0) and u("admission", "closed") == 1
                and all(not u("admission", key) for key in ("active", "fault", "nonce_lo", "nonce_hi"))
                and all(not u("admission", "deferred", i) for i in range(6)))

    def evidence(*path):
        value = _maybe(lambda: u("barrier", *path))
        return {"word": value, "status": _relation(value, epoch)}

    return {
        "epoch": epoch, "generation": generation, "cold_init_shape": _maybe(init_shape),
        "stopped": _maybe(stopped), "workers_parked": _maybe(parked),
        "reclaimable_words": _maybe(reclaimable),
        "release_checks": _maybe(lambda: reclaimable() and u("barrier", "prepared") == epoch),
        "arm_checks": _maybe(arm_checks),
        "control_epochs": {k: evidence(k) for k in ("released", "prepared", "armed")},
        "parked": [evidence("parked", i) for i in range(WORKERS)],
        "ready": [evidence("ready", i) for i in range(WORKERS)],
        "domains": {k: evidence("drained", i) for i, k in enumerate(DOMAINS)},
    }


def _running(s):
    # s6:11–20; this is not a barrier poll and includes prepared.
    u = s.u
    epoch = u("barrier", "request")
    return bool(epoch and not u("barrier", "fault") and u("barrier", "released") == epoch
                and u("barrier", "prepared") == epoch and u("barrier", "armed") == epoch
                and u("barrier", "ready", 0) == epoch)


def _pending(s):
    return any(s.u("admission", "deferred", i) for i in range(6))


def _admission(s):
    u = s.u

    def legacy():
        if u("admission", "fault") or u("admission", "closed") or not _running(s):
            return "DENIED"
        return "OVERFLOW_FAULT" if u("admission", "active") == MAX_WORD else "ELIGIBLE"

    return {
        "closed": _maybe(lambda: bool(u("admission", "closed"))),
        "pending": _maybe(lambda: _pending(s)),
        "running_words": _maybe(lambda: _running(s)),
        "open_checks": _maybe(lambda: not u("admission", "fault") and not u("admission", "active")
                              and not _pending(s) and _running(s)),
        "legacy_begin": _maybe(legacy),
    }


def _unbound(s):
    """First failing bound() clause, or None if they all pass (s3:41–54)."""
    u = s.u
    if u("bootstrap", "magic") != u("profile", "bootstrap_magic"):
        return "bootstrap.magic"
    for key in ("failed", "inflight"):
        if u("bootstrap", key):
            return "bootstrap." + key
    if u("bootstrap", "step") != u("profile", "bootstrap_steps"):
        return "bootstrap.step"
    for key in ("failed", "inflight"):
        if u("cold", key):
            return "cold." + key
    if (u("cold", "completed") & 0x18) != 0x18:
        return "cold.completed.endpoint_bits"
    base = u("cold", "endpoint_base")
    if not base or base & (PAGE - 1) or base >= 0xC0000000:
        return "cold.endpoint_base"
    size = u("cold", "endpoint_bytes")
    if size < 0xD45CC or size & (PAGE - 1) or size > 0xC0000000 - base:
        return "cold.endpoint_bytes"
    for pair in ("boot", "nonce"):
        if not (u("session", pair + "_lo") or u("session", pair + "_hi")):
            return "session." + pair + ".zero"
    for left, right, words in (
        ("session", "cold", ("boot_lo", "boot_hi", "nonce_lo", "nonce_hi")),
        ("admission", "session", ("nonce_lo", "nonce_hi")),
    ):
        for word in words:
            if u(left, word) != u(right, word):
                return f"{left}.{word}!={right}.{word}"
    return None


def _ring_word(s, role, field, i, epoch):
    # These are collector-provenance checks, NOT checks made by firmware.
    if role != "saved":
        path = ("gate", role, "epoch")
        if s.u(*path) != epoch:
            raise _Gap(path, "STALE_SAMPLE_EPOCH")
        path = ("gate", role, "iteration")
        if s.tag(*path) != s.tag("gate", "iteration"):
            raise _Gap(path, "STALE_SAMPLE_ITERATION")
    return s.u("gate", role, field, i)


def _different(s, first, second, epoch):
    for field, size in (("base", 4), ("tx_count", 2)):
        for i in range(size):
            if _ring_word(s, first, field, i, epoch) != _ring_word(s, second, field, i, epoch):
                return f"{first}.{field}[{i}]!={second}.{field}[{i}]"
    return None


def _invalid_geometry(s, epoch):
    """First failed valid(&observed) clause (s3:56–81)."""
    u = s.u
    size = u("bootstrap", "request_region", "bytes")
    if size != 256:
        return "request_region.bytes"
    base = u("bootstrap", "request_region", "base")
    pool, mailbox = base & ~(POOL_BYTES - 1), base & ~(PAGE - 1)
    if not 0x80000000 <= base <= 0xC0000000 - 256:
        return "request_region.range"
    if base & 3:
        return "request_region.alignment"
    if base - mailbox > PAGE - size:
        return "request_region.page_fit"
    for i, want in enumerate((1024, 512)):
        if _ring_word(s, "observed", "tx_count", i, epoch) != want:
            return f"tx_count[{i}]"
    spans = []
    for i, length in enumerate(RING_BYTES):
        start = _ring_word(s, "observed", "base", i, epoch)
        if start & (PAGE - 1):
            return f"base[{i}].alignment"
        if start < pool or start - pool > POOL_BYTES - length:
            return f"base[{i}].pool_bounds"
        end = start + length  # In range after the pool check; no uint32 wrap.
        if start < mailbox + PAGE and mailbox < end:
            return f"base[{i}].mailbox_overlap"
        for j, (lo, hi) in enumerate(spans):
            if start < hi and lo < end:
                return f"base[{i}].ring_overlap[{j}]"
        spans.append((start, end))
    return None


def _gate(s):
    u = s.u
    result = dict(phase="UNKNOWN", disposition="UNKNOWN", detail=None, gap=None,
                  poll=None, sample_path=[], cache_publication=None, ready_path=None)

    def done(phase, detail=None, disposition="IRQ_WINDOW"):
        result.update(phase=phase, detail=detail, disposition=disposition)
        for key in ("cache_publication", "ready_path"):
            if result[key] is None:
                result[key] = False
        return result

    def fault(phase, detail=None):
        return done(phase, detail, "FAULT_THEN_IRQ_WINDOW")

    try:
        if u("admission", "active"):
            return done("ACTIVE")
        if u("admission", "fault"):
            return done("ADMISSION_FAULT_LATCHED")
        if u("barrier", "fault"):
            return done("BARRIER_FAULT_LATCHED")
        closed = u("admission", "closed")
        if not closed:
            cached = u("gate", "cached")
            if not cached:
                return fault("OPEN_EPOCH_MISMATCH", "gate.cached")
            for key in ("request", "released", "armed"):
                if u("barrier", key) != cached:
                    return fault("OPEN_EPOCH_MISMATCH", "barrier." + key)

        polled = result["poll"] = _poll(s, 0)
        action, epoch = polled["action"], polled["epoch"]
        if action == "UNKNOWN":
            result["gap"] = polled["gap"]
            return result
        if action != "REFRESH":
            result.update(cache_publication=False, ready_path=False)
        if action == "PARK":
            return done("PARK_UNRELEASED" if polled["park_ack_path"] else "PARK_UNARMED")
        if action == "FAULT":
            return done("POLL_FAULT", polled["reason"])

        if action == "REFRESH":
            if not closed:
                return done("REFRESH_OPEN")
            bad = _unbound(s)
            if bad:
                return done("REFRESH_UNBOUND", bad)
            result["sample_path"].extend(("observed", "confirmed"))
            new_epoch = u("gate", "cached") != epoch
            if not new_epoch:
                result["cache_publication"] = False
                bad = (_different(s, "observed", "saved", epoch)
                       or _different(s, "confirmed", "saved", epoch))
                if bad:
                    return fault("REFRESH_RING_CHANGED", bad)
            bad = _invalid_geometry(s, epoch)
            if bad:
                return done("REFRESH_INVALID_RING", bad)
            bad = _different(s, "observed", "confirmed", epoch)
            if bad:
                return done("REFRESH_UNSTABLE", bad)
            result["cache_publication"] = new_epoch
            # s3:135 calls idle now. Its fault/active checks, re-poll and
            # refreshed() epoch rechecks see the same frozen control words.
            result["ready_path"] = not _pending(s)
            return done("REFRESH_READY_PATH" if result["ready_path"] else "REFRESH_DEFERRED")

        # RUN does not revalidate geometry, consult deferred bits, or open admission.
        if u("gate", "cached") != epoch:
            return fault("RUN_CACHE_EPOCH", "gate.cached")
        bad = _unbound(s)
        if bad:
            return fault("RUN_UNBOUND", bad)
        result["sample_path"].append("observed")
        bad = _different(s, "saved", "observed", epoch)
        if bad:
            return fault("RUN_RING_CHANGED", bad)
        return done("RUN_RETURN", disposition="RETURN_TO_WRAPPER")
    except _Gap as gap:
        result["gap"] = gap.report
        return result


def _native(s):
    u = s.u
    # Independent value tests reported in s9; not a native PC/path observer.
    return {
        "startup": _maybe(lambda: bool(u("native", "start")) and u("native", "mode") == 3
                          and bool(u("native", "service"))),
        "outer_mode": _maybe(lambda: u("native", "mode") == 3),
        "staging_feature": _maybe(lambda: u("native", "feature") == 1),
    }


def classify(snapshot: Mapping, *, hart: int = 0) -> dict:
    """Return independent barrier, gate, admission and native diagnostic views.

    Omitted/null is unavailable, never zero. Invalid accessed data raises
    ValueError (not a predicted firmware fault). The gate always uses hart 0.
    """
    if not isinstance(snapshot, Mapping):
        raise ValueError("snapshot must be an object")
    if type(hart) is not int or not 0 <= hart <= MAX_WORD:
        raise ValueError("hart must be a uint32")
    s = _View(snapshot)
    return {"poll": _poll(s, hart), "barrier": _barrier(s), "admission": _admission(s),
            "gate": _gate(s), "native": _native(s)}
