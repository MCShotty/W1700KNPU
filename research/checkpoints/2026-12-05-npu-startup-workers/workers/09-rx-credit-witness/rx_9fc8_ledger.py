"""Offline validator of one normalized 0x84009fc8 invocation (see README.md).

The caller supplies observations, not instructions. In particular a
model_dispose row closes an observation token only; it is not a native event,
a free-list operation, a drain witness, or permission to reuse an address.
"""

from bisect import bisect_left


ENTRY = 0x84009FC8
SLOTS = 0x400
BANK_BYTES = 0x8000
TOTAL = 2 * SLOTS
WORD_MASK = 0xFFFFFFFF
REFUSED = WORD_MASK
PACKET_MASK = 0x3FFFFFFF
PACKET_BYTES = 0x800
POOL = 0x3E902AB8
BANK_BASES = 0x3E901F28
FAIL_COUNT = 0x3E9046D4
OK_COUNT = 0x3E9046DC
RING_REG = 0x1FB50900
SKB = 0x84004C16
WARNING = "skbufid=%d index=%d maclloc failed\n"
_U32 = object()


class LedgerError(ValueError):
    """Missing, inconsistent, or out-of-scope observation."""


class _Cut(Exception):
    pass


class _Rows:
    def __init__(self, rows):
        self.rows = rows
        self.i = 0

    def fail(self, message):
        raise LedgerError(f"row {self.i}: {message}")

    def peek(self):
        if self.i == len(self.rows):
            self.fail("truncated ledger (missing observation or trailer)")
        row = self.rows[self.i]
        if (type(row) is not dict or type(row.get("seq")) is not int
                or row["seq"] != self.i or type(row.get("kind")) is not str):
            self.fail("expected a record with the next contiguous seq and a kind")
        return row

    def take(self, kind, **fields):
        row = self.peek()
        if row["kind"] != kind:
            self.fail(f"expected {kind}, got {row['kind']!r}")
        if set(row) != (fields.keys() | {"seq", "kind"}):
            self.fail(f"wrong fields for {kind}; expected {', '.join(fields)}")
        for key, want in fields.items():
            got = row[key]
            if want is _U32:
                if type(got) is not int or not 0 <= got <= WORD_MASK:
                    self.fail(f"{kind}.{key} is not a u32")
            elif type(got) is not type(want) or got != want:
                self.fail(f"{kind}.{key}: expected {want!r}, got {got!r}")
        self.i += 1
        return row

    def native(self, kind, pc, **fields):
        if self.peek()["kind"] == "stop":
            raise _Cut(pc)
        return self.take(kind, pc=pc, **fields)

    def read(self, pc, addr, value=_U32):
        return self.native("read", pc, addr=addr, width=4, value=value)["value"]

    def write(self, pc, addr, value):
        return self.native("write", pc, addr=addr, width=4, value=value)["seq"]


class _Invocation:
    def __init__(self):
        self.base = None
        self.banks = [dict(count_write_seq=None, index_write_seq=None) for _ in range(2)]
        self.credits = {}
        self.refusals = []
        self.ids = set()
        self.packet_offsets = []
        self.in_flight = None
        self.enable_seq = None
        self.return_seq = None

    def bind_packet(self, word, seq):
        # Check the 2 KiB windows in the encoded 30-bit namespace, not a
        # physical address map. Two distinct raw IDs can encode the same word.
        start = word & PACKET_MASK
        offsets = self.packet_offsets
        i = bisect_left(offsets, start)
        if offsets:
            if (((start - offsets[i - 1]) & PACKET_MASK) < PACKET_BYTES
                    or ((offsets[i % len(offsets)] - start) & PACKET_MASK) < PACKET_BYTES):
                raise LedgerError(f"row {seq}: duplicate or overlapping packet ownership")
        offsets.insert(i, start)

    def observe(self, r, planned):
        # s3:85-114. Base/config writes precede even the readiness poll;
        # neither those nor the SRAM bank-base stores count as publication.
        old = r.read(0x84009FCC, 0x1FB54710)
        r.write(0x84009FF2, 0x1FB54710, old | 0x80000000)
        r.native("call", 0x84009FFA, target=0x84005200, a0=0x182)
        self.base = r.native("helper_return", 0x84009FFE, target=0x84005200, a0=_U32)["a0"]
        if self.base % 4 or self.base + 2 * BANK_BYTES > WORD_MASK + 1:
            raise LedgerError("getter returned a non-word-aligned or wrapping descriptor arena")
        for bank, (base_pc, load_pc, store_pc) in enumerate((
            (0x8400A00E, 0x8400A012, 0x8400A022), (0x8400A028, 0x8400A02C, 0x8400A040)
        )):
            reg = RING_REG + 16 * bank
            r.write(base_pc, reg, (self.base + bank * BANK_BYTES) & 0x1FFFFFFF)
            old = r.read(load_pc, reg + 4)
            r.write(store_pc, reg + 4, (old & 0xFFFFE000) | SLOTS)
        ready = r.read(0x8400A044, POOL)
        while ready == 0:
            r.native("call", 0x8400A04E, target=0x8400420A, a0=100)
            ready = r.read(0x8400A052, POOL)

        # s3:125-178. Report only effects observed up to the precise cut.
        last_count = {}
        for bank in range(2):
            arena = self.base + bank * BANK_BYTES
            anchor = BANK_BASES + bank * 4
            r.write(0x8400A07E, anchor, arena)
            for slot in range(SLOTS):
                ordinal = bank * SLOTS + slot
                desc = arena + slot * 0x20
                if slot:
                    r.read(0x8400A0D6, anchor, arena)
                r.native("call", 0x8400A0E0, target=SKB)
                self.in_flight = ordinal
                returned = r.native("helper_return", 0x8400A0E4, target=SKB, a0=_U32)
                self.in_flight = None
                raw, seq = returned["a0"], returned["seq"]
                if (raw == REFUSED) != (ordinal in planned):
                    raise LedgerError(f"row {seq}: unexpected refusal decision at ordinal {ordinal}")
                ident = dict(ordinal=ordinal, bank=bank, slot=slot, descriptor=desc,
                             skb_id=raw, helper_return_seq=seq)
                if raw == REFUSED:
                    pos = "first" if ordinal == 0 else "last" if ordinal == TOTAL - 1 else "interior"
                    row = dict(ident, position=pos, failure_count_seq=None, warning_seq=None)
                    self.refusals.append(row)
                    count = r.read(0x8400A0EC, FAIL_COUNT, last_count.get(FAIL_COUNT, _U32))
                    last_count[FAIL_COUNT] = (count + 1) & WORD_MASK
                    row["failure_count_seq"] = r.write(0x8400A0FC, FAIL_COUNT, last_count[FAIL_COUNT])
                    row["warning_seq"] = r.native("log", 0x8400A100, target=0x840048F4,
                                                  format=WARNING, a1=REFUSED, a2=slot)["seq"]
                    continue  # Refusal did not write either descriptor word or mint a credit.

                if raw in self.ids:
                    raise LedgerError(f"row {seq}: duplicate skb ownership for ID {raw:#x}")
                self.ids.add(raw)
                row = dict(ident, pool_base=None, packet_word=None, pointer_write_seq=None,
                           success_count_seq=None, control_write_seq=None, model_dispose_seq=None)
                self.credits[ordinal] = row
                pool = r.read(0x8400A098, POOL)  # Fresh read, not the readiness-poll sample.
                word = ((pool + (raw << 11)) & PACKET_MASK) | 0x80000000
                self.bind_packet(word, r.i - 1)
                row.update(pool_base=pool, packet_word=word)
                control = r.read(0x8400A09C, desc + 4)
                count = r.read(0x8400A0A0, OK_COUNT, last_count.get(OK_COUNT, _U32))
                row["pointer_write_seq"] = r.write(0x8400A0BC, desc + 8, word)
                last_count[OK_COUNT] = (count + 1) & WORD_MASK
                row["success_count_seq"] = r.write(0x8400A0C4, OK_COUNT, last_count[OK_COUNT])
                row["control_write_seq"] = r.write(0x8400A0C8, desc + 4, (control & 0x7FFF0000) | PACKET_BYTES)

            # Both stores occur after all 1024 attempts, even if there were holes.
            reg = RING_REG + bank * 16
            self.banks[bank]["count_write_seq"] = r.write(0x8400A112, reg + 8, 0x3FF)
            self.banks[bank]["index_write_seq"] = r.write(0x8400A11A, reg + 12, 0)

        # s3:179-197. The final enable and the zero a0 return are separate.
        old = r.read(0x8400A12E, 0x1FB50A04)
        self.enable_seq = r.write(0x8400A13A, 0x1FB50A04, old | 4)
        self.return_seq = r.native("return", 0x8400A158, a0=0)["seq"]

    def model_dispose(self, r):
        ordinal = r.peek().get("ordinal")
        if type(ordinal) is not int or ordinal not in self.credits:
            r.fail("disposition without an observed successful helper return")
        row = self.credits[ordinal]
        if self.banks[row["bank"]]["count_write_seq"] is not None:
            r.fail("publication has started; credit remains retained")
        if row["model_dispose_seq"] is not None:
            r.fail("duplicate model disposition")
        match = r.take("model_dispose", ordinal=ordinal, helper_return_seq=row["helper_return_seq"],
                       skb_id=row["skb_id"], packet_word=row["packet_word"])
        row["model_dispose_seq"] = match["seq"]

    def report(self, next_pc):
        counts = dict(pending=0, disposed=0, retained=0)
        installed = 0
        for row in self.credits.values():
            pub = self.banks[row["bank"]]
            if pub["index_write_seq"] is not None:
                row["publication"] = "paired"
            elif pub["count_write_seq"] is not None:
                row["publication"] = "started"
            else:
                row["publication"] = "unobserved"
            if row["control_write_seq"] is not None:
                row["initialization"] = "installed"
                installed += 1
            else:
                row["initialization"] = "pointer-only" if row["pointer_write_seq"] is not None else "helper-only"
            if pub["count_write_seq"] is not None:
                state = "retained"
            else:
                state = "pending" if row["model_dispose_seq"] is None else "disposed"
            row["disposition"] = state
            counts[state] += 1
        native_complete = self.return_seq is not None
        claims = dict(native_complete=native_complete, all_slots_installed=installed == TOTAL,
                      unpublished_disposition_complete=counts["pending"] == 0 and self.in_flight is None)
        path = ("controlled-refusal" if self.refusals else "normal-allocation") if native_complete else "prefix"
        return dict(claims=claims, path=path, descriptor_base=self.base, banks=self.banks,
                    next_tracked_pc=next_pc, in_flight_ordinal=self.in_flight,
                    enable_write_seq=self.enable_seq, native_return_seq=self.return_seq,
                    credits=list(self.credits.values()), refusals=self.refusals, counts=counts)


def verify(events, *, expected_refusals=()):
    """Return a report or raise LedgerError. No records are repaired or sorted.

    events is a list/tuple of dicts, starting with entry and ending with
    stop, zero or more model_dispose records, then end. expected_refusals
    specifies independently selected zero-based ordinals (0..2047); a cut
    need not have reached them. The only accepted refusal word is 0xffffffff.
    """
    if type(events) not in (list, tuple):
        raise LedgerError("events must be an ordered list or tuple of records")
    try:
        sites = tuple(expected_refusals)
    except TypeError as exc:
        raise LedgerError("expected_refusals must be an iterable of ordinals") from exc
    if any(type(site) is not int or not 0 <= site < TOTAL for site in sites) or len(set(sites)) != len(sites):
        raise LedgerError("expected_refusals must specify distinct ordinals from 0 through 2047")
    r = _Rows(events)
    r.take("entry", pc=ENTRY)
    invocation = _Invocation()
    try:
        invocation.observe(r, set(sites))
    except _Cut as cut:
        next_pc = cut.args[0]
    else:
        next_pc = None
    r.take("stop", next_pc=next_pc)
    while r.peek()["kind"] == "model_dispose":
        invocation.model_dispose(r)
    report = invocation.report(next_pc)
    r.take("end", **report["claims"])
    if r.i != len(events):
        r.fail("trailing records after end")
    return report
