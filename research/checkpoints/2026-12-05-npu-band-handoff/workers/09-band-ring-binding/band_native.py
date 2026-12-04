"""Static resolver for the three native RV32 listings (s2-s4).

The input facts below are selected instruction operands and branch roles, not
an address map or a dump. No pointer cell is dereferenced by this module.
"""
from dataclasses import dataclass


class EvidenceError(ValueError):
    """The evidence does not support the claimed observation or relationship."""


def need(ok, message):
    if not ok:
        raise EvidenceError(message)


U32 = (1 << 32) - 1


@dataclass(frozen=True)
class Ref:
    pc: int                    # PC of AUIPC, not of the consumer
    hi20: int                  # encoded U-immediate before shift
    lo12: int                  # signed ADDI or memory displacement

    def address(self):
        need(0 <= self.pc <= U32 and self.pc % 2 == 0 and
             0 <= self.hi20 < 1 << 20 and -2048 <= self.lo12 < 2048,
             "invalid RV32 PC-relative operands")
        high = self.hi20 << 12
        if high & (1 << 31):
            high -= 1 << 32
        return (self.pc + high + self.lo12) & U32


@dataclass(frozen=True)
class Access:
    pc: int
    op: str
    displacement: int

    def matches(self, op, displacement):
        return (self.op.removeprefix("c."), self.displacement) == (op, displacement)


@dataclass(frozen=True)
class WriterArm:
    entry: int
    descriptor: Ref
    txwi: Ref
    cursor_lhu: Ref
    descriptor_shift: int
    txwi_shift: int
    next_descriptor: Ref
    next_shift: int
    next_mask: int
    cursor_limit: int
    cursor_update: tuple       # lhu on success, sh inc, sh zero on wrap
    log_block: Ref
    log_peer: Access


@dataclass(frozen=True)
class PublisherArm:
    block: Ref
    cursor_lhu: Ref
    store: Access


@dataclass(frozen=True)
class WorkerArm:
    block: Ref
    cursor_lhu: tuple
    reads: tuple
    peer_save_bytes: int
    distance_mask: int


# s2:187-191,223-237,257-280. SRLI 25; ANDI 1 feeds the BNEZ.
BAND_SHIFT, BAND_AND = 0x19, 1
WRITER_EDGES = (0x8400f26c, 0x8400f2e6)  # fall-through, taken

# s2:207-237,265-296,312-315,391-404,422-455. The two ring
# guard paths (current and next) independently form the descriptor address.
WRITER = {
    0: WriterArm(0x8400f26c, Ref(0x8400f230, 0xba8f3, -0x44),
                 Ref(0x8400f238, 0xba8f3, -0x300), Ref(0x8400f274, 0xba8f4, 0x704),
                 4, 7, Ref(0x8400f322, 0xba8f3, -0x136), 4, 0x1ff, 0x1ff,
                 (Ref(0x8400f4c4, 0xba8f4, 0x4b4), Ref(0x8400f4da, 0xba8f4, 0x49e),
                  Ref(0x8400f51c, 0xba8f4, 0x45c)),
                 Ref(0x8400f462, 0xba8f5, 0x29e), Access(0x8400f474, "c.lw", 0xc)),
    1: WriterArm(0x8400f2e6, Ref(0x8400f220, 0xba8f5, 0x37c),
                 Ref(0x8400f228, 0xba8f4, -0x76c), Ref(0x8400f2ec, 0xba8f3, -0xf8),
                 4, 7, Ref(0x8400f31a, 0xba8f5, 0x282), 4, 0x3ff, 0x3ff,
                 (Ref(0x8400f4e6, 0xba8f3, -0x2f2), Ref(0x8400f4fc, 0xba8f3, -0x308),
                  Ref(0x8400f510, 0xba8f3, -0x31c)),
                 Ref(0x8400f258, 0xba8f5, 0x4a4), Access(0x8400f488, "c.lw", 0xc)),
}

# s3:27-44. Indexed here by the actual a0 argument tested by the branches.
PUBLISHER = {
    0: PublisherArm(Ref(0x8400f1b6, 0xba8f5, 0x54a), Ref(0x8400f1c0, 0xba8f4, 0x7b8),
                    Access(0x8400f1c8, "c.sw", 8)),
    1: PublisherArm(Ref(0x8400f1d4, 0xba8f5, 0x528), Ref(0x8400f1de, 0xba8f3, 0x16),
                    Access(0x8400f1e6, "c.sw", 8)),
}

# s4:128-131,151-203,204-248. The keys are the a0 values at calls to
# e87a/9da4, not the order in which the worker visits the two arms.
WORKER = {
    0: WorkerArm(Ref(0x8400ecb0, 0xba8f6, -0x5b0),
                 (Ref(0x8400ed42, 0xba8f5, -0x3ca), Ref(0x8400ed9a, 0xba8f5, -0x422)),
                 (Access(0x8400ed7c, "c.lw", 0xc), Access(0x8400edc6, "c.lw", 0xc)),
                 2, 0x1ff),
    1: WorkerArm(Ref(0x8400eca8, 0xba8f6, -0x5ac), (Ref(0x8400ecfa, 0xba8f3, 0x4fa),),
                 (Access(0x8400ed34, "c.lw", 0xc), Access(0x8400edfe, "c.lw", 0xc)),
                 2, 0x3ff),
}


def logical_band(input_word0):
    need(type(input_word0) is int and 0 <= input_word0 <= U32, "expected input u32")
    return (input_word0 >> BAND_SHIFT) & BAND_AND


def next_probe_index(cursor, mask):
    return (cursor + 1) & mask


def next_cursor_on_success(reloaded_u16, limit):
    n = (reloaded_u16 + 1) & 0xffff
    return n if n <= limit else 0


def resolve_native(writer=WRITER, publisher=PUBLISHER, worker=WORKER):
    """Join paths by native cell identity, with independently decoded selectors."""
    need(all(set(group) == {0, 1} for group in (writer, publisher, worker)),
         "native paths must cover exactly logical bands 0 and 1")
    bands, cells = [], []
    for band in (0, 1):
        w, p, r = writer[band], publisher[band], worker[band]
        need(w.entry == WRITER_EDGES[band], "writer branch sense changed")
        d, t, c, b = (w.descriptor.address(), w.txwi.address(),
                      w.cursor_lhu.address(), p.block.address())
        need(d == w.next_descriptor.address() and w.descriptor_shift == w.next_shift,
             "current and next descriptor paths disagree")
        need((w.descriptor_shift, w.txwi_shift) == (4, 7), "unexpected native slot shifts")
        need(w.next_mask > 0 and not (w.next_mask & (w.next_mask + 1)) and
             w.next_mask == w.cursor_limit == r.distance_mask, "native wrap evidence disagrees")
        need(len(w.cursor_update) == 3 and len(r.cursor_lhu) == (2 if band == 0 else 1) and
             all(ref.address() == c for ref in (*w.cursor_update, p.cursor_lhu, *r.cursor_lhu)),
             "writer/publisher/worker cursor identity mismatch")
        need(b == r.block.address() == w.log_block.address(), "native register cell identity mismatch")
        need(p.store.matches("sw", 8) and w.log_peer.matches("lw", 12) and
             len(r.reads) == 2 and all(a.matches("lw", 12) for a in r.reads) and
             r.peer_save_bytes == 2, "native +8 store / +12 peer access mismatch")
        need(c % 2 == 0 and all(x % 4 == 0 for x in (d, t, b)), "native cell alignment mismatch")
        cells.extend((d, t, c, b))
        bands.append({
            "logical_band": band, "writer_arm_pc": w.entry,
            "descriptor": {"base_cell": d, "base_load_bytes": 4, "base_value": None,
                           "stride": 1 << w.descriptor_shift, "next_mask": w.next_mask,
                           "indexed_slots": w.next_mask + 1, "status_word_offset": 4,
                           "txwi_pointer_field_offset": 0, "txwi_pointer_mask": 0x1fffffff},
            "txwi": {"base_cell": t, "base_load_bytes": 4, "base_value": None,
                     "stride": 1 << w.txwi_shift, "index": "same loaded cursor as descriptor"},
            "cursor": {"cell": c, "bytes": 2, "value": None, "access": "lhu/sh",
                       "success_limit": w.cursor_limit,
                       "update": "reload u16, increment in u16; store zero if above limit"},
            "register_block": {"base_cell": b, "base_load_bytes": 4, "base_value": None,
                               "control": {"offset": p.store.displacement, "access": "sw",
                                           "bytes": 4, "pc": p.store.pc, "address": None,
                                           "value": None, "source_cursor_cell": c,
                                           "source_extension": "zero extend u16"},
                               "peer": {"offset": w.log_peer.displacement, "access": "lw",
                                        "bytes": 4, "log_pc": w.log_peer.pc,
                                        "worker_pcs": [a.pc for a in r.reads], "address": None,
                                        "value": None, "worker_uses_low_bytes": r.peer_save_bytes}},
        })
    need(len(set(cells)) == len(cells), "native storage cells unexpectedly alias")
    return {
        "class": "static native instruction relationships", "sources": ["s2", "s3", "s4"],
        "address_space": "native RV32 CPU data addresses, not host DMA or ARM queue objects",
        "selector_word_offset": 0, "selector_shift": BAND_SHIFT, "selector_mask": BAND_AND,
        "publisher_arguments": [0, 1], "other_publisher_arguments": "no store",
        "slot_expression": "u32(load32(base_cell) + stride * load_u16(cursor_cell))",
        "bands": bands,
    }
