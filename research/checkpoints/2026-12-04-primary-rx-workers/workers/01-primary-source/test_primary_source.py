"""Run beside primary.c and primary.h: python3 -m unittest -v test_primary_source.

Requires a native C99 compiler ($CC or cc) and the Python 3 standard library.
Host-only: typed access traces and synthetic state, not RV32 execution. The
publisher and free hooks are leaf boundaries, not models of their own counters.
"""

import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile
import unittest


# Every consumer access consumes one typed event. Tests can additionally seed
# bytes that persist across calls; untracked reads use their scripted values.
DRIVER = r'''
#include "primary.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned step;
static struct cell { uint32_t addr; uint8_t value; } tracked[64];
static unsigned used;

static void fail(const char *why)
{
    fprintf(stderr, "event %u: %s\n", step, why);
    exit(1);
}

static void expect(const char *actual)
{
    char expected[16];
    ++step;
    if (scanf("%15s", expected) != 1)
        fail("unexpected event at end of transcript");
    if (strcmp(expected, actual) != 0) {
        fprintf(stderr, "event %u: expected %s, got %s\n", step, expected, actual);
        exit(1);
    }
}

static uint32_t word(void)
{
    uint32_t value;
    if (scanf("%" SCNx32, &value) != 1)
        fail("missing transcript word");
    return value;
}

static void check_word(uint32_t actual)
{
    const uint32_t expected = word();
    if (expected != actual) {
        fprintf(stderr, "event %u: expected %08" PRIx32 ", got %08" PRIx32 "\n",
                step, expected, actual);
        exit(1);
    }
}

static void finish(int result)
{
    char extra[16];
    if (scanf("%15s", extra) == 1)
        fail("unconsumed transcript events");
    exit(result);
}

static uint8_t *locate(uint32_t addr)
{
    for (unsigned i = 0; i < used; ++i)
        if (tracked[i].addr == addr)
            return &tracked[i].value;
    return NULL;
}

static uint32_t observe(uint32_t addr, uint32_t value, unsigned bytes, int write)
{
    for (unsigned i = 0; i < bytes; ++i) {
        uint8_t *cell = locate(addr + i);
        const uint8_t part = (uint8_t)(value >> (8u * i));
        if (cell == NULL)
            continue;
        if (write)
            *cell = part;
        else if (*cell != part)
            fail("tracked read disagrees with persistent state");
    }
    return value;
}

#define ACCESS(bits) \
    uint##bits##_t rxp_u##bits(uint32_t addr) \
    { expect("r" #bits); check_word(addr); return (uint##bits##_t)observe(addr, word(), bits / 8u, 0); } \
    void rxp_w##bits(uint32_t addr, uint##bits##_t value) \
    { expect("w" #bits); check_word(addr); check_word(value); (void)observe(addr, value, bits / 8u, 1); }
ACCESS(8)
ACCESS(16)
ACCESS(32)

uint32_t rxp_publish(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3,
                     uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7, uint32_t a8)
{
    const uint32_t args[] = {a0, a1, a2, a3, a4, a5, a6, a7, a8};
    expect("publish");
    for (unsigned i = 0; i < 9; ++i)
        check_word(args[i]);
    if (word() == 0u)
        finish(2);  /* Observe the prefix up to a scheduler that has not returned. */
    return word();
}

void rxp_free(uint32_t id)
{
    expect("free");
    check_word(id);
    if (word() == 0u)
        finish(3);
}

#ifdef RXP_TEST_DEFER
void rxp_selected_defer0(void)
{
    expect("defer0");
}
#endif

int main(void)
{
    char command[16];
    while (scanf("%15s", command) == 1) {
        if (strcmp(command, "consume") == 0) {
            rxp_consume(word());
            expect("return");
        } else if (strcmp(command, "init8") == 0 || strcmp(command, "check8") == 0) {
            ++step;
            const uint32_t addr = word();
            const uint32_t value = word();
            const uint8_t *cell = locate(addr);
            if (strcmp(command, "init8") == 0) {
                if (cell || used == sizeof(tracked) / sizeof(tracked[0]) || value > UINT8_MAX)
                    fail("invalid byte seed");
                tracked[used++] = (struct cell){addr, (uint8_t)value};
            } else if (!cell || *cell != value) {
                fail("tracked byte does not match snapshot");
            }
        } else {
            fail("unexpected driver command");
        }
    }
    return 0;
}
'''

INDEX = (0x3E902CEC, 0x3E902AAC)
RING = (0x3E902AA8, 0x3E901F48)
STATS = (0x3E901F04, 0x3E901F18)
POOL = 0x3E90396C
RINGS = (0x3E920000, 0x3E922000)
STATS_BASE = 0x3E930000
AFTER_PUBLISH = 0x3E930100
COMMIT_BASE = 0x3E930200
U32_MAX = 0xFFFFFFFF
CLEARED = b"\xff" * 4 + bytes(8)


def probe(lane, base, index, flags):
    return [("r32", RING[lane], base), ("r8", base + 12 * index + 10, flags)]


def bump(addr, count):
    return [("r32", addr, count), ("w32", addr, (count + 1) & U32_MAX)]


def account(lane, slot, ident, count):
    return [("r32", STATS[lane], STATS_BASE), ("r32", slot, ident),
            *bump(STATS_BASE + 0x24, count)]


def drop(lane, slot, negative, count):
    events = account(lane, slot, U32_MAX if negative else 0x19, count)
    if not negative:
        events.append(("r16", slot + 6, 0))
    reject_offset = 0x28 if negative else 0x2C
    return events + [("r32", STATS[lane], STATS_BASE),
                     *bump(STATS_BASE + reject_offset, count)]


def retire(lane, slot, next_index, count, stats_base=STATS_BASE):
    return [("w32", slot, U32_MAX), ("w32", slot + 4, 0),
            ("w16", slot + 8, 0), ("w8", slot + 11, 0), ("w8", slot + 10, 0),
            ("r32", STATS[lane], stats_base), ("w16", INDEX[lane], next_index),
            *bump(stats_base + 0x14, count)]


def publish_prefix(lane, returned, status=0):
    index = 511
    base = RINGS[lane]
    slot = base + 12 * index
    flags, hi, bit1, field8 = ((0x23, 8, 1, 128), (0x0D, 3, 0, 71))[lane]
    # Buffer ID 10 selects offset 0x5000. Check the two distinct aliases and
    # zero-extension of the high-bit flow halfword, without accessing payload.
    events = [("r16", INDEX[lane], index), *probe(lane, base, index, 1),
              *account(lane, slot, 10, U32_MAX),
              ("r16", slot + 6, 128), ("r32", POOL, 0x80080000),
              ("r8", slot + 10, flags), ("r32", 0x40085000, 0xD1F6A495),
              ("r16", slot + 8, field8), ("r8", slot + 11, 9),
              ("r16", slot + 4, 0x8245)]
    args = (0x80085080, 128, lane, 0x8245, 9, hi, field8, bit1, 0xD1F6A495)
    events.append(("publish", *args, 1, status) if returned else ("publish", *args, 0))
    return slot, events


def publish_suffix(lane, slot, status, free_returns, *, stats_base=AFTER_PUBLISH,
                   count=U32_MAX, free_id=11):
    counter = stats_base + (0x30 if status == 0 else 0x6C)
    # Read a fresh stats pointer, then lhu the ID between the counter read and
    # write. The stateless trace supplies a different valid ID for this read.
    return [("r32", STATS[lane], stats_base), ("r32", counter, count),
            ("r16", slot, free_id), ("w32", counter, (count + 1) & U32_MAX),
            ("free", free_id, int(free_returns))]


def lane0_attempt(index, ident, count, status):
    base = RINGS[0]
    slot = base + 12 * index
    length, field4, field8, flags, field11 = 64, 3, 7, 0x0B, 1
    offset = ident * 2048
    meta = 0x12345678 + ident
    descriptor = struct.pack("<IHHHBB", ident, field4, length, field8, flags, field11)
    events = [*probe(0, base, index, flags), *account(0, slot, ident, count),
              ("r16", slot + 6, length), ("r32", POOL, 0x80080000),
              ("r8", slot + 10, flags), ("r32", 0x40080000 + offset, meta),
              ("r16", slot + 8, field8), ("r8", slot + 11, field11),
              ("r16", slot + 4, field4),
              ("publish", 0x80080080 + offset, length, 0, field4, field11,
               2, field8, 1, meta, 1, status)]
    return slot, descriptor, events


def byte_image(op, addr, data):
    return [(op, addr + i, byte) for i, byte in enumerate(data)]


def retry_counters(op, attempts, retired):
    # Consumer counters only. Keep a sentinel in the legacy refusal counter.
    counts = ((0x14, retired), (0x24, attempts), (0x30, retired), (0x6C, 9))
    return [event for off, n in counts
            for event in byte_image(op, STATS_BASE + off, n.to_bytes(4, "little"))]


class PrimaryTrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        driver = Path(tmp.name) / "trace.c"
        driver.write_text(DRIVER, encoding="ascii")
        cc = shlex.split(os.environ.get("CC", "cc"))
        cls.exe = {}
        for defer_hook in (False, True):
            flags = ["-DRXP_TEST"] + (["-DRXP_TEST_DEFER"] if defer_hook else [])
            cls.exe[defer_hook] = Path(tmp.name) / f"trace-{int(defer_hook)}"
            subprocess.run([*cc, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                            *flags, "-I", str(root), str(root / "primary.c"),
                            str(driver), "-o", str(cls.exe[defer_hook])], check=True, timeout=30)

    def replay_program(self, commands, result=0, *, defer_hook=True):
        lines = [" ".join([name, *(f"{w:x}" for w in words)]) for name, *words in commands]
        run = subprocess.run([str(self.exe[defer_hook])], input="\n".join(lines) + "\n",
                             text=True, capture_output=True, timeout=10)
        self.assertEqual(run.returncode, result, run.stderr)

    def replay(self, lane, events, result=0, *, defer_hook=True):
        self.replay_program([("consume", lane), *events], result, defer_hook=defer_hook)

    def test_unowned_probes_only(self):
        for lane, index in enumerate((37, 511)):
            with self.subTest(lane=lane):
                self.replay(lane, [("r16", INDEX[lane], index),
                                   *probe(lane, RINGS[lane], index, 0xFE), ("return",)])

    def test_drop_paths_wrap_and_budget(self):
        for lane, budget in enumerate((256, 1)):
            for negative in (False, True):
                with self.subTest(lane=lane, negative=negative):
                    base = RINGS[lane]
                    events = [("r16", INDEX[lane], 511)]
                    for n in range(budget):
                        index = (511 + n) % 512
                        slot = base + 12 * index
                        events += [*probe(lane, base, index, 3), *drop(lane, slot, negative, n),
                                   *retire(lane, slot, (index + 1) % 512, n)]
                    # Neither lane probes another descriptor after reaching its budget.
                    self.replay(lane, [*events, ("return",)])

    def test_success_and_lane1_refusal_free_then_retire(self):
        for lane, status in ((0, 0), (1, 0), (1, 0x80000000)):
            with self.subTest(lane=lane, status=status):
                slot, events = publish_prefix(lane, True, status)
                events += publish_suffix(lane, slot, status, True)
                events += retire(lane, slot, 0, 7, COMMIT_BASE)
                if lane == 0:
                    events += probe(lane, 0x3E928000, 0, 0xA0)
                self.replay(lane, [*events, ("return",)])

    def test_lane0_refusal_exits_before_post_status_access(self):
        for defer_hook in (False, True):
            with self.subTest(defer_hook=defer_hook):
                _, events = publish_prefix(0, True, 0x80000000)
                if defer_hook:
                    events.append(("defer0",))
                # Even a stats-pointer read, free, or next-slot probe is unexpected.
                self.replay(0, [*events, ("return",)], defer_hook=defer_hook)

    def test_lane0_retry_retains_head_and_prior_retirements(self):
        for siblings in (0, 1):
            with self.subTest(prior_siblings=siblings):
                start = 511 if siblings else 0
                head_id, sibling_id = 19, 7
                head, descriptor, refused = lane0_attempt(0, head_id, siblings, 1)
                _, _, accepted = lane0_attempt(0, head_id, siblings + 1, 0)
                program = [*byte_image("init8", INDEX[0], start.to_bytes(2, "little")),
                           *byte_image("init8", head, descriptor),
                           *byte_image("init8", head + 12, CLEARED),
                           *retry_counters("init8", 0, 0)]
                if siblings:
                    sibling, other, first = lane0_attempt(start, sibling_id, 0, 0)
                    program += byte_image("init8", sibling, other)
                program += [("consume", 0), ("r16", INDEX[0], start)]
                if siblings:
                    program += [*first,
                                *publish_suffix(0, sibling, 0, True, stats_base=STATS_BASE,
                                                count=0, free_id=sibling_id),
                                *retire(0, sibling, 0, 0)]
                program += [*refused, ("defer0",), ("return",),
                            *byte_image("check8", INDEX[0], b"\x00\x00"),
                            *byte_image("check8", head, descriptor),
                            *retry_counters("check8", siblings + 1, siblings)]
                if siblings:
                    program += byte_image("check8", sibling, CLEARED)
                # Same state, now with an accepting scheduler. The later entry
                # sees only the next unowned slot, not a second free of this head.
                empty_next = probe(0, RINGS[0], 1, 0)
                program += [("consume", 0), ("r16", INDEX[0], 0), *accepted,
                            *publish_suffix(0, head, 0, True, stats_base=STATS_BASE,
                                            count=siblings, free_id=head_id),
                            *retire(0, head, 1, siblings), *empty_next, ("return",),
                            ("consume", 0), ("r16", INDEX[0], 1), *empty_next, ("return",),
                            *byte_image("check8", INDEX[0], b"\x01\x00"),
                            *byte_image("check8", head, CLEARED),
                            *retry_counters("check8", siblings + 2, siblings + 1)]
                if siblings:
                    program += byte_image("check8", sibling, CLEARED)
                self.replay_program(program)

    def test_publish_not_returned(self):
        for lane in (0, 1):
            with self.subTest(lane=lane):
                _, events = publish_prefix(lane, False)
                self.replay(lane, events, result=2)

    def test_free_not_returned(self):
        slot, events = publish_prefix(1, True, 1)
        events += publish_suffix(1, slot, 1, False)
        self.replay(1, events, result=3)


if __name__ == "__main__":
    unittest.main()
