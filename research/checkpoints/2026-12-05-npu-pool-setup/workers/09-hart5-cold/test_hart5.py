"""Synthetic Worker.result fixtures only; no emulator or real image required."""
from collections import Counter
import hashlib
import json
import struct
import unittest

from hart5 import BASE, CALLER, END, LINK, OWNER, PARK, Contradiction, verify

SP = 0x10004000
SITE = OWNER + 2
AFTER = SITE + 4
HELP = BASE + 0x2000
JR_RA = 0x8082


def jal(pc, dest, rd=1):
    d = (dest - pc) & 0x1FFFFF
    return (0x6F | rd << 7 | (d & 0xFF000) | ((d >> 11) & 1) << 20
            | ((d >> 1) & 0x3FF) << 21 | ((d >> 20) & 1) << 31)


def edge(pc, word, width, target, rd, ordinal, *, issued=1, arrivals=1, links=0):
    return dict(pc=pc, word=word, target=target, rd=rd, link=pc + width, sp=SP,
                issued=issued, arrivals=arrivals, link_visits=links, first_ordinal=ordinal)


def fixture(pcs, insns=None, edges=(), *, call=None, pending=None, resumes=(),
            park=None, terminal=None, blocks=None):
    # A local byte array with fabricated instructions at sampled PCs, not a boot program.
    image = bytearray(b"\x01\x00" * ((PARK + 4 - BASE) // 2))  # C.NOP fillers
    insns = insns or {}
    call = jal(CALLER, OWNER) if call is None else call
    image[CALLER - BASE:CALLER - BASE + 4] = call.to_bytes(4, "little")
    stream = hashlib.sha256()
    for pc in pcs:
        word, width = insns.get(pc, (1, 2))
        image[pc - BASE:pc - BASE + width] = word.to_bytes(width, "little")
        stream.update(struct.pack("<IIB", pc, word, width))
    result = dict(hart=5, owner=OWNER, end=END, caller=[[CALLER, call, SP]], entry=[[OWNER, LINK, SP]],
                  owner_instruction_visits=len(pcs), pc_counts=[[p, n] for p, n in sorted(Counter(pcs).items())],
                  first_pcs=pcs[:12], last_owner_pc=pcs[-1], owner_stream=stream.hexdigest(),
                  outgoing=list(edges), pending=pending, original_link_visits=list(resumes),
                  first_park=[] if park is None else [park], park_visits=int(park is not None),
                  terminal_pc=pcs[-1] + 2 if terminal is None else terminal,
                  before_first_park_blocks=sum(e["arrivals"] for e in edges) if blocks is None else blocks,
                  registration_observed=False)
    return result, bytes(image)


def to_helper(park=False):
    word = jal(SITE, HELP)  # signed backward displacement
    return fixture([OWNER, SITE], {SITE: (word, 4)}, [edge(SITE, word, 4, HELP, 1, 2)],
                   park=[PARK, AFTER, SP, 2, SITE] if park else None,
                   terminal=PARK if park else HELP)


class Hart5Tests(unittest.TestCase):
    def reject(self, result, image, why):
        with self.assertRaisesRegex(Contradiction, why):
            verify(result, image)

    def test_absent_vs_inconsistent_and_entry_only(self):
        self.assertEqual(verify(None, None), {"status": "no-observation"})
        r, image = fixture([OWNER])
        report = verify(r, image)
        self.assertEqual(report["status"], "consistent")
        self.assertEqual(report["public_call"], "confirmed")
        self.assertEqual(report["owner_instruction_visits"], 1)
        self.assertEqual(report["outgoing_arrivals"], 0)
        self.assertEqual(report["original_resume"], "no-observation")
        self.reject({}, image, "Worker.result fields")
        self.reject(dict(r, entry=[]), image, "one entry")
        self.reject(dict(r, registration_observed=True), image, "registration_observed")

    def test_call_is_copied_instruction_plus_link_and_stack(self):
        r, image = fixture([OWNER])
        pc, word, sp = r["caller"][0]
        self.reject(dict(r, caller=[[pc - 2, word, sp]]), image, "link minus four")
        self.reject(dict(r, caller=[[pc, word ^ 0x80, sp]]), image, "caller word/width")
        self.reject(r, image[:CALLER - BASE + 2], "instruction width/image extent")
        for entry in ([OWNER, LINK + 2, SP], [OWNER, LINK, SP - 4]):
            self.reject(dict(r, entry=[entry]), image, "entry PC, RA or SP")
        for call, why in [(jal(CALLER, OWNER, 0), "caller: opcode/rd"),
                          (jal(CALLER, OWNER + 2), "caller: target")]:
            self.reject(*fixture([OWNER], call=call), why)
        # JALR x1,0(x5): x5 was not saved. The paired real entry supplies the runtime evidence.
        self.assertEqual(verify(*fixture([OWNER], call=0x000280E7))["caller_target_basis"], "paired entry")
        # JALR x1,-1(x2): the saved SP does allow a direct check of the target.
        self.reject(*fixture([OWNER], call=0xFFF100E7), "caller: target")

    def test_histogram_prefix_and_digest_shape(self):
        r, image = fixture([OWNER, SITE])
        for edits, why in [
            (dict(pc_counts=[[OWNER, 1], [SITE, 2]]), "histogram total"),
            (dict(pc_counts=[[SITE, 1], [OWNER, 1]]), "order/range"),
            (dict(pc_counts=[[OWNER, 1], [END, 1]]), "order/range"),
            (dict(first_pcs=[OWNER]), "first_pcs length"),
            (dict(first_pcs=[OWNER, OWNER], last_owner_pc=OWNER), "sampled owner fetches"),
            (dict(last_owner_pc=OWNER), "last_owner_pc"),
            (dict(owner_stream="g" * 64), "SHA-256 hexdigest"),
        ]:
            with self.subTest(edits=edits):
                self.reject(dict(r, **edits), image, why)

    def test_helper_park_does_not_show_original_resume(self):
        r, image = to_helper(park=True)
        report = verify(r, image)
        self.assertEqual(report["outgoing_arrivals"], 1)
        self.assertEqual(report["park"], "observed")
        self.assertEqual(report["original_resume"], "no-observation")
        self.reject(dict(r, first_park=[]), image, "first_park presence")
        self.reject(dict(r, first_park=[[PARK, AFTER, SP, 3, SITE]]), image, "first_park owner ordinal")
        self.reject(dict(r, first_park=[[PARK, AFTER, SP, 2, OWNER]]), image, "first_park last-owner")

    def test_pending_and_terminal_link_snapshot_are_not_arrival_or_resume(self):
        key = (SITE, LINK, 0)
        r, image = fixture([OWNER, SITE], {SITE: (JR_RA, 2)},
                           [edge(SITE, JR_RA, 2, LINK, 0, 2, arrivals=0)], pending=key, terminal=LINK)
        for record in (r, json.loads(json.dumps(r))):
            report = verify(record, image)
            self.assertEqual(report["pending"], list(key))
            self.assertEqual(report["outgoing_arrivals"], 0)
            self.assertEqual(report["original_resume"], "no-observation")
        self.reject(dict(r, pending=None), image, "pending key disagrees")

    def test_compressed_helper_link_and_original_resume(self):
        short_link, ret_pc = SITE + 2, SITE + 4
        # C.JAL +0x400, with synthetic C.MV instructions to save/restore RA.
        helper = edge(SITE, 0x2101, 2, SITE + 0x400, 1, 2, links=1)
        ret = edge(ret_pc, JR_RA, 2, LINK, 0, 4)
        r, image = fixture([OWNER, SITE, short_link, ret_pc],
                           {OWNER: (0x8406, 2), SITE: (0x2101, 2), short_link: (0x80A2, 2), ret_pc: (JR_RA, 2)},
                           [helper, ret], resumes=[[LINK, LINK, SP]], terminal=LINK, blocks=3)
        report = verify(r, image)
        self.assertEqual((report["outgoing_arrivals"], report["original_link_visits"]), (2, 1))
        self.assertEqual(report["original_resume"], "observed")
        self.assertEqual(verify(dict(r, original_link_visits=[]), image)["original_resume"], "no-observation")
        for sample in ([short_link, LINK, SP], [LINK, short_link, SP], [LINK, LINK, SP - 4]):
            self.reject(dict(r, original_link_visits=[sample]), image, "original link visit does not restore")
        self.reject(dict(r, before_first_park_blocks=1), image, "arrivals exceed possible observed blocks")
        self.reject(dict(r, outgoing=[dict(helper, arrivals=0), dict(ret, arrivals=0)]),
                    image, "more than one unconfirmed issue")
        self.reject(dict(r, outgoing=[dict(helper, arrivals=0), ret], pending=(SITE, helper["target"], 1)),
                    image, "pending issue cannot be last")

    def test_outgoing_bytes_register_target_and_window(self):
        r, image = to_helper()
        original = r["outgoing"][0]
        for edits, why in [
            (dict(word=original["word"] ^ 0x80), "word disagrees"),
            (dict(target=HELP + 2), "outgoing: target"),
            (dict(rd=0), "opcode/rd"),
            (dict(link=AFTER + 2), "fallthrough/link"),
            (dict(first_ordinal=3), "first_ordinal"),
            (dict(first_ordinal=1), "first_ordinal contradicts"),
            (dict(arrivals=2), "outgoing arrivals"),
            (dict(link_visits=1), "link_visits exceed"),
        ]:
            with self.subTest(edits=edits):
                self.reject(dict(r, outgoing=[dict(original, **edits)]), image, why)
        self.reject(dict(r, outgoing=[]), image, "missing issues at an observed fixed outgoing jump")

    def test_link_visits_count_later_owner_fetches_not_just_issues(self):
        jump, back = jal(SITE, HELP), AFTER + 2
        pcs = [OWNER, SITE] + [AFTER, back] * 6 + [AFTER]
        helper = edge(SITE, jump, 4, HELP, 1, 2, links=7)
        r, image = fixture(pcs, {SITE: (jump, 4), back: (jal(back, AFTER, 0), 4)}, [helper], blocks=8)
        self.assertEqual(len(r["first_pcs"]), 12)
        self.assertEqual(verify(r, image)["owner_instruction_visits"], 15)
        self.reject(dict(r, outgoing=[dict(helper, link_visits=8)]), image, "link_visits exceed")

    def test_indirect_keys_share_the_source_fetch_budget(self):
        word = 0x000280E7  # JALR x1,0(x5)
        a, b = edge(SITE, word, 4, HELP, 1, 2), edge(SITE, word, 4, HELP + 2, 1, 4)
        r, image = fixture([OWNER, SITE, AFTER, SITE], {SITE: (word, 4)}, [a, b], blocks=3)
        self.assertEqual(verify(r, image)["outgoing_issued"], 2)
        self.reject(dict(r, outgoing=[dict(a, issued=2, arrivals=2), b]), image, "issues exceed source fetches")
        off = edge(SITE, word, 4, BASE - 2, 1, 2, arrivals=0)
        r, image = fixture([OWNER, SITE], {SITE: (word, 4)}, [off], pending=(SITE, BASE - 2, 1))
        self.assertEqual(verify(r, image)["outgoing_arrivals"], 0)
        self.reject(dict(r, outgoing=[dict(off, arrivals=1)], pending=None), image, "arrival outside the block hook")

    def test_park_does_not_end_capture(self):
        call, tail = jal(SITE, PARK), jal(AFTER, HELP, 0)
        r, image = fixture([OWNER, SITE, AFTER], {SITE: (call, 4), AFTER: (tail, 4)},
                           [edge(SITE, call, 4, PARK, 1, 2, links=1), edge(AFTER, tail, 4, HELP, 0, 3)],
                           park=[PARK, AFTER, SP, 2, SITE], terminal=HELP, blocks=1)
        self.assertEqual(verify(r, image)["outgoing_arrivals"], 2)


if __name__ == "__main__":
    unittest.main()
