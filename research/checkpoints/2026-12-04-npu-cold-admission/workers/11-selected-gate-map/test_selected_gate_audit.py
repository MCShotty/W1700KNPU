"""Deterministic static negatives. No fixtures are mapped or run as firmware."""
import argparse
from dataclasses import replace
import sys
import unittest

from gate_inputs import AFTER, BEFORE, CODE, COLD, GATE, SITE, STOCK_RING
from gate_inputs import Gate, bind_gate, bind_views, section_bytes, sha, stock_projection
from gate_rv import AuditError, FULL_FENCE, Image
from selected_gate_audit import (CACHE, CONT, FEATURE, MMIO, WEND, add_input_args, analyze_gate,
                                 audit, gate_entry, gate_site, local_inputs, native_post, publish_leaf,
                                 reads, sample_leaf)


def enc(w):
    return w.to_bytes(4, 'little')


def imm(op, rd, f, r1, n):
    return enc((n & 0xfff) << 20 | r1 << 15 | f << 12 | rd << 7 | op)


def store(f, r2, r1, n):
    n &= 0xfff
    return enc((n >> 5) << 25 | r2 << 20 | r1 << 15 | f << 12 | (n & 31) << 7 | 0x23)


def jal(rd, start, target):
    d = (target - start) & 0x1fffff
    return enc((d & 0x100000) << 11 | (d & 0x7fe) << 20 | (d & 0x800) << 9 |
               d & 0xff000 | rd << 7 | 0x6f)


def bounds(img):
    return img.base, img.base + len(img.data)


def changed(img, pc, w):
    i = img.at(pc)
    n = pc - img.base
    out = Image(img.data[:n] + w.to_bytes(i.size, 'little') + img.data[n + i.size:], img.base)
    if out.at(pc).size != i.size or w == i.word:
        raise AssertionError('mutation must change one instruction without changing extent')
    return out


def sample_fixture():
    base = 0x1ec0d000
    raw = enc(base | 15 << 7 | 0x37)
    for j, address in enumerate(MMIO):
        raw += imm(0x03, 14, 2, 15, address - base) + store(2, 14, 10, j*4)
    return Image(raw + enc(FULL_FENCE) + b'\x82\x80', 0x2000)


def publish_fixture():
    base = 0x3e904000
    raw = enc(base | 15 << 7 | 0x37) + enc(0x40000000 | 13 << 7 | 0x37)
    for j, address in enumerate(CACHE):
        raw += imm(0x03, 14, 2, 10, j*4)
        if j < 4:
            raw += imm(0x13, 14, 1, 14, 2) + imm(0x13, 14, 5, 14, 2)
            raw += enc(13 << 20 | 14 << 15 | 6 << 12 | 14 << 7 | 0x33)
        raw += store(2, 14, 15, address - base)
    raw += enc(FULL_FENCE) + imm(0x13, 14, 0, 0, 1) + store(0, 14, 15, FEATURE - base)
    return Image(raw + b'\x82\x80', 0x3000)


class StaticTests(unittest.TestCase):
    def test_site_words_and_link_register(self):
        a, b = (Image(bytes.fromhex(x), SITE) for x in (BEFORE, AFTER))
        self.assertEqual(gate_site(a, STOCK_RING)['link'], CONT)
        self.assertEqual(gate_site(b, COLD)['link'], CONT)
        with self.assertRaisesRegex(AuditError, 'cold-call JAL/link'):
            gate_site(changed(b, SITE, b.at(SITE).word & ~(31 << 7)), COLD)
        with self.assertRaisesRegex(AuditError, 'cold-call JAL/link'):
            gate_site(a, COLD)

    def test_sample_address(self):
        img = sample_fixture()
        trace, _ = sample_leaf(img, *bounds(img))
        i = reads(trace)[0].insn
        with self.assertRaisesRegex(AuditError, 'sample MMIO reads'):
            sample_leaf(changed(img, i.pc, i.word ^ (1 << 22)), *bounds(img))

    def test_publish_transform_fence_and_flag(self):
        img = publish_fixture()
        trace, _ = publish_leaf(img, *bounds(img))
        shift = img.at(img.base + 12)
        fence = next(e.insn for e in trace if e.kind == 'fence')
        flag = trace[-1].insn
        for i, word, diagnostic in (
            (shift, shift.word ^ (1 << 20), 'six ordered cache stores/provenance'),
            (fence, fence.word ^ (1 << 20), 'publish fence'),
            (flag, flag.word | (2 << 12), 'publish feature byte'),
        ):
            with self.subTest(pc=i.pc), self.assertRaisesRegex(AuditError, diagnostic):
                publish_leaf(changed(img, i.pc, word), *bounds(img))

    def test_abstract_link_and_snapshot_through_calls(self):
        base, sample, publish = 0x4000, 0x4070, 0x4080
        raw = imm(0x13, 2, 0, 2, -32) + store(2, 1, 2, 28) + imm(0x13, 10, 0, 2, 0)
        raw += enc(1 << 7 | 0x17) + imm(0x67, 1, 0, 1, sample - (base + 12))
        raw += imm(0x13, 10, 0, 2, 0) + jal(1, base + 24, publish)
        raw += b'\x01\xc0'  # c.beqz s0, self; includes a static loop, no values selected
        raw += imm(0x03, 1, 2, 2, 28) + imm(0x13, 2, 0, 2, 32) + imm(0x13, 10, 0, 0, 0) + b'\x82\x80'
        code = Image(raw, base)
        gate = Gate(code, {GATE: (GATE, *bounds(code)), 'sample': ('sample', sample, sample+2),
                           'publish': ('publish', publish, publish+2)}, {}, {})
        fixture = sample_fixture()
        sources = reads(sample_leaf(fixture, *bounds(fixture))[0])
        result = gate_entry(gate, sources)
        self.assertEqual(result['publication_flow'][0]['fields'][0]['sample_call_pc'], base + 16)
        self.assertEqual(result['normal_returns'][0]['link'], CONT)
        ret = base + len(raw) - 2
        with self.assertRaisesRegex(AuditError, 'gate return/link'):
            gate_entry(replace(gate, code=changed(code, ret, 0x8102)), sources)
        with self.assertRaisesRegex(AuditError, 'lacks common sample provenance'):
            gate_entry(replace(gate, code=changed(code, base+20, code.at(base+20).word ^ (4 << 20))), sources)

    def test_section_binds_extent_and_content(self):
        img = Image(b'\x01\x00\x82\x80', COLD)
        row = dict(start=COLD, end=COLD+4, flags=6, zero_fill=False, sha256=sha(img.data))
        self.assertEqual(section_bytes(img, img, row), img.data)
        with self.assertRaisesRegex(AuditError, 'extent'):
            section_bytes(img, Image(img.data[:2], COLD), row)
        other = changed(img, COLD, 0x0005)
        with self.assertRaisesRegex(AuditError, 'section SHA-256'):
            section_bytes(other, img, row)
        with self.assertRaisesRegex(AuditError, 'readback differs'):
            section_bytes(img, other, row)


def actual(args):
    """First require real positive bindings and proofs; then change private slices."""
    (views, manifest, elf), _ = local_inputs(args)
    audit(views, manifest, elf)
    selected, primary = (Image(v[0], CODE) for v in views)
    gate = bind_gate(selected, primary, manifest, elf)
    result = analyze_gate(gate)
    sr, _ = sample_leaf(gate.code, *gate.funcs['sample'][1:])
    pr, _ = publish_leaf(gate.code, *gate.funcs['publish'][1:])
    cold_row = next(r for r in manifest['sections'] if (r['component'], r['section']) == ('cold-rings', '.cold_ring'))
    rejected = []

    def reject(name, diagnostic, check):
        try:
            check()
        except AuditError as exc:
            if diagnostic not in str(exc):
                raise AssertionError(f'{name}: unintended rejection: {exc}') from exc
        else:
            raise AssertionError(f'{name}: mutation was not detected')
        rejected.append(name)

    reject('mixed-loader-DATA', 'selected runtime_DATA SHA-256', lambda: bind_views(((views[0][0], views[1][1]), views[1])))
    bad_manifest = dict(manifest, code=dict(manifest['code'], bytes=len(selected.data)+2))
    reject('manifest-CODE-extent', 'manifest CODE SHA/extent', lambda: stock_projection(selected, bad_manifest))
    short = Image(gate.code.data[:-2], COLD)
    reject('truncated-cold-section', 'extent:', lambda: section_bytes(gate.code, short, cold_row))
    bad_elf = elf[:-1] + bytes((elf[-1] ^ 1,))
    reject('ELF-SHA', 'ELF SHA-256', lambda: bind_gate(selected, primary, manifest, bad_elf))
    hook = Image(selected.read(SITE, 4), SITE)
    reject('no-link-JAL', 'cold-call JAL/link', lambda: gate_site(changed(hook, SITE, hook.at(SITE).word & ~(31 << 7)), COLD))
    reject('stock-JAL-in-selected', 'cold-call JAL/link', lambda: gate_site(changed(hook, SITE, int.from_bytes(bytes.fromhex(BEFORE), 'little')), COLD))
    post = Image(selected.read(CONT, WEND-CONT), CONT)
    reject('flip-after-gate-branch', 'after-gate diagnostic branch', lambda: native_post(changed(post, CONT, post.at(CONT).word ^ (1 << 13))))
    start = post.at(native_post(post)['start']['pc'])
    reject('start-byte-instead-of-word', 'native start store', lambda: native_post(changed(post, start.pc, start.word & ~(7 << 12))))
    i = reads(sr)[0].insn
    delta = (1 << 22) if i.size == 4 else (1 << (4 if i.word & 3 == 2 else 6))
    reject('shift-MMIO-read', 'sample MMIO reads', lambda: sample_leaf(changed(gate.code, i.pc, i.word ^ delta), *gate.funcs['sample'][1:]))
    cache = next(e.insn for e in pr if e.kind == 'write')
    delta = (1 << 9) if cache.size == 4 or cache.word & 3 == 2 else (1 << 6)
    fence = next(e.insn for e in pr if e.kind == 'fence')
    flag = pr[-1].insn
    for name, i, w, reason in (
        ('shift-cache-store', cache, cache.word ^ delta, 'six ordered cache stores'),
        ('weaken-publication-fence', fence, fence.word ^ (1 << 20), 'publish fence'),
        ('feature-word-instead-of-byte', flag, flag.word | (2 << 12), 'publish feature byte'),
    ):
        reject(name, reason, lambda: publish_leaf(changed(gate.code, i.pc, w), *gate.funcs['publish'][1:]))
    ret = gate.code.at(result['entry']['normal_returns'][0]['pc'])
    mutated = replace(gate, code=changed(gate.code, ret.pc, 0x8102 if ret.size == 2 else 0x00010067))
    reject('return-via-SP', 'gate return/link', lambda: gate_entry(mutated, reads(sr)))
    print('Static checked-artifact negatives:', ', '.join(rejected))


if __name__ == '__main__':
    if sys.argv[1:2] == ['actual']:
        parser = argparse.ArgumentParser(description=actual.__doc__)
        add_input_args(parser)
        actual(parser.parse_args(sys.argv[2:]))
    else:
        unittest.main()
