#!/usr/bin/env python3
"""Run independent, in-memory mutations on one real reader/consumer reference.

No builder, loader, verifier encoders or production writes. run() accepts the
raw reader and consumer pairs and stage.elf from the coordinator contract.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from

from verify_stage_delta import Refused, read_manifest, read_pair, verify


def _replace(blob, at, new):
    if not 0 <= at <= len(blob) - len(new):
        raise AssertionError('fixture edit out of bounds')
    return blob[:at] + new + blob[at + len(new):]


def _flip(blob, at, mask=1):
    return _replace(blob, at, bytes((blob[at] ^ mask,)))


def _rebind(code, data):
    # Take only the descriptor header from the fixture; independently repair
    # the documented CODE length word and both digests. No verifier helpers.
    payload = data[:0x6400]
    header = _replace(data[0x6400:0x6440], 24, pack('<I', len(code)))
    return code, payload + header + sha256(code).digest() + sha256(payload).digest()


def _elf_offsets(blob):
    # Independently locate the ELF32 records to mutate; no decoded ABI facts
    # or offsets are taken from the verifier's report.
    shoff, = unpack_from('<I', blob, 32)
    step, count, shstr = unpack_from('<3H', blob, 46)
    sections = [unpack_from('<10I', blob, shoff + i * step) for i in range(count)]

    def name(at):
        return blob[at:blob.index(b'\0', at)]

    names = {name(sections[shstr][4] + s[0]): i for i, s in enumerate(sections)}
    ti, si = names[b'.rx_consumer'], names[b'.symtab']
    text, symtab = sections[ti], sections[si]
    strings = sections[symtab[6]][4]
    symbols = {name(strings + unpack_from('<I', blob, at)[0]): at
               for at in range(symtab[4], symtab[4] + symtab[5], symtab[9])}
    return ti, shoff + ti * step, shoff + si * step, text[4], text[5], symbols


def run(reader_raw, consumer_raw, stage_elf, selected_manifest):
    """Require a positive anchor and every negative's intended refusal reason."""
    elf = stage_elf if type(stage_elf) is bytes else Path(stage_elf).read_bytes()
    pc, pd = reader_raw
    cc, cd = consumer_raw
    proof = verify(reader_raw, consumer_raw, elf, selected_manifest)
    if (proof['hook'], proof['resume'], proof['code'], proof['data']) != (
            '6f60245e', 0x8400e636, sha256(cc).hexdigest(), sha256(cd).hexdigest()):
        raise AssertionError('positive anchor report disagrees with independent constants/digests')
    rejected = {}

    def bad(label, reason, *, child=consumer_raw, parent=reader_raw, blob=elf,
            manifest=selected_manifest, pin=None):
        try:
            verify(parent, child, blob, manifest, expected_elf_sha256=pin)
        except Refused as exc:
            if not str(exc).startswith(reason):
                raise AssertionError(f'{label}: expected {reason!r}, got {str(exc)!r}') from exc
            rejected[label] = str(exc)
        else:
            raise AssertionError(f'{label}: mutation was admitted')

    bad('reader CODE with consumer DATA', 'consumer: raw descriptor', child=(pc, cd))
    bad('consumer CODE with reader DATA', 'consumer: raw descriptor', child=(cc, pd))
    bad('rebound reader CODE as consumer', 'hook:', child=_rebind(pc, cd))
    bad('rebound but unknown reader', 'reader: wrong pinned raw identity', parent=_rebind(_flip(pc, 0xe440), pd))
    bad('rebound appended CODE', 'consumer: CODE', child=_rebind(cc + b'\0', cd))
    bad('rebound truncated CODE', 'consumer: CODE', child=_rebind(cc[:-1], cd))
    bad('extra DATA byte', 'consumer: DATA length', child=(cc, cd + b'\0'))
    bad('descriptor flags, valid hashes', 'consumer: raw descriptor', child=_rebind(cc, _flip(cd, 0x6410)))
    bad('rebound changed DATA payload', 'consumer: off-scope DATA', child=_rebind(cc, _flip(cd, 0x20)))
    for off in (0x632f, 0x6393, 0x63a7):
        bad(f'provisioned DATA slot at {off:#x}, valid hashes', 'consumer: provisioned loader slot',
            child=_rebind(cc, _flip(cd, off)))
    bad('rebound hook with link', 'hook:', child=_rebind(_flip(cc, 0xe51e, 0x80), cd))
    bad('rebound hook with wrong destination', 'hook:', child=_rebind(_flip(cc, 0xe520, 0x20), cd))
    bad('rebound body corruption', 'consumer: CODE body', child=_rebind(_flip(cc, 0x54b00), cd))

    ti, text_hdr, sym_hdr, text, size, sym = _elf_offsets(elf)
    for label, off in (
        ('startup detour', 0xe440), ('outer detour', 0xe4d4), ('first primary call', 0xe4e0),
        ('second primary call', 0xe4ea), ('first work call', 0xe500), ('second work call', 0xe510),
        ('native work guard', 0xe51a), ('non-displaced byte', 0xe522), ('native continuation', 0xe636),
        ('reader hook', 0xc284), ('reader body', 0x54400), ('enqueue', 0xac30), ('scheduler', 0xf8be),
        ('singleton publish hook', 0xc96c), ('singleton publish body', 0x54000),
        ('owner publish hook', 0xf5fe), ('owner publish body', 0x5402c),
        ('placement gap', 0x54aff), ('extra byte after section', 0x54b00 + size),
    ):
        bad(f'rebound CODE edit: {label}', 'consumer: off-scope CODE', child=_rebind(_flip(cc, off), cd))

    collision = {'start': 0x84054b00, 'end': 0x84054b02}
    layout = selected_manifest['memory_layout']
    bad('occupied zero-fill reservation', 'placement: overlaps',
        manifest={**selected_manifest, 'memory_layout': {**layout, 'occupied': layout['occupied'] + [collision]}})
    bad('selected section overlaps the consumer', 'placement: overlaps',
        manifest={**selected_manifest, 'sections': selected_manifest.get('sections', []) + [collision]})
    bad('missing reservation map', 'placement: missing', manifest={})

    bad('wrong ELF digest pin', 'ELF: reference pin mismatch', pin='0' * 64)
    bad('wrong ELF entry', 'ELF: wrong RV32', blob=_replace(elf, 24, pack('<I', 0x84054b02)))
    bad('RV32E ABI flag', 'ELF: wrong RV32', blob=_replace(elf, 36, pack('<I', 8)))
    bad('extra allocated section', 'ELF: expected exactly one nonempty allocated section',
        blob=_replace(elf, sym_hdr + 8, pack('<I', 2)))
    bad('section crosses next component', 'ELF: consumer section extent',
        blob=_replace(elf, text_hdr + 20, pack('<I', 0x1502)))
    bad('truncated ELF', 'ELF:', blob=elf[:24])
    for name in (b'rxs_publish', b'rxs_free', b'rxs_worker_tail'):
        label = name.decode('ascii')
        bad(f'wrong value for {label}', f'ELF: wrong absolute {label}', blob=_flip(elf, sym[name] + 4, 2))
    bad('non-absolute helper symbol', 'ELF: wrong absolute rxs_publish',
        blob=_replace(elf, sym[b'rxs_publish'] + 14, pack('<H', ti)))
    bad('undefined helper symbol', 'ELF: undefined symbol rxs_free',
        blob=_replace(elf, sym[b'rxs_free'] + 14, b'\0\0'))
    bad('empty consume extent', 'ELF: invalid function extent rxs_consume',
        blob=_replace(elf, sym[b'rxs_consume'] + 8, b'\0' * 4))

    addr, n = unpack_from('<II', elf, sym[b'w1700k_stage_enter'] + 4)
    enter = text + addr - 0x84054b00
    tail = enter + n - 4

    def width(at):
        return 4 if elf[at] & 3 == 3 else 2

    def change_both(label, reason, at, new):
        code_at = 0x54b00 + at - text
        bad(label, reason, child=_rebind(_replace(cc, code_at, new), cd), blob=_replace(elf, at, new))

    save = enter + width(enter)
    call = save + width(save)
    # Same instruction width, but save at new_sp+64 == caller_sp+0x30.
    change_both('bridge clobbers caller work word', 'ELF: bridge RA save', save,
                bytes.fromhex('86c0' if width(save) == 2 else '23201104'))
    change_both('bridge changes consume call with matching ROM', 'ELF: bridge call', call,
                bytes((elf[call] ^ 0x80,)))
    change_both('bridge leaves SP unrestored with matching ROM', 'ELF: bridge stack restore', tail - 1,
                bytes((elf[tail - 1] ^ 0x10,)))
    change_both('bridge links on tail with matching ROM', 'ELF: bridge tail', tail,
                bytes((elf[tail] ^ 0x80,)))
    change_both('bridge misses e636 with matching ROM', 'ELF: bridge tail', tail + 2,
                bytes((elf[tail + 2] ^ 0x20,)))
    return rejected


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--reader', required=True)
    cli.add_argument('--consumer', required=True)
    cli.add_argument('--stage-elf', required=True)
    cli.add_argument('--selected-manifest', required=True)
    a = cli.parse_args(argv)
    print(json.dumps(run(read_pair(a.reader), read_pair(a.consumer), a.stage_elf,
                         read_manifest(a.selected_manifest)), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
