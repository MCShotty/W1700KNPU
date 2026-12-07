"""In-memory static cases; the fixture never executes or leaves this process."""
from struct import pack
import unittest

import image_contract as c


def elf32(sections, symbols=(), kind=2):
    data, names, strings = bytearray(c.EH.size), bytearray(b'\0'), bytearray(b'\0')
    rows = [(0,) * 10]

    def string(tab, text):
        off = len(tab)
        tab.extend(text.encode('ascii') + b'\0')
        return off

    def add(name, typ, flags, pc, body, link=0, entsize=0):
        off = string(names, name)
        data.extend(bytes(-len(data) % 4))
        rows.append((off, typ, flags, pc, len(data), len(body), link, 0, 1, entsize))
        data.extend(body)
        return len(rows) - 1

    indices = {name: add(name, 1, 6, pc, body) for name, pc, body in sections}
    if symbols:
        entries = bytes(c.SYM.size) + b''.join(
            c.SYM.pack(string(strings, sym), pc, n, 0x12, 0, indices[sec])
            for sym, pc, n, sec in symbols)
        strings_index = add('.strtab', 3, 0, 0, strings)
        add('.symtab', 2, 0, 0, entries, strings_index, c.SYM.size)
    names_index = add('.shstrtab', 3, 0, 0, names)
    shoff = len(data)
    data.extend(b''.join(c.SH.pack(*row) for row in rows))
    data[:c.EH.size] = c.EH.pack(b'\x7fELF\x01\x01\x01', kind, 243, 1, 0, 0, shoff, 1,
                                  c.EH.size, 0, 0, c.SH.size, len(rows), names_index)
    return bytes(data)


def jump(pc, dest, link=0):
    d = (dest - pc) & 0x1fffff
    return ((d & 0x100000) << 11 | (d & 0x7fe) << 20 | (d & 0x800) << 9
            | (d & 0xff000) | link << 7 | 0x6f)


def words(*items):
    return pack('<' + 'I' * len(items), *items)


def put(code, pc, data):
    off = pc - c.BASE
    code[off:off + len(data)] = data


class Fixture:
    def __init__(self):
        r = c.ROUTE
        self.parent = bytearray(r - c.BASE + c.ISLAND_SIZE + 16)
        self.stock = elf32([('.old-first', c.FIRST, b'\x1c\x40\x99\xe7'),
                            ('.old-retry', c.RETRY, b'\x1c\x40\xfd\xdb')])
        self.reference = elf32([('.original', 0, bytes.fromhex('1c4099e71c40fddb'))], kind=1)
        put(self.parent, c.FIRST, bytes.fromhex('1c4099e7'))
        put(self.parent, c.RETRY, bytes.fromhex('1c40fddb'))
        put(self.parent, c.WAIT, words(0x06400513, jump(c.DELAY, c.BASE + 0x400, 1)))
        self.child = self.parent.copy()
        self.data = {}
        self.patch('.rw_first', words(jump(c.FIRST, r)))
        self.patch('.rw_retry', words(jump(c.RETRY, r)))
        self.patch('.rw_route', words(
            0xff010113, 0x00112623, 0x00a12423, jump(r + 12, c.LEAF, 1),
            0x00050793, 0x00812503, 0x00c12083, 0x01010113, 0x00078463,
            jump(r + 36, c.SPAN), jump(r + 40, c.WAIT)))
        self.patch('.rw_text', words(0x852347b7, 0x1247a503) + b'\x82\x80')
        self.leaf_pin = c.digest(self.data['.rw_text'])
        self.sym_delta = 0

    def patch(self, name, body):
        self.data[name] = body
        put(self.child, c.SPECS[name][0], body)

    def candidate(self):
        return elf32([(name, pc, self.data[name]) for name, (pc, _, _) in c.SPECS.items()],
                     [(sym, pc, n + (self.sym_delta if pc == c.LEAF else 0), name)
                      for name, (pc, n, sym) in c.SPECS.items()])

    def verify(self):
        def owner_hash(code):
            return c.digest(c.at(code, c.BUILDER, 212))

        parent, child = bytes(self.parent), bytes(self.child)
        candidate = self.candidate()
        older = dict(code=c.digest(parent), sections={name: dict(pc=pc, bytes=n,
                      sha256=c.digest(c.at(parent, pc, n))) for name, (pc, n) in c.W30.items()})
        build = dict(parent_code=older['code'], code=c.digest(child), elf=c.digest(candidate),
                     reference_elf=c.digest(self.reference), different_code_bytes=54,
                     sections={name: dict(pc=pc, bytes=n, sha256=c.digest(self.data[name]))
                               for name, (pc, n, _) in c.SPECS.items()},
                     symbols={sym: dict(pc=pc, bytes=n) for pc, n, sym in c.SPECS.values()},
                     superseded=dict(generation='2026-12-05-npu-pool-setup', section='.setup_builder',
                                     bytes=212, pc=c.BUILDER, sites=[c.FIRST, c.RETRY], changed=8,
                                     unchanged_outside=204, before=owner_hash(parent),
                                     after=owner_hash(child)))
        return c.verify_images(parent, child, candidate, self.stock, self.reference, build, older,
                               leaf_pin=self.leaf_pin)


class ImageContractTests(unittest.TestCase):
    def test_full_static_fixture(self):
        report = Fixture().verify()
        self.assertEqual(report['different_code_bytes'], 54)
        self.assertEqual(report['original'], dict(
            truth_tables={k: dict(zero=c.WAIT, nonzero=c.SPAN) for k in ('first', 'retry')},
            stock=dict(first='native-address', retry='native-address'),
            reference=dict(first='aligned-fragment', retry='aligned-fragment')))
        self.assertEqual(report['route']['call'], dict(pc=c.ROUTE + 12, link=c.ROUTE + 16, target=c.LEAF))
        self.assertEqual(report['route']['leaf']['read_address'], 0x85234124)
        self.assertEqual(report['superseded']['unchanged_outside'], 204)

    def test_redigested_preimages_and_delay(self):
        for pc, match in ((c.FIRST + 3, 'compressed preimage'), (c.RETRY + 1, 'compressed preimage'),
                          (c.WAIT + 3, 'argument'), (c.DELAY, 'native delay does not link')):
            with self.subTest(pc=pc):
                f = Fixture()
                f.parent[pc - c.BASE] ^= 0x80 if pc == c.DELAY else 1
                with self.assertRaisesRegex(c.ContractError, match):
                    f.verify()
        f = Fixture()
        f.reference = elf32([('.original', 0, bytes.fromhex('1c4099e71c40fcdb'))], kind=1)
        with self.assertRaisesRegex(c.ContractError, 'original ELF preimage'):
            f.verify()

    def test_redigested_route(self):
        for index, w, match in (
            (2, 0x00a12823, 'private frame'),
            (3, jump(c.ROUTE + 12, c.LEAF), 'rejoin'),
            (5, 0x00812583, 'restore original registers'),
            (8, 0x00070463, 'test is not solely'),
            (9, jump(c.ROUTE + 36, c.SPAN, 1), 'link exactly once'),
            (10, jump(c.ROUTE + 40, c.SPAN), 'rejoin'),
        ):
            with self.subTest(index=index):
                f = Fixture()
                off = 4 * index
                route = f.data['.rw_route']
                f.patch('.rw_route', route[:off] + words(w) + route[off + 4:])
                with self.assertRaisesRegex(c.ContractError, match):
                    f.verify()
        f = Fixture()
        f.patch('.rw_retry', words(jump(c.RETRY, c.ROUTE, 1)))
        with self.assertRaisesRegex(c.ContractError, 'no-link jump'):
            f.verify()

    def test_leaf_no_arg_and_exact_delta(self):
        f = Fixture()
        body = words(0x852347b7, 0x0007a503) + b'\x82\x80'
        f.patch('.rw_text', body)
        with self.assertRaisesRegex(c.ContractError, 'unattested'):
            f.verify()
        f.leaf_pin = c.digest(body)  # synthetic alternative address only for the delta control
        with self.assertRaisesRegex(c.ContractError, 'measured 53'):
            f.verify()
        body = words(0x852347b7, 0x00052503) + b'\x82\x80'
        with self.assertRaisesRegex(c.ContractError, 'fixed address'):
            c.read_leaf(body, c.digest(body))

    def test_redigested_inheritance_and_gaps(self):
        for pc, match in ((c.BASE + 4, 'gap'), (c.SPAN, 'W28 builder changes'),
                          (c.W30['.sc_force'][0], 'W30 inheritance'),
                          (c.ROUTE - 2, 'gap'), (c.LEAF + 10, 'tail'),
                          (c.ROUTE + c.ISLAND_SIZE + 1, 'tail')):
            with self.subTest(pc=pc):
                f = Fixture()
                f.child[pc - c.BASE] ^= 1
                with self.assertRaisesRegex(c.ContractError, match):
                    f.verify()

    def test_elf_symbol_and_bounds(self):
        f = Fixture()
        f.sym_delta = -2
        with self.assertRaisesRegex(c.ContractError, 'w31_read_resident'):
            f.verify()
        with self.assertRaises(c.ContractError):
            c.Elf32(f.candidate()[:-1])


if __name__ == '__main__':
    unittest.main()
