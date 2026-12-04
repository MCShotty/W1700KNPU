"""Narrow source and image-metadata readers. No preprocessing or execution of C."""
import ast
from dataclasses import dataclass
from hashlib import sha256
import re

from start_native import Refusal, need

SOURCE_FILES = ('mt7996/mcu.c', 'mt7996/mcu.h', 'mt7996/regs.h', 'mt7996/mt7996.h',
                'mt7996/mmio.c', 'mt76_connac_mcu.c', 'mt76_connac_mcu.h',
                'mt76_connac.h', 'mt76.h', 'mcu.c')
TAGS = ('WM', 'DSP', 'WA')
STR = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
COMMENTS = re.compile(STR + r'|/\*.*?\*/|//[^\n]*', re.S)


def cleaned(s):
    return COMMENTS.sub(lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0])
                        if m[0].startswith('/') else m[0], s)


def close(s, p):
    end = {'(': ')', '{': '}'}[s[p]]
    depth, first = 0, s[p]
    for m in re.finditer(STR + r'|[(){}]', s[p:]):
        depth += (m[0] == first) - (m[0] == end)
        if depth == 0:
            return p + m.start()
    raise Refusal('unbalanced C fragment')


def ws(s, p):
    return p + re.match(r'\s*', s[p:]).end()


@dataclass(frozen=True)
class Def:
    file: str
    line: int
    name: str
    code: str

    def ref(self):
        return dict(file=self.file, line=self.line, symbol=self.name)

    def excerpt(self, pattern=None):
        # Source only. Never used on an image, boot log or capture.
        lines = [dict(line=self.line+i, text=txt.strip()) for i, txt in enumerate(self.code.split('\n'))
                 if txt.strip() and (pattern is None or re.search(pattern, txt))]
        need(len(lines) <= 160, 'source excerpt exceeds budget: ' + self.name)
        return dict(self.ref(), lines=lines)


class View:
    def __init__(self, files):
        need(set(files) == set(SOURCE_FILES), 'missing allowlisted source')
        self.hashes = {f: sha256(b).hexdigest() for f, b in files.items()}
        self.files = {f: cleaned(b.decode()) for f, b in files.items()}
        self.joined = '\n'.join(self.files.values()).replace('\\\n', ' ')

    def function(self, name, optional=False):
        found = []
        for f, c in self.files.items():
            for m in re.finditer(r'\b' + re.escape(name) + r'\s*(?=\()', c):
                end = ws(c, close(c, m.end())+1)
                if end < len(c) and c[end] == '{':
                    found.append(Def(f, c.count('\n', 0, m.start())+1, name, c[m.start():close(c, end)+1]))
        need(len(found) <= 1 and (found or optional), 'missing/ambiguous definition: ' + name)
        return found[0] if found else None

    def expr(self, code, bound=None, seen=()):
        code = re.sub(r'\b(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]+\b', r'\1', code)
        code = code.replace('&&', ' and ').replace('||', ' or ')
        code = re.sub(r'!(?!=)', ' not ', code)
        try:
            tree = ast.parse(code.strip(), mode='eval').body
        except SyntaxError as err:
            raise Refusal('not a supported C expression: ' + code) from err

        def read(n):
            if isinstance(n, ast.Constant) and type(n.value) is int:
                return n.value
            if isinstance(n, ast.Name):
                if n.id in (bound or {}):
                    return bound[n.id]
                return self.constant(n.id, seen)
            if isinstance(n, ast.BinOp):
                a, b = read(n.left), read(n.right)
                if isinstance(n.op, ast.BitOr):
                    return a | b
                if isinstance(n.op, ast.BitAnd):
                    return a & b
                if isinstance(n.op, ast.LShift) and 0 <= b < 64:
                    return a << b
            if isinstance(n, ast.UnaryOp):
                if isinstance(n.op, ast.Not):
                    return int(not read(n.operand))
                if isinstance(n.op, ast.USub):
                    return -read(n.operand)
            if isinstance(n, ast.BoolOp):
                op = all if isinstance(n.op, ast.And) else any
                return int(op(read(t) for t in n.values))
            if isinstance(n, ast.Compare) and len(n.ops) == 1:
                a, b = read(n.left), read(n.comparators[0])
                if isinstance(n.ops[0], ast.Eq):
                    return int(a == b)
                if isinstance(n.ops[0], ast.NotEq):
                    return int(a != b)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and not n.keywords:
                f, args = n.func.id, n.args
                if f in ('BIT', 'BIT_ULL') and len(args) == 1 and 0 <= (b := read(args[0])) < 64:
                    return 1 << b
                if f == 'GENMASK' and len(args) == 2:
                    hi, lo = map(read, args)
                    if 0 <= lo <= hi < 64:
                        return ((1 << (hi-lo+1)) - 1) << lo
                if f == 'FIELD_GET' and len(args) == 2:
                    mask, value = map(read, args)
                    if mask > 0:
                        return (mask & value) >> ((mask & -mask).bit_length()-1)
                if f == 'FIELD_PREP' and len(args) == 2:
                    mask, value = map(read, args)
                    if mask > 0:
                        low = mask & -mask
                        bits = mask // low
                        if not bits & (bits + 1) and 0 <= value <= bits:
                            return value * low
                if f.startswith('MCU_') and len(args) == 1 and isinstance(args[0], ast.Name):
                    return self.selector(f, args[0].id, seen)
            raise Refusal('unsupported constant expression: ' + code)
        return read(tree)

    def constant(self, name, seen=()):
        need(name not in seen and len(seen) < 16, 'cyclic C constant: ' + name)
        macro = re.findall(r'^\s*#\s*define[ \t]+' + name + r'[ \t]+([^\n]+)', self.joined, re.M)
        enum = [v for body in re.findall(r'\benum(?:\s+\w+)?\s*\{([^{}]*)\}', self.joined)
                for v in re.findall(r'\b' + name + r'\s*=\s*([^,\n]+)', body)]
        unique = set(x.strip() for x in [*macro, *enum])
        need(len(unique) == 1, 'missing/ambiguous explicit constant: ' + name)
        return self.expr(unique.pop(), seen=(*seen, name))

    def selector(self, macro, arg, seen=()):
        need(macro not in seen and len(seen) < 16, 'cyclic MCU selector')
        defs = set(re.findall(r'^\s*#\s*define[ \t]+' + macro + r'\((\w+)\)[ \t]+([^\n]+)',
                              self.joined, re.M))
        need(len(defs) == 1, 'missing/ambiguous selector: ' + macro)
        formal, body = defs.pop()
        body = re.sub(r'\s*##\s*' + formal + r'\b', arg, body)
        body = re.sub(r'\b' + formal + r'\b', arg, body)
        return self.expr(body, seen=(*seen, macro))

    def layout(self, name):
        widths = {'u8': 1, 'char': 1, '__le16': 2, 'u16': 2, '__le32': 4, 'u32': 4}
        matches = [(f, s, m) for f, s in self.files.items()
                   for m in re.finditer(r'\bstruct\s+' + re.escape(name) + r'\s*\{', s)]
        need(len(matches) == 1, 'missing/ambiguous layout: ' + name)
        f, s, m = matches[0]
        end = close(s, m.end()-1)
        packed = bool(re.match(r'\s*__packed\s*;', s[end+1:]))
        fields, off, alignment = {}, 0, 1
        for field in s[m.end():end].strip().rstrip(';').split(';'):
            match = re.fullmatch(r'\s*(\w+)\s+(\w+)\s*(?:\[\s*(\w+)\s*\])?\s*', field)
            need(match and match[1] in widths and match[2] not in fields, 'unsupported field of ' + name)
            kind, label, count = match.groups()
            n = self.expr(count) if count else 1
            need(0 < n <= 4096, 'invalid array extent in ' + name)
            w = widths[kind]
            align = 1 if packed else w
            alignment = max(alignment, align)
            off = (off+align-1) & -align
            fields[label] = [off, w*n]
            off += w*n
        return dict(name=name, size=(off+alignment-1) & -alignment, fields=fields,
                    file=f, line=s.count('\n', 0, m.start())+1)


def read_field(data, base, layout, key, width):
    found = layout['fields'].get(key)
    need(found and found[1] == width and 0 <= base+found[0] <= len(data)-width, 'invalid ' + key + ' field')
    pos = base + found[0]
    return int.from_bytes(data[pos:pos+width], 'little')


def ram_metadata(data, hdr, reg, override_bit):
    """Only region metadata, nothing from the firmware instruction/data payload."""
    tail = len(data) - hdr['size']
    n = read_field(data, tail, hdr, 'n_region', 1)
    first = tail - n*reg['size']
    need(0 < n <= 255 and first >= 0 and tail >= 0, 'truncated/empty RAM region table')
    need(type(override_bit) is int and 0 < override_bit < 256 and not override_bit & (override_bit-1),
         'override feature is not one bit in feature_set')
    address, index, total = 0, None, 0
    for i in range(n):
        b = first + i*reg['size']
        length = read_field(data, b, reg, 'len', 4)
        load = read_field(data, b, reg, 'addr', 4)
        flags = read_field(data, b, reg, 'feature_set', 1)
        total += length
        need(total <= first, 'RAM regions extend over metadata')
        if flags & override_bit:
            index, address = i, load  # last tagged region wins, even if addr is zero
    return dict(regions=n, start_addr=address, override_region=index, region_bytes=total,
                bytes_between_regions_and_table=first-total)


def recipe(view, assets):
    fn = view.function('mt7996_mcu_send_ram_firmware')
    c = fn.code
    m = re.search(r'if\s*\(\s*region->feature_set\s*&\s*(FW_FEATURE_\w+)\s*\)\s*\{?\s*override\s*=\s*addr\s*;', c)
    call = re.search(r'\bmt76_connac_mcu_start_firmware\(\s*&\w+->mt76\s*,\s*override\s*,\s*option\s*\)', c)
    need(m and call and re.search(r'\baddr\s*=\s*le32_to_cpu\(\s*region->addr\s*\)', c)
         and re.search(r'\boverride\s*=\s*0\b', c) and len(re.findall(r'\boverride\s*=(?!=)', c)) == 2
         and not re.search(r'\bcontinue\s*;', c[:m.start()]) and re.search(r'\boption\s*=\s*0\b', c),
         'unrecognized RAM start address path; review ' + fn.file)
    cond = r'(override|type\s*==\s*MT7996_RAM_TYPE_(?:WA|DSP))'
    opts = list(re.finditer(r'(?:(else)\s+)?if\s*\(\s*' + cond + r'\s*\)\s*\{?\s*option\s*(\|?=)\s*(FW_START_\w+)\s*;', c))
    tags = lambda x: x.split('_')[-1]
    need(len(opts) == 3 and {tags(t[2]) for t in opts} == {'override', 'WA', 'DSP'}
         and all(m.end() <= t.start() < call.start() for t in opts)
         and len(re.findall(r'\boption\s*[|&^+\-]?=(?!=)', c)) == 4
         and all(not t[1] or (i and tags(opts[i-1][2]) in ('WA', 'DSP') and tags(t[2]) in ('WA', 'DSP'))
                 for i, t in enumerate(opts)), 'unrecognized RAM start option path')
    values = {tags(t[2]): view.constant(t[4]) for t in opts}
    need(len(set(values.values())) == 3 and all(0 < v < 2**32 and not v & (v-1) for v in values.values()),
         'invalid/conflicting START bits')
    trailer = view.layout('mt7996_fw_trailer')
    region = view.layout('mt7996_fw_region')
    feature = view.constant(m[1])
    rows = {}
    for tag in TAGS:
        row = ram_metadata(assets[tag], trailer, region, feature)
        option = 0
        for t in opts:
            key = tags(t[2])
            if key == tag or (key == 'override' and row['start_addr']):
                option = option | values[key] if t[3] == '|=' else values[key]
        rows[tag] = dict(row, option=option,
                         host_requested_override_pc_candidate=(row['start_addr'] or None) if option & values['override'] else None)
    return dict(source=fn.excerpt(r'override|option|feature_set|_TYPE_|start_firmware'),
                cid=view.selector('MCU_CMD', 'FW_START_REQ'), feature={m[1]: feature},
                option_bits={t[4]: values[tags(t[2])] for t in opts}, trailer=trailer, region=region, images=rows)


def _stmt(c, p):
    p = ws(c, p)
    if c[p] == '{':
        end = close(c, p)
        return ('block', c[p+1:end]), end+1
    m = re.match(r'if\s*(?=\()', c[p:])
    if m:
        a = p+m.end()
        z = close(c, a)
        yes, end = _stmt(c, z+1)
        n = ws(c, end)
        no = ('block', '')
        if re.match(r'else\b', c[n:]):
            no, end = _stmt(c, n+4)
        return ('if', c[a+1:z], yes, no), end
    end = c.find(';', p)
    need(end >= 0 and not re.search(r'[{}]', c[p:end]), 'unsupported parser statement')
    return ('line', c[p:end].strip()), end+1


def matched_legacy_source(view, fn, cid):
    """Symbolic source specialization only. No response bytes, parser invocation or MCU."""
    code = fn.code[fn.code.index('{')+1:fn.code.rfind('}')]
    bound = {'skb': 1, 'cmd': cid}
    executed = []

    def select(stmt):
        k, *args = stmt
        if k == 'if':
            cond, yes, no = args
            cond = re.sub(r'\b(?:seq\s*!=\s*rxd->seq|rxd->seq\s*!=\s*seq)\b', '0', cond)
            return select(yes if view.expr(cond, bound) else no)
        if k == 'block':
            p = ws(args[0], 0)
            while p < len(args[0]):
                child, p = _stmt(args[0], p)
                if select(child):
                    return True
                p = ws(args[0], p)
            return False
        line = args[0]
        match = re.fullmatch(r'(?:int|u32)\s+(mcu_cmd|ret)\s*=\s*(.*)', line, re.S)
        if match:
            bound[match[1]] = view.expr(match[2], bound)
        executed.append(' '.join(line.split()))
        return bool(re.match(r'return\b', line))

    try:
        select(('block', code))
    except (Refusal, IndexError):
        return dict(verified=False, reason='unsupported source branch; inspect the exact parser below')
    harmless = (r'struct \w+ \*rxd', r'(?:int|u32) (?:ret|mcu_cmd)\s*=.*', r'rxd\s*=\s*\(struct \w+\s*\*\)\s*skb->data',
                r'skb_pull\(skb,\s*sizeof\(\*rxd\)\)', r'return ret', r'return 0')
    if not executed or executed[-1] not in ('return ret', 'return 0') or not all(
            any(re.fullmatch(pat, line) for pat in harmless) for line in executed):
        return dict(verified=False, reason='unreviewed matched-legacy path', selected_statements=executed)
    value = 0 if executed[-1] == 'return 0' else bound.get('ret')
    return dict(verified=value is not None, source_return=value, status_field_read=False,
                selected_statements=executed)


def transport(view, cid):
    send = view.function('mt7996_mcu_send_message')
    fill = set(re.findall(r'\bmt76_connac[23]_mcu_fill_message\b', send.code))
    if fill:
        need(len(fill) == 1, 'ambiguous START TXD builder')
        frame = view.function(fill.pop())
    else:
        need(all(s in send.code for s in ('mcu_txd->seq = seq', '*wait_seq = seq', 'mcu.msg_seq & 0xf')),
             'unrecognized inline START TXD builder')
        frame = send
    rx = view.function('mt7996_mcu_rx_event')
    parse = view.function('mt7996_mcu_parse_response')
    queue = view.function('mt76_mcu_rx_event')
    wait = (view.function('mt76_mcu_skb_send_and_get_msg', optional=True)
            or view.function('mt76_mcu_skb_send_msg'))
    need('FW_SCATTER' in send.code and 'msg_seq' in frame.code and 'wait_seq' in frame.code
         and 'mt76_mcu_rx_event' in rx.code and 'skb_queue' in queue.code and 'wake_up' in queue.code,
         'unrecognized START TX/RX route')
    missing = re.search(r'if\s*\(\s*!skb\s*\)\s*', parse.code)
    need(missing, 'missing RX timeout branch')
    start = missing.end()
    end = close(parse.code, start) if parse.code[start] == '{' else parse.code.index(';', start)
    need(re.search(r'\breturn\s+-ETIMEDOUT\s*;', parse.code[start:end+1])
         and re.search(r'if\s*\(\s*(?:seq\s*!=\s*rxd->seq|rxd->seq\s*!=\s*seq)\s*\)\s*\{?\s*return\s+-EAGAIN\s*;', parse.code),
         'unrecognized response identity/timeout path')
    rxd = re.search(r'\bstruct\s+(\w+)\s*\*rxd\s*;', parse.code)
    need(rxd, 'missing MCU RX descriptor type')
    shape = view.layout(rxd[1])
    need(shape['fields'].get('seq', [None, None])[1] == 1, 'unexpected RX sequence width')
    return dict(tx_route=send.excerpt(), tx_header=frame.excerpt(), rx_route=rx.excerpt(),
                rx_queue=queue.excerpt(), waiter=wait.excerpt(), parser=parse.excerpt(), rxd=shape,
                no_skb_return='-ETIMEDOUT', different_seq_return='-EAGAIN',
                matched_start=matched_legacy_source(view, parse, cid))


def fw_state_lines(view):
    return [dict(file=f, line=i, text=line.strip()) for f in ('mt7996/mcu.c', 'mt7996/regs.h')
            for i, line in enumerate(view.files[f].splitlines(), 1)
            if re.search(r'FW_STATE|SWDEF.*MODE|MT_TOP_MISC|mt76_poll_msec', line)]
