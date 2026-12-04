"""Offline, selected-STOP evidence checker. No guest or device interface."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct


HOST_BASE = 0x83000000
CPU_BASE = 0x43000000
PLAN_BYTES = 256
PACKET_BYTES = 80
MBOX = 0x1EC0C000
ADDR_REG, LENGTH_REG, FLAGS_REG = (MBOX + off for off in (0x30, 0x34, 0x3C))
INPUT_REGS = (ADDR_REG, LENGTH_REG, FLAGS_REG)
RV32_END = 1 << 32
WORDS = struct.Struct('<20I')
HEX_PACKET = re.compile(r'[0-9a-fA-F]{160}')
WIRE_SHA256 = 'fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5'
STOP_PATH = ('npu_control_v2_dispatch_gate', 'npu_admission_control', 'npu_barrier_stop')


class AliasError(ValueError):
    """Malformed or insufficient evidence for the selected alias."""


def _need(ok, why):
    if not ok:
        raise AliasError(why)


def _object(value, name):
    _need(type(value) is dict, f'missing or malformed {name}')
    return value


def _array(value, name):
    _need(type(value) is list, f'missing or malformed {name}')
    return value


def _u32(value, name):
    _need(type(value) is int and 0 <= value < RV32_END, f'{name} is not a u32')
    return value


def _span(address, width):
    lo = _u32(address, 'access address')
    size = _u32(width, 'access width')
    _need(0 < size <= RV32_END - lo, 'empty or wrapping access')
    return lo, lo + size


def _words(text):
    _need(type(text) is str and HEX_PACKET.fullmatch(text), 'expected exactly 80 hex-encoded bytes')
    return WORDS.unpack(bytes.fromhex(text))


def _stop_pair(row, *, version, caps):
    _need(type(row) is list and len(row) == 4 and _u32(row[0], 'wire serial') == 9,
          'not the selected STOP wire row')
    q, r = _words(row[1]), _words(row[3])
    _need(q[:3] == (63, 0, 0x3243514E) and r[:3] == (63, 0, 0x3252514E),
          'not a V2 API-0 request/reply envelope')
    _need(q[3:5] == r[3:5] == (version, PACKET_BYTES), 'wrong V2 version or in-band size')
    _need(q[5:7] == r[5:7] == (2, 1) and q[16] == r[16] == 3,
          'not STOP at the selected epoch and sequence')
    _need(r[10] == caps, 'different reply capabilities from the reference')
    return q, r, _u32(row[2], 'outgoing flags')


def _irq_inputs(irq):
    _need(_u32(irq.get('source'), 'IRQ source') == 8 and _u32(irq.get('hart'), 'IRQ hart') == 0,
          'not the selected hart-0 mailbox IRQ')
    values = {}
    for read in _array(irq.get('input_reads'), 'IRQ input register reads'):
        read = _object(read, 'IRQ register read')
        lo, hi = _span(read.get('address'), read.get('width'))
        _need(lo in INPUT_REGS and lo not in values and hi - lo == 4 and read.get('op') == 'read',
              f'unexpected mailbox input observation at {lo:#x}')
        values[lo] = _u32(read.get('value'), 'input register value')
    _need(set(values) == set(INPUT_REGS), 'incomplete mailbox input register reads')
    return tuple(values[reg] for reg in INPUT_REGS)


def prefix_candidate(trace):
    """Return just the candidate half-open footprint, not an alias proof.

    Consumes the complete s2 other_bus_accesses list for the named STOP
    functions. Known register and unexplained spans remain distinct failures.
    """
    trace = _object(trace, 'named STOP trace')
    first, end = RV32_END, 0
    for event in _array(trace.get('other_bus_accesses'), 'named STOP bus accesses'):
        event = _object(event, 'STOP bus access')
        lo, hi = _span(event.get('address'), event.get('width'))
        if lo in (MBOX, *INPUT_REGS) and hi == lo + 4:
            raise AliasError(f'unexpected mailbox register access in STOP body at {lo:#x}')
        _need(CPU_BASE <= lo < hi <= CPU_BASE + PACKET_BYTES,
              f'unmodeled bus span [{lo:#x}, {hi:#x}) in STOP body')
        _need(hi == lo + 4 and (lo & 3) == 0 and event.get('op') in ('read', 'write'),
              f'not a traced packet word access at {lo:#x}')
        _need((_u32(event.get('pc'), 'packet access PC') & 1) == 0, 'unaligned packet access PC')
        first, end = min(first, lo), max(end, hi)
    _need((first, end) == (CPU_BASE, CPU_BASE + PACKET_BYTES), 'missing packet footprint endpoints')
    return first, end


def _gate_entry(trace):
    entries = _array(trace.get('entries'), 'STOP control entries')
    names = [_object(e, 'STOP control entry').get('event') for e in entries]
    _need(tuple(name for name in names if name in STOP_PATH) == STOP_PATH,
          'missing, duplicated or misordered selected STOP path')
    return entries[names.index(STOP_PATH[0])]


def _reconcile(row, capture, *, version, caps):
    """Compare one reference frame and one passive capture; also used for fixtures."""
    request, reply, outgoing = _stop_pair(row, version=version, caps=caps)
    capture = _object(capture, 'STOP capture')
    _need(_u32(capture.get('serial'), 'capture serial') == row[0], 'different capture serial')
    for field, encoded in (('request_sha256', row[1]), ('reply_sha256', row[3])):
        _need(capture.get(field) == sha256(bytes.fromhex(encoded)).hexdigest(), f'different captured {field}')
    _need(_u32(capture.get('reply_flags'), 'captured reply flags') == outgoing, 'different captured reply flags')
    plan = _object(capture.get('plan'), 'provisioned request window')
    base = _u32(plan.get('request_base'), 'plan base')
    capacity = _u32(plan.get('request_bytes'), 'plan capacity')
    _need((base, capacity) == (HOST_BASE, PLAN_BYTES), 'unproved request plan window')

    address, length, incoming = _irq_inputs(_object(capture.get('irq'), 'selected IRQ observation'))
    function = (incoming >> 11) & 15
    _need(incoming == 1 and function == 0, 'not the selected incoming function-0 flags')
    _need(address == base and (address & 3) == 0, 'incoming address is not the exact plan base')
    _need(length == PACKET_BYTES, 'incoming length is not exactly 80 bytes')
    _, host_end = _span(address, length)
    _need(host_end <= _span(base, capacity)[1], 'request exceeds provisioned window')
    # Apply the mask only AFTER exact host-base and length checks. No generic
    # address normalization and no inferred RAM coverage of the backing window.
    alias = (address & 0x3FFFFFFF) | 0x40000000
    _, alias_end = _span(alias, length)
    _need(alias == CPU_BASE and alias_end <= _span(alias, capacity)[1], 'unproved CPU alias window')

    trace = _object(capture.get('trace'), 'named STOP trace')
    gate = _gate_entry(trace)
    pc = _u32(gate.get('pc'), 'V2 gate entry PC')
    _need((pc & 1) == 0, 'unaligned V2 gate entry PC')
    a3 = _u32(gate.get('a3'), 'V2 gate entry a3')
    a4 = _u32(gate.get('a4'), 'V2 gate entry a4')
    _need((a3, a4) == (alias, length), 'wrong packet pointer or length at V2 gate entry')
    _need(prefix_candidate(trace) == (a3, a3 + a4), 'trace does not corroborate V2 packet span')

    # This is a consistency check on the return handshake, not authorization.
    _need(outgoing == ((incoming & 0x7801) | (1 << 2) | 2), 'different selected return flags')
    return dict(serial=row[0], plan_bytes=capacity, packet_bytes=length,
                host_packet_span=[address, host_end], cpu_packet_span=[a3, alias_end],
                gate_pc=pc, gate_a3=a3, gate_a4=a4, mailbox_base=MBOX, function=function,
                incoming_flags=incoming, outgoing_flags=outgoing,
                api=request[1], request_magic=request[2], reply_magic=reply[2],
                version=reply[3], status=reply[9], caps=reply[10],
                authorizes_reclaim_or_restart=False)


def verify_selected(raw_wire, capture):
    """Check the wire-pinned case against same-run, passive IRQ and STOP records."""
    _need(type(raw_wire) is bytes and sha256(raw_wire).hexdigest() == WIRE_SHA256,
          'unidentified wire bytes (need the selected raw 339-row transcript)')
    rows = json.loads(raw_wire)
    _need(type(rows) is list and len(rows) == 339, 'unexpected selected wire shape')
    row = rows[8]
    _need(type(row) is list and len(row) == 4, 'unexpected selected STOP row shape')
    # The authenticated reply supplies these numeric values; accepting an
    # arbitrary input capability mask as a reference would be circular.
    reply = _words(row[3])
    report = _reconcile(row, capture, version=reply[3], caps=reply[10])
    return dict(wire_sha256=WIRE_SHA256, **report)


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, f'duplicate capture field {key!r}')
        obj[key] = value
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_wire', type=Path)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    try:
        capture = json.loads(args.capture.read_bytes(), object_pairs_hook=_unique_keys)
        report = verify_selected(args.raw_wire.read_bytes(), capture)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'rejected: {exc}\n')
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
