#!/usr/bin/env python3
"""Classify the scoped RX IRQ receipts. Read local text only; never replay them."""
import argparse
import json
from pathlib import Path
import re

BINDINGS = Path('research/checkpoints/2026-12-04-npu-api-workers/BINDINGS.json')
IRQ_ROUTE = Path('research/checkpoints/2026-12-04-tx7-joint-irq/IRQ_ROUTE.json')
BITS = (16, 17)

# Literal instruction excerpts from s8; --native can instead read the listing.
NATIVE_S8 = """\
ram:8400c2c0 auipc a4,0xba8f6
ram:8400c2c4 addi a4,a4,0x7e0
ram:8400c2c8 c.lw a4,0x0(a4)
ram:8400c2d8 c.lw a4,0x4(a5)
ram:8400c3fa auipc a5,0xba8f8
ram:8400c3fe addi a5,a5,0x216
ram:8400c402 c.lw a4,0x0(a5)
ram:8400c412 c.sw a5,0x0(a4)
ram:8400c48c auipc a5,0xba8f8
ram:8400c490 addi a5,a5,0x184
ram:8400c494 c.lw a4,0x0(a5)
ram:8400c4a0 c.sw s0,0x0(a4)
ram:8400c4d6 auipc a5,0xba8f6
ram:8400c4da addi a5,a5,0x5c6
ram:8400c4de c.lw a5,0x0(a5)
ram:8400c4e0 c.sw a4,0x8(a5)
ram:8400c76a auipc a6,0xba8f5
ram:8400c76e addi a6,a6,0x7d2
ram:8400c77a lw a3,0x0(a6)
ram:8400c77e c.slli a4,0x4
ram:8400c780 c.add a4,a3
ram:8400c784 beq a3,a0,0x8400c96c
ram:8400c96c c.sw s0,0x4(a4)
ram:8400c96e c.sw a5,0x8(a4)
ram:8400c974 c.li a3,0x4
ram:8400c976 c.sw a3,0x0(a4)
"""

RADIO = {
    'radio_ack_sn': ('indication_ack', 'MT_RRO_ACK_SN_CTRL',
                     'WLAN_FUNC_SET_WAIT_TX_RING_PCIE_ADDR', 3, 0x2000A050),
    'radio_indication_consumer': ('indication_regs', 'MT_RXQ_RRO_IND_RING_BASE',
                                  'WLAN_FUNC_SET_WAIT_PCIE_ADDR', 8, 0x2000A040),
}
LOCAL_STORES = {
    0x8400C4A8: (0x3E901FD4, 4, 'decoder_cursor'),
    0x8400C4C8: (0x3E903908, 1, 'decoder_consumer_batch_counter'),
    0x8400C4E6: (0x3E903908, 1, 'decoder_consumer_batch_counter'),
    0x8400C934: (0x3E904590, 1, 'decoder_wrap_generation'),
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def hx(value):
    return f'0x{value:08x}'


def native_sites(text):
    ops = {}
    for line in text.splitlines():
        m = re.fullmatch(r'(?:\d+:[ \t]*)?ram:([0-9a-fA-F]{8})[ \t]+(.+)', line.strip())
        if m:
            pc = int(m[1], 16)
            need(pc not in ops, f'duplicate s8 instruction {hx(pc)}')
            ops[pc] = m[2]

    def imm(pc, prefix, suffix=''):
        m = re.fullmatch(re.escape(prefix) + r'(-?0x[0-9a-f]+)' + re.escape(suffix),
                         ops.get(pc, ''))
        need(m is not None, f'unrecognized s8 instruction at {hx(pc)}')
        return int(m[1], 16)

    def cell(pc, reg):
        # AUIPC uses its own PC. Truncation to RV32 handles the signed upper immediate.
        return (pc + (imm(pc, f'auipc {reg},') << 12) +
                imm(pc + 4, f'addi {reg},{reg},')) & 0xffffffff

    sites = {}
    for root, pc, ptr, src, kind, ref in (
        (0x8400C3FA, 0x8400C412, 'a4', 'a5', 'radio_ack_sn', 's8:475-487'),
        (0x8400C48C, 0x8400C4A0, 'a4', 's0', 'radio_ack_sn', 's8:525-536'),
        (0x8400C4D6, 0x8400C4E0, 'a5', 'a4', 'radio_indication_consumer', 's8:537-558'),
    ):
        load = root + 8
        need(ops.get(load) == f'c.lw {ptr},0x0(a5)', f'changed pointer load at {hx(load)}')
        sites[pc] = dict(kind=kind, cell=cell(root, 'a5'), load=load,
                         offset=imm(pc, f'c.sw {src},', f'({ptr})'), ref=ref)
    need([s['offset'] for s in sites.values()] == [0, 0, 8], 'changed s8 port displacement')

    for pc, op in ((0x8400C2C8, 'c.lw a4,0x0(a4)'), (0x8400C2D8, 'c.lw a4,0x4(a5)'),
                   (0x8400C77A, 'lw a3,0x0(a6)'), (0x8400C77E, 'c.slli a4,0x4'),
                   (0x8400C780, 'c.add a4,a3'), (0x8400C784, 'beq a3,a0,0x8400c96c'),
                   (0x8400C96C, 'c.sw s0,0x4(a4)'), (0x8400C96E, 'c.sw a5,0x8(a4)'),
                   (0x8400C974, 'c.li a3,0x4'), (0x8400C976, 'c.sw a3,0x0(a4)')):
        need(ops.get(pc) == op, f'changed s8 trace anchor at {hx(pc)}')
    follow = {
        'indication_input': dict(base_cell=hx(cell(0x8400C2C0, 'a4')), base_load='0x8400c2c8',
                                 generation_load='0x8400c2d8', evidence='s8:374-386'),
        'software_queue_candidate': dict(base_cell=hx(cell(0x8400C76A, 'a6')), base_load='0x8400c77a',
                                         slot_stride=16, state_store='0x8400c976', state=4,
                                         evidence='s8:775-788,957-978',
                                         scope='static; join to the s2 staging FIFO is unproven'),
    }
    return sites, follow


def classify_radio(data, sites):
    need(all(data[k] is False for k in ('physical', 'electrical_irq_observed', 'drain')),
         'not the offline s1 evidence scope')
    bindings = {b['cell']: b for b in data['setup']['bindings']}
    bases = {}
    for s in sites.values():
        name, register, command, index, address = RADIO[s['kind']]
        b = bindings[name]
        need((b['register'], b['command'], b['linux_index'], b['cell_address'], b['observed_at_anchor']) ==
             (register, command, index, s['cell'], address), f'changed s1 setup binding: {name}')
        bases[s['load']] = address
    loads = {s['load']: s for s in sites.values()}
    seen, trials = set(), []
    need(data['trials'], 'missing s1 trials')
    for trial in data['trials']:
        cap = trial['capture']
        need(cap['physical'] is False and cap['space'] == 'bus' and cap['returned'] is True and
             cap['entry'] == 0x8400C284 and cap['rc'] == 0, 'not an s1 isolated decoder capture')
        need([r for r in cap['events'] if r[0] == 's'] == trial['retired'], 's1 retired/events disagree')
        loaded, stores = {}, []
        for op, pc, addr, width, value in cap['events']:
            need(op in ('r', 's') and all(type(n) is int for n in (pc, addr, width, value)) and
                 width in (1, 2, 4) and 0 <= value < (1 << (8 * width)), 'bad s1 CPU event')
            if op == 'r':
                if pc in loads:
                    need((addr, width, value) == (loads[pc]['cell'], 4, bases[pc]),
                         f'changed pointer load at {hx(pc)}')
                    loaded[pc] = value
                continue
            if pc in sites:
                s = sites[pc]
                ptr = loaded.pop(s['load'], None)
                need(ptr is not None and width == 4 and addr == ptr + s['offset'],
                     f'no matching pointer/address proof for {hx(pc)}')
                kind = s['kind']
            else:
                local = LOCAL_STORES.get(pc)
                need(local is not None and local[:2] == (addr, width), f'unclassified s1 store at {hx(pc)}')
                kind = local[2]
            stores.append(dict(pc=hx(pc), address=hx(addr), width=width, value=value, kind=kind))
            seen.add(pc)
        trials.append(dict(fixture_head=trial['head'], stores=stores))
    return dict(scope='s1 isolated guest CPU on synthetic indication input; not electrical', trials=trials,
                port_sites=[dict(pc=hx(pc), pointer_load=hx(s['load']), cell=hx(s['cell']),
                                 kind=s['kind'], bound_address=hx(bases[s['load']] + s['offset']),
                                 recorded_cpu_store=pc in seen, assembly=s['ref']) for pc, s in sites.items()])


def gic_entry(board, index):
    r = board['entries'][index]
    t, spi, flags = r['cells']
    need((t, flags, r['rc'], r['hwirq'], r['trigger']) == (0, 4, 0, spi + 32, 4),
         'unexpected s4 GIC translation')
    return spi, r['hwirq']


def classify_host(data):
    proof, stock = data['provider'], data['retail_driver']
    need(all(data[k] is False for k in ('physical', 'wire_delivery_observed', 'drain')) and
         stock['physical_delivery'] is False and stock['callbacks_installed'] is False,
         'not the offline s4 evidence scope')
    selected, retail = data['selected'], data['retail']
    resource = stock['physical_resource']
    need(resource == retail['regs'][5] == selected['regs'][1] == 0x1e900000, 'changed s4 MMIO resource')
    base = resource + 0x30d000  # s5:37-41; convert modeled resource-relative offsets
    indices, virqs = proof['indices'], proof['virqs']
    need(indices == list(range(9, 15)) and len(set(virqs)) == len(virqs) == 6 and
         proof['slot_offset'] == 0x210 and proof['stores'] == [[4*i, v] for i, v in enumerate(virqs)] and
         stock['irq_slots'] == [[40+4*i, v] for i, v in enumerate(virqs)] and stock['lookups'] == virqs,
         's4 provider/retail IRQ slot join failed')
    specs = [(0x34, 16, 'mask_program'), (0x38, 17, 'mask_program'),
             (0x30, 16, 'ack_clear_intent'), (0x30, 17, 'ack_clear_intent')]
    writes = stock['register_writes']
    need(writes == [[off, 1 << bit] for off, bit, _ in specs], 'unexpected s4 retail write sequence')
    routes = []
    for lane, bit in enumerate(BITS):
        j = indices[lane]
        spi, intid = gic_entry(selected, j)
        need((spi, intid) == gic_entry(retail, lane) == (118+lane, 150+lane) and
             proof['registrations'][lane][0] == virqs[lane] and
             stock['registered'][lane] == [virqs[lane], (0x70, 0x20)[lane], f'rxdone{lane}'],
             's4 RX route join failed')
        routes.append(dict(rx=lane, regmap_bit=bit, selected_dt_index=j, retail_dt_index=lane,
                           spi=spi, gic_intid=intid, trigger=4, alternate_virq=virqs[lane]))
    need(routes == data['rx'], 's4 route summary disagrees with the join')
    mixed = dict(selected_indices=indices[:2], retail_hwirqs=[gic_entry(retail, j)[1] for j in indices[:2]],
                 board_run=False)
    need(mixed == data['mixed_layout'] and mixed['retail_hwirqs'] == [145, 149], 's4 mixed-layout check failed')
    return dict(scope='s4 modeled probe, registration and scheduled retail handlers; not wire delivery',
                regmap_base=hx(base), routes=routes, mixed_layout=mixed,
                selected_handler='mt76_npu_irq_handler (registration only in s3/s4)',
                table_stores=dict(selected_offset=proof['slot_offset'], selected_relative=proof['stores'],
                                  retail_private_relative=stock['irq_slots']),
                retail_cpu_stores=[dict(address=hx(base+off), width=4, value=value, bit=bit, kind=kind,
                                        cpu_site='set_npu_hostadpt_reg+0x18')
                                   for (off, value), (_, bit, kind) in zip(writes, specs)])


def classify(bindings, route, native_text=NATIVE_S8):
    sites, follow = native_sites(native_text)
    radio = classify_radio(bindings, sites)
    host = classify_host(route)
    base = int(host['regmap_base'], 16)
    return dict(
        radio=radio, host=host,
        rx_publication=dict(scope='reported offline path, not a per-store receipt here',
                            rx_indices=[hx(base+off) for off in (0x188, 0x198)],
                            tx_indices=[hx(base+off) for off in (0xac, 0xbc)],
                            source_order=['descriptor metadata', 'fence', 'owner', 'fence', 'index'],
                            index_without_packet='s2:61: exhausted staging retry pulses index twice',
                            census='s2:93-105: resolved RV roots write indices, not status or masks',
                            evidence='s2:11-19,47-71; s7:7-13'),
        latch=dict(address=hx(base+0x30), masks=[hx(base+off) for off in (0x34, 0x38)],
                   independently_evidenced_sources={str(bit): [] for bit in BITS},
                   verdict='unknown producer for both bits; no independent set observation in scope',
                   reason='No producer-attributed pre-clear status transition or electrical delivery in these inputs.'),
        offline_trace_anchors=dict(**follow, host_publication=dict(writer='0x8400f528', scheduler='0x8400f8be',
                                    staged_calls=['0x8400e6fa', '0x8400e7da'],
                                    effective_address=hx(base+0x188), evidence='s2:11-19,63-71,100-105')))


def read_text(path):
    need(path.is_file(), f'expected a local regular file: {path}')
    return path.read_text(encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('.'), help='checkout containing s1 and s4')
    parser.add_argument('--native', type=Path, help='optional local s8 text instead of the embedded excerpts')
    args = parser.parse_args()
    try:
        out = classify(json.loads(read_text(args.root / BINDINGS)),
                       json.loads(read_text(args.root / IRQ_ROUTE)),
                       read_text(args.native) if args.native else NATIVE_S8)
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        parser.error(str(exc))
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
