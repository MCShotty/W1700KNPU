#!/usr/bin/env python3
"""Read-only attribution for the selected r7 receipts. Not a driver or replay.

s2/s3/s5 explain the source paths and instrumentation. The executable checks
consume the published JSON projections s4/s6/s7, not live registers or binaries.
"""
import argparse
import json
from pathlib import Path

PATHS = (
    'research/checkpoints/2026-12-04-tx7-joint-irq/JOINT.json',
    'research/checkpoints/2026-12-04-npu-cold-admission/OWNERSHIP.json',
    'research/checkpoints/2026-12-04-npu-cold-admission/DRAIN_READS.json',
)


class EvidenceError(ValueError):
    """A required observation is absent or outside the selected envelope."""


def member(obj, key, at):
    if type(obj) is not dict or key not in obj:
        raise EvidenceError(f'{at}.{key}: missing')
    return obj[key]


def project(obj, expected, at):
    """Validate selected fields and return only those fields, without aliasing.

    Extra dict fields are inert. Lists are ordered, exact-length samples.
    In particular a Boolean cannot stand in for a word or native return value.
    """
    if type(obj) is not type(expected):
        raise EvidenceError(f'{at}: expected {type(expected).__name__}')
    if isinstance(expected, dict):
        return {k: project(member(obj, k, at), v, f'{at}.{k}') for k, v in expected.items()}
    if isinstance(expected, list):
        if len(obj) != len(expected):
            raise EvidenceError(f'{at}: expected {len(expected)} observations')
        return [project(x, y, f'{at}[{i}]') for i, (x, y) in enumerate(zip(obj, expected))]
    if obj != expected:
        raise EvidenceError(f'{at}: expected {expected!r}')
    return obj


BODY = 'c345c6a69f1dde01fe9c4e20ebae7d432e41e231c0f206369689e3328c563376'
TAIL = '17d07b23c17c040f234019b12f473775952b83333976baa1cf3cf08f78bae7d1'
CORE = '8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62'
RADIO = '257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d'
OWNER = dict(token=8192, skb=1611902976, txwi=1390673996, dma=2262827008,
             head=1, tail=0, queued=1,
             descriptor='d62198fd37b0c71caf3f208873480345b67f384795b2839c7f0629991c9a746e',
             payload='65bb3de466e667b8c6a26d2410e3e22ac3a94e84aba4b35f833c2b9fc93454a0')
ENQUEUE, ADMIT = 'mt76_dma_tx_queue_skb', 'mt76_npu_io_admit'
KICK = ['mt76_dma_kick_queue', 'mt76_npu_tx_kick']
ISR, RX_POLL = 'mt76_npu_irq_handler', 'mt76_npu_rx_poll'
HOLD = ['mt7996_dma_hold_npu', 'mt76_npu_disable_irqs', '__mt76_poll', ADMIT]
RRO_CLOSE = ['mt7996_npu_hw_stop', 'mt7996_npu_rro_reset_close', 'mt7996_npu_rro_reset_join']
VIRQS = (70, 71)
JOINS = [row for line, service in ((70, 318774336), (71, 318774336), (None, 318774368))
         for row in (['call', line, service], ['return', line])]
STATUS, MASK0, MASK1 = 0x30d030, 0x30d034, 0x30d038
RX0, RX1 = 1 << 16, 1 << 17
CFG = (0xd4208, 0xd8208)
OPEN, FETCH_CLOSED = 0x14200005, 0x14200000
MODE_RC = {'forced': -95, 'l1': -22, 'busy': -110, 'irq': -95,
           'held0': -95, 'held1': -95, 'first': -95}
NO_RELEASE = dict(parked=255, ready=0, drained=0, released=0, armed=0)
DOMAINS = ['INGRESS', 'COPY', 'PPE_TUNNEL', 'WIFI_DMA', 'IRQ_PUBLICATION']


def geometry(doc):
    # s6: constructor coordinates, not live index/status values. The window
    # identity is published; the raw contents are not an input to this audit.
    rows = {
        'RX0': (23, 12288, 1073757672, 2198044672, 0x30d180, 515953024),
        'RX1': (23, 12288, 1073757800, 2198061056, 0x30d190, 515953040),
        'TX0': (12, 212992, 1610637312, 2198077440, 0x30d0a0, 515952800),
        'TX1': (301, 106496, 1611841536, 2208825344, 0x30d0b0, 515952816),
    }
    fields = ('after_wire', 'bytes', 'cpu_queue', 'host_dma', 'regmap_offset', 'rv_register')
    return project(doc, dict(
        hardware=False, r7_valid_geometry=True, retail_tx1_count=1024,
        host_window='7febe75d89030fe5f0aeb9755830058e478a58609becec07c12a156fb500a15e',
        geometry='92ab8103bf02cb07788a5c52a38edf078cf371b5cef085cfa5d358af21f8c993',
        r7={name: dict(zip(fields, row), arm_return=285215860) for name, row in rows.items()},
    ), 's6')


def irq_events(mode):
    """Expected *receipt records*, not operations on a register model."""
    pending = mode == 'irq'
    value = (RX0 | RX1) if pending else (RX0 if mode == 'held0' else 0)
    events = [['cpu-mask', 70], ['cpu-mask', 71], ['mask', MASK0, RX0, 0],
              ['read', MASK0, 0], ['read', STATUS, value]]
    if pending:
        events.append(['w1c', STATUS, RX0, RX0 | RX1, RX1])
    events += [['mask', MASK1, 0 if mode == 'held1' else RX1, 0],
               ['read', MASK1, 0], ['read', STATUS, RX1 if pending else 0]]
    if pending:
        events += [['w1c', STATUS, RX1, RX1, 0], ['injected-reassertion', STATUS, RX0]]
    return events


def irq_window(mode):
    if mode == 'held0':
        return 80, [['irq-cut', 70, 80], ['stop-ack', RX0], ['wait', 70],
                    ['irq-return', 70], ['joined', 70], ['joined', 71], ['grace']]
    if mode == 'held1':
        return 412, [['irq-read', STATUS, RX1], ['irq-mask', RX1], ['irq-read', MASK1, 0],
                     ['irq-ack', RX1], ['native-napi-prep', 1073754144], ['enqueue-napi', 1073754144],
                     ['irq-cut', 71, 412], ['joined', 70], ['wait', 71], ['irq-return', 71],
                     ['joined', 71], ['grace']]
    return None, None


def linux(doc, rows):
    funcs = {ENQUEUE: 285225416, KICK[0]: 285215584, KICK[1]: 285280200,
             'mt76_npu_disable_irqs': 285275492, ISR: 285276432, RX_POLL: 285278408,
             'mt76_txq_send_burst': 285258828}
    bindings = [[line, funcs[ISR], rows[f'RX{i}']['cpu_queue']] for i, line in enumerate(VIRQS)]
    symbols = {name: {'entry': entry} for name, entry in funcs.items()}
    symbols['mt76_txq_send_burst'].update(bytes=712, sha256=BODY)
    reg = rows['TX1']['regmap_offset']
    packet = dict(actions=[ENQUEUE, ADMIT, 'mt7996_tx_prepare_skb', 'mt76_token_consume',
                           'mt76_npu_dma_add_buf', KICK[0]], bytes=96, streaming_maps=2,
                  token=8192, linux_token_count=1, descriptor_sha256=OWNER['descriptor'],
                  packet_sha256=OWNER['payload'], provider_index_register=reg,
                  producer=1, consumer=0, completed=False, txfree=False,
                  physical_tx=False, physical_drains=0, coordinator_still_parked=True,
                  radio_commands=0)
    obs = project(doc, dict(
        label='joint7-b', requests=339, hardware_messages=38, full_module=True,
        irq_requested=3, irqs=list(VIRQS), physical=False, drain=False, device_irq=False,
        current_radio_ready=False, guest_hardware_timing=False, packet_retired=False,
        original_radio_pci_at_mcu=True, rro_repeat=True, radio=RADIO,
        boot=dict(prefix_messages=301, setup_messages=38, equal_queue_returns=4,
                  selected=dict(core=CORE, radio=RADIO, raw_reset=True, prefix_injected=False,
                                post_load_elf_injected=False, registrations=bindings,
                                core_functions=symbols)), packet=packet,
    ), 's4')
    common = dict(body=BODY, cut=0x214, tail=TAIL, wire=339, before_producer=0,
                  consumer=0, calls=[ENQUEUE, *KICK], queue_returns=[0],
                  frames=1, dequeues=2, rate_requests=1, owner=OWNER,
                  stack='ca64b09d78d9537d8a9077c3d23a14166f2758922afa8ced1ceee9cef3da82f2',
                  retired=False, physical=False)
    obs.update(project(doc, {'first_doorbell': {
        'active': dict(common, stopped=False, stop=None, admission=None, producer=1,
                       provider_writes=[[reg + 8, 1]], bar_writes=[], joins=[]),
        'stopped': dict(common, stopped=True, stop=-95, admission=-108, producer=0,
                        provider_writes=[], joins=JOINS,
                        bar_writes=[['stop', 0x20000000 + off, 4, FETCH_CLOSED] for off in CFG]),
    }}, 's4'))

    modes = member(doc, 'modes', 's4')
    if type(modes) is not dict or set(modes) != set(MODE_RC):
        raise EvidenceError('s4.modes: expected the seven selected schedules')
    stops = {}
    for mode, rc in MODE_RC.items():
        l1, busy = mode == 'l1', mode == 'busy'
        cut, window = irq_window(mode)
        # The full scheduler pair above is not this already-posted packet.
        hold = dict(NO_RELEASE, mode='forced' if mode in ('first','held0','held1') else mode, rc=rc, admission=-108,
                    actions=(RRO_CLOSE + HOLD if l1 else HOLD), local_rro_joined=l1,
                    producer=1, consumer=0, token=8192, descriptor=OWNER['descriptor'],
                    payload=OWNER['payload'], retained=True, txfree=False, physical=False,
                    before=[OPEN, OPEN], after=[FETCH_CLOSED, FETCH_CLOSED],
                    writes=[[off, FETCH_CLOSED] for off in CFG],
                    busy_reads=101 if busy else 1, waits=101 if busy else 0,
                    irq_before=[RX0, RX1], irq_after=[0, 0], irq_events=irq_events(mode),
                    late_status=RX0 if mode == 'irq' else 0, journal_unchanged=True,
                    second_status=341, second_status_sequence=335)
        poll = [ADMIT, 'modeled-completion', 'mt7996_rx_poll_complete', 'mt76_npu_rearm_irq']
        stop = project(modes[mode], dict(
            first_status=340, hold=hold,
            joint=dict(mode=mode, physical=False, retained=True, registered=bindings,
                       frames=None if cut is None else dict(cut=cut, disjoint=True),
                       joins=JOINS, window=window, status=341,
                       late=dict(bar=[], provider=[], native=KICK, queue_unlocked=True,
                                 tail=TAIL, first_doorbell=False, poll=poll if mode == 'held1' else [])),
            second_status=dict(NO_RELEASE, wire=341, sequence=335, generation=1, capabilities=39),
        ), f's4.modes.{mode}')
        stops[mode] = stop
    obs['modes'] = stops
    return obs


def predicate(entry, case):
    """s7 instruction PCs and ordered load values, not load target addresses."""
    fields = [('fault', 2, 0), ('request', 10, 1)]
    if case != 'terminal-stale-argument':
        fields.append(('released', 20, 0))
        if case == 'first-discovery':
            fields.append(('parked.0', 30, 0))
        else:
            fields.extend((f'parked.{i}', 30 + 10 * i, 1) for i in range(8))
            fields.extend([('fault', 110, 0), ('request', 118, 1), ('released', 128, 0)])
            if entry == 2214855244:
                fields.append(('drained.INGRESS', 138, 0))
    result = int(entry == 2214854928 and case in ('first-status', 'terminal'))
    return dict(addr=entry, reads=[dict(field=f, pc=entry + off, value=v) for f, off, v in fields],
                result=result)


def cold(doc):
    controlled = [(1, 'DISCOVER'), (8, 'BIND'), (9, 'STOP'), (10, 'STATUS'),
                  (13, 'STATUS'), (23, 'STATUS'), (24, 'STATUS'), (31, 'STATUS')]
    cases = ('first-discovery', 'first-status', 'terminal', 'terminal-stale-argument')
    if set(member(doc, 'cases', 's7')) != set(cases):
        raise EvidenceError('s7.cases: wrong predicate sample envelope')
    return project(doc, dict(
        hardware=False, mutator_called=False, shared_barrier_writable=False, domains=DOMAINS,
        linked_base='e1803e859c0975076aca6a790b013dae0c6ed9a7ff959aa14c408a262bb890ac',
        owner='ce7fe3dc3996ffb359b8cd4628f77d58efb755238f225b347f05c879d8fb3740',
        control_snapshots=[dict(serial=seq, operation=op, epoch=1, capabilities=39,
                                ready=0, drain=0, released=0, armed=0,
                                parked=255 if op == 'STATUS' else 0) for seq, op in controlled],
        cases={case: dict(epoch_argument=2 if case == 'terminal-stale-argument' else 1,
                          observed={'npu_barrier_workers_parked': predicate(2214854928, case),
                                    'npu_barrier_reclaimable': predicate(2214855244, case)})
               for case in cases},
    ), 's7')


def audit(joint, ownership, drain_reads):
    """Validate the selected samples, then give scoped, independent attributions."""
    geo = geometry(ownership)
    obs = linux(joint, geo['r7'])
    ctr = cold(drain_reads)
    tx = geo['r7']['TX1']
    i = tx['regmap_offset']
    read_sources = dict(
        stop_irq={'source': 's4 hold.irq_events; s5:63-68', 'cpu': HOLD[1],
                  'space': 'NPU provider-relative regmap, emulated values',
                  'reads_by_mode': {m: [r[1:] for r in row['hold']['irq_events'] if r[0] == 'read']
                                    for m, row in obs['modes'].items()}},
        isr_irq={'source': 's4 held1 joint.window', 'cpu': ISR,
                 'space': 'NPU provider-relative regmap, emulated values',
                 'reads': [r[1:] for r in obs['modes']['held1']['joint']['window'] if r[0] == 'irq-read']},
        wfdma={'source': 's4 hold; s5:38,87,107', 'cpu_poll': '__mt76_poll',
               'space': 'host WFDMA BAR', 'gate_cfg_offsets': list(CFG),
               'limit': 'Busy read counts, not a per-access WFDMA read trace.'},
        tx1_indices={'source': 's5:21-33,96,108,115 and s6 TX1',
                     'provider_offsets': [i + 8, i + 12],
                     'rv_coordinates': [tx['rv_register'] + 8, tx['rv_register'] + 12],
                     'reader': 'observer s.mem.get32(SOC + wed + offset), not a native regmap_read'},
        terminal={'source': 's7 cases', 'reader': 'RV32 predicate loads on copies of owner SRAM words',
                  'space': 'not a device register; recorded PCs are instruction addresses'},
    )
    terminal = ctr['cases']['terminal']['observed']
    return {
        'observed_projections': {'s4': obs, 's6': geo, 's7': ctr},
        'read_sources': read_sources,
        'attribution': {
            'host_ingress': {
                'scope': 'selected checked hold, not host-wide quiescence',
                'new_checked_ring_stage': 'rejected at mt76_npu_io_admit (-ESHUTDOWN)',
                'new_tx_enqueue_after_stop_observed': False,
                'held1_poll_s3': {'poll_result': 0, 'admit': -108, 'rearm': -108},
                'late_doorbell': 'suppressed by the locked running/closing/error gate (s2:64-88)',
                'joins': ['synchronize_irq(70)', 'synchronize_irq(71)', 'synchronize_rcu()'],
                'join_scope': 'requested CPU ISRs then pre-existing RCU readers, not DMA or all NAPI',
            },
            'tx_ownership': {
                'producer': [ENQUEUE, '__mt76_dma_tx_queue_skb', 'mt7996_tx_prepare_skb',
                             'mt76_token_consume', 'mt76_npu_dma_add_buf'],
                'ordering': 'already-admitted IDR and descriptor published before the separate kick',
                'retained_pending': True, 'token': OWNER['token'],
                'completion_observed': False,
            },
            'terminal': {
                'workers_parked': terminal['npu_barrier_workers_parked']['result'],
                'reclaimable': terminal['npu_barrier_reclaimable']['result'],
                'domain_loads': {d: 0 if d == 'INGRESS' else None for d in DOMAINS},
                'physical_upstream_ack': 'not observed; hardware capability unknown',
            },
        },
        'witness_credit': False,
    }


def json_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise EvidenceError(f'duplicate JSON field: {key}')
        out[key] = value
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='repository root with the three published JSON files')
    args = parser.parse_args()
    try:
        receipts = [json.loads((args.root / p).read_text(encoding='utf-8'), object_pairs_hook=json_object)
                    for p in PATHS]
        result = audit(*receipts)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
