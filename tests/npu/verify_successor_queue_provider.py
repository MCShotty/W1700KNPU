#!/usr/bin/env python3
"""Join the linked Wi-Fi allocator to the successor NPU queue and RX-event provider."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
from errno import EBUSY, EINVAL, ENODEV, ENOMEM, ENOSPC, EPROTO, ESHUTDOWN, ETIMEDOUT
import json
from pathlib import Path
import struct

from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import arm64_const as arm

import npu_successor_sources as sources
from npu_replay_proof import path_under, require
import verify_successor_queue_alloc as wifi

BASE, LIFE = 0x12000000, 0x54000000
P, CLIENT, DMA_DEV = wifi.NPU, wifi.CLIENT, wifi.DMA_DEV
SESSION, CONTROL = P + 0x4f0, P + 0x518
OUTER_ENTRY = wifi.PROVIDER
EVENT = 'airoha_npu_wlan_alloc_rx_event_session'
VALID = 'airoha_npu_wlan_rx_event_valid'
SESSION_CHECK = 'airoha_npu_wlan_session_snapshot'
SNAP = 'npu_linux_control_snapshot'
CLOSE = 'npu_linux_control_close'
BODIES = (OUTER_ENTRY, EVENT, VALID, SESSION_CHECK, SNAP, CLOSE, 'npu_client_v2_abort', 'npu_client_abort')
BOOT = 0x20000000b
SLOTS, LIMIT, ENTRY_SIZE = 48, 8 << 20, 40
RECORDS, USED, COUNT = LIFE + 320, LIFE + 2240, LIFE + 2248
MASK64 = (1 << 64) - 1


def get(cpu, address, width):
    return int.from_bytes(cpu.mem_read(address, width), 'little')


def put(cpu, address, width, value):
    cpu.mem_write(address, (value & ((1 << (8 * width)) - 1)).to_bytes(width, 'little'))


def mailbox(index):
    return 0x82000000 + index * 4096


@dataclass(frozen=True)
class Expect:
    entries: int = 0
    coherent: int = 0
    frees: int = 0
    records: int = 0
    event: str = 'none'
    statuses: int = 0
    binds: int = 0
    closed: bool = False


EMPTY = Expect()
OWNED = Expect(entries=1, coherent=1, records=1)
PUBLISHED = Expect(entries=1, coherent=1, records=1, event='published', statuses=2, binds=9)


class Provider:
    def __init__(self, module, case, fault, expected, saved=None):
        self.module, self.case, self.fault, self.expected = module, case, fault, expected
        self.saved = saved
        self.trace, self.visits = Counter(), Counter()
        self.binds, self.locks = [], []
        self.targets = {start: name for name, (start, _) in module.functions.items()}

    def prepare(self, cpu):
        cpu.mem_map(BASE, 0x100000, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(BASE, bytes(self.module.text))
        for addr in (P, LIFE):
            cpu.mem_map(addr, 4096)
        if self.saved is not None:
            for addr, raw in zip((P, LIFE), self.saved, strict=True):
                cpu.mem_write(addr, raw)
        else:
            # Fields are offsets in the SHA-bound producer; the starting parked session is a fixture.
            for addr, size, value in (
                    (P, 8, DMA_DEV), (P + 784, 8, LIFE), (P + 1242, 1, self.fault != 'unchecked'),
                    (P + 1243, 1, 1), (P + 1248, 8, BOOT), (P + 1468, 4, -ESHUTDOWN if self.fault == 'closed' else 0),
                    (LIFE, 8, DMA_DEV), (LIFE + 2256, 8, CLIENT + (self.fault == 'wrong-endpoint')),
                    (LIFE + 2264, 8, BOOT + (self.fault == 'stale-boot')), (LIFE + 2272, 4, 7),
                    (LIFE + 2276, 4, 11), (LIFE + 2280, 4, 0x20000000), (LIFE + 2284, 4, 0x100000),
                    (LIFE + 2288, 4, 17), (LIFE + 2292, 1, 1), (LIFE + 2309, 1, 1),
                    (CONTROL + 32, 8, P), (CONTROL + 152, 1, 1)):
                put(cpu, addr, size, value)
            for offset, value in ((0, 4), (8, 7), (12, 11), (16, 17), (28, 1), (40, 255),
                                  (52, 63), (56, BOOT & 0xffffffff), (60, BOOT >> 32)):
                put(cpu, CONTROL + 40 + offset, 4, value)
            for index in range(8):
                cpu.mem_write(LIFE + 24 + index * 16, struct.pack('<QQ', 0x65000000 + index * 4096, mailbox(index)))
            for index in range(6):
                cpu.mem_write(P + 0x4a8 + index * 8, struct.pack('<II', 0x84000000 + index * 0x10000, 4096))
        self.before_count, self.before_used = get(cpu, COUNT, 4), get(cpu, USED, 8)
        self.before_rows = bytes(cpu.mem_read(RECORDS, SLOTS * 40))
        self.prior_event = bytes(cpu.mem_read(LIFE + 296, 20))
        offset = self.before_count * (1 << 20)
        self.backing = (wifi.DESC + offset, wifi.DMA + offset, 0x70000000 + offset)
        return self.backing

    def enter(self, cpu, pc):
        cpu.reg_write(wifi.REGS[30], pc + 4)
        cpu.reg_write(arm.UC_ARM64_REG_PC, self.module.functions[OUTER_ENTRY][0])

    def step(self, cpu, pc, locks, dev_lock):
        need = lambda ok, why: require(ok, f'{self.case.name}: {why}')
        if pc in self.targets:
            self.visits[self.targets[pc]] += 1
        name = self.module.calls.get(pc)
        if name is None:
            word, = struct.unpack_from('<I', self.module.text, pc - BASE)
            if word >> 26 == 0x25:
                displacement = ((word & 0x3ffffff) ^ (1 << 25)) - (1 << 25)
                need(pc + 4 * displacement in self.targets, 'unexpected direct local call')
            return
        if name in self.module.functions:
            cpu.reg_write(wifi.REGS[30], pc + 4)
            cpu.reg_write(arm.UC_ARM64_REG_PC, self.module.functions[name][0])
            return
        a = [cpu.reg_read(reg) for reg in wifi.REGS[:5]]
        desc, dma, entry = self.backing
        outer = {dev_lock, wifi.DEV + 0x6968}
        need(locks == outer | set(self.locks), 'consumer/provider lock set changed')
        self.trace[name] += 1
        result = 0
        if name == 'mutex_lock':
            need((a[0] == SESSION and not self.locks) or (a[0] == CONTROL and self.locks == [SESSION]),
                 'wrong nested provider mutex')
            self.locks.append(a[0])
            locks.add(a[0])
        elif name == 'mutex_unlock':
            need(self.locks and self.locks[-1] == a[0], 'unbalanced provider mutex')
            locks.remove(self.locks.pop())
        else:
            need(self.locks == [SESSION], 'kernel/transport call escaped the session lock')
            if name == '__kvmalloc_node_noprof':
                need(a[:4] == [self.case.count * ENTRY_SIZE, 0, 1, 0xdc0], 'wrong CPU entry allocation')
                result = 0 if self.fault == 'entry-oom' else entry
            elif name == 'dma_alloc_attrs':
                need(a[:2] == [DMA_DEV, self.case.count * self.case.width] and a[3:] == [0xcc0, 0], 'wrong coherent allocation')
                if self.case.borrowed_event:
                    need(a[2] == LIFE + 304, 'event allocation was not placed in lifetime storage')
                else:
                    need(wifi.STACK <= a[2] < wifi.STACK + 0x10000 - 8, 'normal DMA result not on stack')
                if self.fault != 'dma-oom':
                    put(cpu, a[2], 8, dma)
                    result = desc
            elif name == 'kvfree':
                need(a[0] == entry and self.trace[name] == 1, 'freed wrong or repeated CPU entry')
            elif name == 'memcmp':
                need(a[1] == P + 0x4a8 and a[2] == 48 and wifi.STACK <= a[0] < wifi.STACK + 0x10000 - 48,
                     'unexpected plan comparison')
                result = int(cpu.mem_read(a[0], 48) != cpu.mem_read(a[1], 48))
            elif name == 'npu_linux_control_exchange':
                need(a[:2] == [CONTROL, 3], 'expected parked STATUS exchange')
                put(cpu, CONTROL + 56, 4, get(cpu, CONTROL + 56, 4) + 1)
            elif name == 'npu_linux_control_cold_exchange':
                need(a[0] == CONTROL and all(wifi.STACK <= ptr < wifi.STACK + 0x10000 - 12 for ptr in a[1:3]),
                     'wrong cold exchange buffers')
                header, api, value = struct.unpack('<III', cpu.mem_read(a[1], 12))
                index = len(self.binds)
                need(header == 0x1f and index <= 8 and (api, value) ==
                     ((0x102 + index, mailbox(index)) if index < 8 else (0x110, dma)), 'wrong mailbox/event bind order or backing')
                self.binds.append(api)
                if index == 8 and self.fault == 'bind-timeout':
                    result = -ETIMEDOUT
                else:
                    if index < 8:
                        put(cpu, CONTROL + 116, 4, index + 1)
                    else:
                        put(cpu, CONTROL + 124, 4, dma + (16 if self.fault == 'wrong-echo' else 0))
                    put(cpu, CONTROL + 56, 4, get(cpu, CONTROL + 56, 4) + 1)
                    put(cpu, a[2], 4, value)
            else:
                raise ValueError(f'Unexpected provider service: {name}')
        for index, reg in enumerate(wifi.REGS[:19]):
            cpu.reg_write(reg, (result if index == 0 else 0xbad00000 + index) & MASK64)
        cpu.reg_write(wifi.REGS[30], pc + 4)
        cpu.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    def observe(self, cpu, queue):
        case, e = self.case, self.expected
        need = lambda ok, why: require(ok, f'{case.name}: {why}')
        k = self.trace
        need(not self.locks and self.visits[OUTER_ENTRY] == 1 and self.visits[EVENT] == int(case.borrowed_event),
             'provider/event entry or lock imbalance')
        need((k['__kvmalloc_node_noprof'], k['dma_alloc_attrs'], k['kvfree']) == (e.entries, e.coherent, e.frees),
             'unexpected allocation or free count')
        need((k['npu_linux_control_exchange'], len(self.binds), bool(self.visits[CLOSE])) == (e.statuses, e.binds, e.closed),
             'wrong control exchange or close sequence')
        need(bool(get(cpu, CONTROL + 153, 1)) == e.closed, 'wrong control closed flag')
        if e.closed:
            need(get(cpu, P + 1468, 4) == (case.error & 0xffffffff) and not get(cpu, CONTROL + 32, 8),
                 'closed session did not retain its error and drop its control provider')
        desc_n, entry_n = case.count * case.width, case.count * ENTRY_SIZE
        used, count = get(cpu, USED, 8), get(cpu, COUNT, 4)
        need(count == self.before_count + e.records and used == self.before_used + (desc_n + entry_n) * e.records,
             'wrong provider count or charged bytes')
        expected_rows = bytearray(self.before_rows)
        if e.records:
            struct.pack_into('<5Q', expected_rows, 40 * self.before_count, *self.backing,
                             0 if case.borrowed_event else desc_n, entry_n)
        need(cpu.mem_read(RECORDS, SLOTS * 40) == expected_rows, 'wrong retained owner record or changed neighbor')
        if case.error is not None:
            need(not any(get(cpu, queue + off, 8) for off in (0x10, 0x20, 0x68)), 'consumer exposed failed allocation')
        event = struct.unpack('<QQI', cpu.mem_read(LIFE + 296, 20))
        attempted, published = get(cpu, LIFE + 2300, 1), get(cpu, LIFE + 2301, 1)
        serial = get(cpu, LIFE + 2304, 4)
        state = ('published' if published else 'retained' if attempted and event[0] else
                 'attempted-empty' if attempted else 'none')
        need(state == e.event, 'wrong RX event ownership state')
        if state == 'none':
            need(event == (0, 0, 0) and not serial, 'unexpected event storage')
        elif state == 'attempted-empty':
            need(event == (0, 0, 8192) and not serial, 'failed coherent event left unexpected storage')
        else:
            prior = struct.unpack('<QQI', self.prior_event)
            want = prior if prior[0] else (*self.backing[:2], 8192)
            need(attempted and event == want and bool(serial) == bool(published), 'lost retained event backing or serial')
        if e.statuses:
            need(self.visits[VALID] and self.visits[SESSION_CHECK] and self.visits[SNAP], 'native event checks bypassed')
        self.saved = (bytes(cpu.mem_read(P, 4096)), bytes(cpu.mem_read(LIFE, 4096)))
        self.row = dict(retained_records=count, charged_bytes=used, kernel_entry_calls=e.entries,
                        coherent_calls=e.coherent, entry_frees=e.frees, rx_event=state, control_closed=e.closed,
                        status_calls=e.statuses, cold_bind_apis=self.binds.copy(),
                        new_record_descriptor_bytes=(0 if case.borrowed_event else desc_n) if e.records else None)


def one(core, provider, mutex, case, fault, expected, saved=None):
    run = Provider(provider, case, fault, expected, saved)
    row = wifi.exercise(core, mutex, case, provider=run)
    row.update(descriptors_requested=case.count, **run.row)
    return row, run.saved


def verify(authority, contract_pin, producer, producer_pin):
    contract, _, lock = sources.verify_authority(authority, contract_pin)
    checked = sources.verify_producer(authority, contract, contract_pin, producer, producer_pin)
    core = wifi.bound_module(authority, checked, 'mt76.ko', wifi.CORE, (wifi.ALLOC, wifi.OWNER))
    provider = wifi.bound_module(authority, checked, 'airoha_npu.ko', BASE, BODIES)
    require(lock['kernel'] == '6.18.52' and
            core.sha256 == '7f998af4251212650700f5bf7ae5e366f061cfbecf293743d32a00ddd920286a' and
            provider.sha256 == '1cbd83786a4dba57dd528cb8d5fcacc995c3a55fdb90a7e81b453428362a65ba',
            'The joined fixture offsets are only established for the retained 6.18.52 pair')
    mutex = wifi.device_mutex(core)
    case = wifi.Case
    event = case('radio-txfree-512', flags=4, count=512, event_queue=True, borrowed_event=True)
    scenarios = (
        (case('ordinary-ring'), '', OWNED), (case('wed-indication', 0x74, 8), '', OWNED),
        (case('npu-tx', 0x200, 208), '', OWNED), (case('npu-rx', 0x208, 24), '', OWNED),
        (case('other-queue-txfree-flags', 4), '', OWNED),
        (case('held-unchecked-provider', error=-EPROTO), 'unchecked', EMPTY),
        (case('nonheld-unchecked-provider', held=False, managed=True), 'unchecked', EMPTY),
        (case('different-endpoint', error=-ENODEV), 'wrong-endpoint', EMPTY),
        (case('different-boot', error=-ENODEV), 'stale-boot', EMPTY),
        (case('session-error', error=-ESHUTDOWN), 'closed', EMPTY),
        (case('ordinary-entry-oom', error=-ENOMEM), 'entry-oom', Expect(entries=1)),
        (case('ordinary-coherent-oom', error=-ENOMEM), 'dma-oom', Expect(entries=1, coherent=1, frees=1)),
        (replace(event, name='fixture-txfree-32', count=32, error=-EINVAL), '', EMPTY),
        (event, '', PUBLISHED),
        (replace(event, name='event-coherent-oom', error=-ENOMEM), 'dma-oom',
         Expect(coherent=1, event='attempted-empty', closed=True)),
        (replace(event, name='event-bind-timeout', error=-ETIMEDOUT), 'bind-timeout',
         Expect(coherent=1, event='retained', statuses=1, binds=9, closed=True)),
        (replace(event, name='event-echo-mismatch', error=-EPROTO), 'wrong-echo',
         Expect(coherent=1, event='retained', statuses=2, binds=9, closed=True)),
        (replace(event, name='event-entry-oom', error=-ENOMEM), 'entry-oom', replace(PUBLISHED, records=0)),
    )
    rows = []
    for c, fault, expected in scenarios:
        row, state = one(core, provider, mutex, c, fault, expected)
        rows.append(row)
        if c.name == 'event-entry-oom':
            retry, _ = one(core, provider, mutex, replace(event, name='same-session-event-retry', error=-EBUSY), '',
                           Expect(event='published'), state)
            rows.append(retry)

    # Carry actual private provider memory between calls; limits are reached through accepted allocations.
    limits = []
    for label, width, flags, n, max_ok in (('slots', 16, 0, 32, SLOTS), ('bytes', 208, 0x200, 2048, 16)):
        state = None
        for i in range(max_ok):
            c = case(f'{label}-{i}', flags, width, count=n)
            _, state = one(core, provider, mutex, c, '', OWNED, state)
        c = case(f'{label}-full', flags, width, count=n, error=-ENOSPC)
        full, _ = one(core, provider, mutex, c, '', EMPTY, state)
        require(full['retained_records'] == max_ok and full['charged_bytes'] == max_ok * n * (width + ENTRY_SIZE),
                'wrong final ledger at limit')
        limits.append(dict(limit=label, accepted=max_ok, rejected_errno=full['returned_errno'],
                           charged_bytes=full['charged_bytes'], kernel_calls_on_rejected_request=0))

    rejected = {}
    for c, fault, wrong, guard in (
            (case('would-leak-unpublished-entry', error=-ENOMEM), 'dma-oom', Expect(entries=1, coherent=1),
             'unexpected allocation or free count'),
            (event, '', replace(PUBLISHED, records=0), 'wrong provider count or charged bytes'),
            (replace(event, name='would-drop-published-event', error=-ENOMEM), 'entry-oom',
             replace(PUBLISHED, records=0, event='none'), 'wrong RX event ownership state')):
        try:
            one(core, provider, mutex, c, fault, wrong)
        except ValueError as error:
            require(str(error) == f'{c.name}: {guard}', f'Unexpected negative-control failure: {error}')
            rejected[guard] = True
        else:
            raise ValueError(f'Missing rejection: {guard}')
    return dict(kernel=lock['kernel'], source_contract_sha256=contract_pin, producer_sha256=producer_pin,
                consumer_sha256=core.sha256, provider_sha256=provider.sha256, rows=rows, limits=limits,
                rejected_expectations=rejected, modeled=['initial parked session', 'kernel services', 'STATUS and cold exchanges'],
                full_queue_setup=False, physical_retirement=False, board_contact=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--authority', type=Path, required=True)
    parser.add_argument('--contract-sha256', required=True)
    parser.add_argument('--producer', type=Path, required=True)
    parser.add_argument('--producer-sha256', required=True)
    parser.add_argument('--check', type=Path)
    args = parser.parse_args()
    try:
        authority = path_under(sources.ROOT / '.local', sources.ROOT / args.authority, directory=True)
        report = verify(authority, args.contract_sha256, args.producer, args.producer_sha256)
        if args.check:
            require(report == json.loads(args.check.read_bytes()), 'Joined queue provider receipt differs')
        else:
            print(json.dumps(report, indent=2, sort_keys=True))
    except (AssertionError, OSError, KeyError, ValueError) as exc:
        parser.exit(1, f'successor queue provider: {exc}\n')


if __name__ == '__main__':
    main()
