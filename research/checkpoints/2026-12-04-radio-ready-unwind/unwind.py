"""Observe the checked module unwind on the same reset-born radio PCI stack."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
PRE = HERE.parent / '2026-12-04-wm-stream'
sys.path.insert(0, str(PRE))
from stream import Stream, Transport, ROOT, WIRE, MT, EP, _dma, digest, g, hc, l, need, put, rd, selected, selected_asset
from pci_owner import PDEV, ID, IRQ, DMA_DEV, P, LIFE
from receive import QHEAD
from probe_arm import PPE
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from witness import verify_poll


class ProviderTransport(Transport):
    def __init__(self, w):
        super().__init__(w)
        u, h = w.u, w.host
        base = h.sym['airoha_npu_probe'][0]
        first, end = base + 0x80, base + 0x1d4
        need(rd(u, first) == 0x9108c387 and rd(u, end - 4) == 0xf9018786, 'Provider table block changed')
        writes = []
        watch = u.hook_add(UC_HOOK_MEM_WRITE, lambda _, __, a, n, v, ___: writes.append((a-P, n)),
                           begin=P, end=P+4095)
        saved = u.context_save()
        try:
            u.reg_write(l.A[19], DMA_DEV)
            u.reg_write(l.A[28], P)
            u.emu_start(first, end, count=100)
            need(u.reg_read(l.PC) == end, 'Incomplete provider callback installation')
        finally:
            u.hook_del(watch)
            u.context_restore(saved)
        expected = set(range(560, 784, 8))
        slots = [n for offset, size in writes for n in range(offset, offset + size, 8)]
        need(sorted(slots) == sorted({0, *expected}) and rd(u, P, 8) == DMA_DEV, 'Wrong provider table writes')
        syms = {a: n for n, (a, _) in h.sym.items() if n.startswith('airoha_npu_')}
        self.provider_table = {i: syms[rd(u, P+i, 8)] for i in sorted(expected)}
        need(self.provider_table[664] == 'airoha_npu_wlan_rro_close_session', 'Missing native CLOSE callback')


class Unwind(Stream):
    def __init__(self, *args):
        self.unwinding = False
        self.native = []
        self.calls = []
        self.poll_events = []
        self.observed_rc = None
        self.mask_ops = []
        self.close_rc = []
        super().__init__(*args)

    def mcu_return(self, u, pc, width, arg):
        if not self.unwinding:
            return super().mcu_return(u, pc, width, arg)
        self.observed_rc = hc.s32(u.reg_read(l.A[0]))
        need(self.observed_rc == (-5 if self.profile == 'chain' else -12), 'Wrong MCU failure')

    def service(self, name, v):
        if not self.unwinding:
            return super().service(name, v)
        u = self.u
        a, b, c = v[:3]
        caller = self.host.where(u.reg_read(l.A[30]) - 4).split('+')[0]
        if name == 'usleep_range_state':
            need(caller == '____mt76_poll_msec' and self.ready and self.ready['reads'][-1] == 1
                 and (a, b, c) == (10000, 20000, 2), 'Not the checked ready poll delay')
            need(len(self.ready['reads']) == len(self.poll_events) // 2 + 1, 'Missing native ready read')
            self.poll_events.extend([['read', self.ready['reads'][-1]], ['sleep', [a, b, c]]])
            time.sleep(a / 1000000)
            return 0
        self.calls.append((name, caller))
        if name in ('_dev_err', '_dev_warn'):
            need(a == EP, 'Wrong device log owner')
            return 0
        if name in ('disable_work_sync', 'disable_delayed_work_sync'):
            need(caller == 'mt7996_cleanup_device' and MT <= a < MT + 65536, 'Unexpected work owner')
            return 0
        if name == 'regmap_update_bits_base':
            bit = {0x30d034: 1 << 16, 0x30d038: 1 << 17}.get(b)
            need(caller == 'airoha_npu_wlan_irq_update_checked' and a == l.REGMAP and bit
                 and c == bit and v[3:] == (0, 0, 0, 0), 'Unexpected IRQ register update: ' + str(v))
            addr = 0x1e900000 + b
            old = self.w.peer.h.get32(addr) if self.w.peer else self.w.values.get(b, 0)
            value = old & ~bit
            self.w.values[b] = value
            if self.w.peer:
                self.w.peer.h.put32(addr, value)
            self.mask_ops.append([b, bit, old, value])
            return 0
        if name == 'regmap_read' and b in (0x30d030, 0x30d034, 0x30d038):
            need(a == l.REGMAP and l.STACK <= c < hc.SPTOP, 'Wrong IRQ register read owner')
            value = self.w.peer.h.get32(0x1e900000 + b) if self.w.peer else self.w.values.get(b, 0)
            put(u, c, value)
            self.mask_ops.append([b, value])
            return 0
        if name in ('disable_irq_nosync', 'synchronize_irq', 'disable_irq'):
            need(a in (70, 71) and a in self.irqs, 'Unknown NPU IRQ join')
            return 0
        if name == 'devm_free_irq':
            owners = {IRQ: MT, 70: MT + 13416 + 19 * 128, 71: MT + 13416 + 20 * 128}
            need(a == EP and owners.get(b) == c and b in self.irqs, 'Unmatched IRQ release')
            self.irqs.remove(b)
            return 0
        if name == 'tasklet_kill':
            need(a == MT + 0x3408 and IRQ not in self.irqs and caller == 'mt7996_pci_shutdown_irqs',
                 'Tasklet joined before PCI IRQ release')
            return 0
        if name == 'napi_disable':
            need(a in self.w.napis and self.w.napis[a][2] and not self.irqs, 'Unowned NAPI disable')
            self.w.napis[a][2] = False
            return 0
        if name == 'page_pool_disable_direct_recycling':
            need(caller == 'mt76_napi_cleanup' and a in self.w.pools and not any(r[2] for r in self.w.napis.values()),
                 'Pool detached while a poll is enabled')
            self.detached.add(a)
            return 0
        if name == '__netif_napi_del_locked':
            need(caller == 'mt76_napi_cleanup' and a in self.w.napis and not self.w.napis[a][2]
                 and a not in self.removed and self.detached == self.w.pools.keys(), 'Unexpected NAPI removal')
            self.removed.add(a)
            return 0
        if name == 'synchronize_net':
            need(caller == 'mt76_napi_cleanup' and self.removed and not self.irqs, 'Unmatched NAPI join')
            return 0
        if name == 'free_netdev':
            need(caller == 'mt76_napi_cleanup' and a in self.w.netdevs and self.removed == self.w.napis.keys()
                 and self.host.buffers.get(a) == (8192, 8192), 'NAPI netdev still in use')
            _, size = self.host.buffers.pop(a)
            u.mem_unmap(a, size)
            return 0
        if name == 'synchronize_rcu':
            need(not self.irqs and not any(x[2] for x in self.w.napis.values()), 'RCU wait before ingress closure')
            if caller == 'mt76_npu_deinit':
                need(rd(u, MT+26824, 8) == rd(u, MT+26816, 8) == 0, 'Provider RCU wait before unlink')
            return 0
        if name == 'pci_free_irq_vectors':
            need(a == PDEV and not self.irqs, 'Freeing active PCI vector')
            return 0
        if name == 'destroy_workqueue':
            need(caller == 'mt76_free_device' and self.host.buffers.get(a) == (512, 4096), 'Wrong workqueue')
            _, size = self.host.buffers.pop(a)
            u.mem_unmap(a, size)
            return 0
        if name.startswith('skb_queue_purge'):
            need(caller == 'mt7996_cleanup_device' and a == QHEAD and self.queue.validate() == ()
                 and self.removed == self.w.napis.keys(), 'Response purge before joined ingress or with data')
            return 0
        if name in ('module_put', 'put_device'):
            need(caller == 'airoha_npu_put' and not self.host.lock and rd(u, MT+26824, 8) == 0 and
                 (a != 0 if name == 'module_put' else a == DMA_DEV), 'Wrong detached provider reference')
            return 0
        if name == 'dev_err_probe':
            need(a == EP and hc.s32(b) == -16 and caller == 'mt7996_pci_probe' and
                 bytes(u.mem_read(c, 36)).startswith(b'NPU DMA retirement is still pending'), 'Wrong re-probe refusal')
            return -16
        return super().service(name, v)

    def owners(self):
        u = self.u
        ring_hash = sha256()
        for r in self.w.rows:
            for addr, size in ((r['entry'], r['n'] * 40), (r['desc'], r['n'] * r['stride'])):
                ring_hash.update(u.mem_read(addr, size))
        live_hash = sha256()
        queued = [rd(u, self.fwdl['entry'] + 40*i, 8) for i in range(self.fwdl['n'])]
        queued = [skb for skb in queued if skb]
        need(len(queued) == len(set(queued)) and set(queued) == self.live_skb, 'FWDL slots differ from owners')
        for skb in sorted(queued):
            cpu, dma, length = self.txdma[skb]
            need(self.live_dma[dma] == length and self.host.buffers[skb][0] == 256, 'FWDL owner mismatch')
            live_hash.update(u.mem_read(skb, 256))
            live_hash.update(u.mem_read(cpu, length))
        need(rd(u, MT+27244, 1) == 1 and rd(u, LIFE+2256, 8) == EP and not rd(u, LIFE+2312, 8),
             'Changed DMA hold, endpoint or unopened RRO owner')
        return dict(queue_count=len(self.w.rows), ring_bytes_sha256=ring_hash.hexdigest(),
                    fw_buffers_sha256=live_hash.hexdigest(), held=True, rro_open=False,
                    fw_slots=rd(u, self.fwdl['q'] + 52), fw_entries=len(self.live_skb),
                    fw_leases=len(self.live_dma), rx_buffers=sum(pp['used'] for pp in self.w.pools.values()))

    def advance(self, profile):
        super().result(profile)
        prior = json.loads((PRE / 'EVIDENCE.json').read_bytes())['runs'][profile]
        trace = sha256((json.dumps(self.trace, separators=(',', ':')) + '\n').encode()).hexdigest()
        need(trace == prior['trace'], 'Previous ownership transcript differs')
        self.irqs = {IRQ, *self.w.irqs}
        need(self.irqs == {IRQ, 70, 71}, 'Unexpected requested IRQs')
        before = self.owners()
        self.native.clear()
        self.detached, self.removed = set(), set()
        self.unwinding = True
        u = self.u
        need(rd(u, MT+26824, 8) == P and rd(u, MT+26816, 8) == PPE and not rd(u, MT+27245, 1),
             'Missing published provider before unwind')
        wire_count = len(self.host.wires)
        names = ('mt7996_cleanup_device', 'mt7996_npu_rro_reset_close', 'mt7996_npu_rro_reset_join',
                 'mt76_unregister_device', 'mt7996_pci_shutdown_irqs', 'mt76_npu_shutdown_irqs',
                 'mt76_napi_cleanup', 'mt76_free_device', 'mt76_npu_deinit', 'mt76_npu_rro_close',
                 'airoha_npu_wlan_rro_close_session', 'airoha_npu_put', 'mt76_npu_queue_cleanup',
                 'mt7996_mcu_exit', 'mt7996_dma_cleanup', 'mt7996_tx_token_put', 'mt76_register_device')
        for name in names:
            addr = self.host.sym[name][0]
            u.hook_add(UC_HOOK_CODE, lambda *_, n=name: self.native.append(n), begin=addr, end=addr)
        def close_entry(*_):
            need(self.args(2) == [P, EP] and not self.close_rc, 'Wrong provider CLOSE owner')
            self.on_return('provider-close', lambda: self.close_rc.append(hc.s32(u.reg_read(l.A[0]))))
        addr = self.host.sym['airoha_npu_wlan_rro_close_session'][0]
        u.hook_add(UC_HOOK_CODE, close_entry, begin=addr, end=addr)
        if profile == 'chain':
            # The caller and its stack are still live at the first kernel sleep.
            ret = u.reg_read(l.A[30])
            start, size = self.host.sym['____mt76_poll_msec']
            need(start <= ret - 4 < start + size, 'Wrong resume point')
            # Capture the native boolean, independently of the MCU and PCI errors.
            frame = u.reg_read(l.A[29])
            need(l.STACK <= frame < hc.SPTOP and frame == u.reg_read(l.SP) and rd(u, start) == 0xa9bb7bfd,
                 'Wrong saved native poll frame')
            site = rd(u, frame + 8, 8)
            op = rd(u, site - 4)
            disp = (op & 0x3ffffff) - ((1 << 26) if op & (1 << 25) else 0)
            need(op >> 26 == 0x25 and site - 4 + 4 * disp == start and
                 self.host.where(site).startswith('mt7996_mcu_init_firmware+'), 'Unrelated poll return address')
            u.hook_add(UC_HOOK_CODE, lambda *args: self.poll_events.append(['poll_return', u.reg_read(l.A[0])]),
                       begin=site, end=site)
        try:
            u.emu_start(u.reg_read(l.PC), l.END, count=12000000)
        except Exception:
            print('Native:', self.native, 'last services:', self.calls[-12:],
                  'PC:', self.host.where(u.reg_read(l.PC)), 'LR:', self.host.where(u.reg_read(l.A[30])-4), flush=True)
            raise
        rc = hc.s32(u.reg_read(l.A[0]))
        need(u.reg_read(l.PC) == l.END and u.reg_read(l.SP) == hc.SPTOP and not self.host.lock
             and rc == self.observed_rc and not self.irqs, 'PCI error did not return unlocked')
        after = self.owners()
        need(before == after and before['fw_entries'] == (0 if profile == 'chain' else 126),
             'Held packet resources changed during the native unwind')
        expected = ['mt7996_cleanup_device', 'mt7996_npu_rro_reset_close', 'mt7996_npu_rro_reset_join',
                    'mt76_unregister_device', 'mt7996_pci_shutdown_irqs', 'mt76_npu_shutdown_irqs', 'mt76_napi_cleanup',
                    'mt76_free_device', 'mt76_npu_shutdown_irqs', 'mt76_napi_cleanup', 'mt76_npu_deinit',
                    'mt76_npu_shutdown_irqs', 'mt76_napi_cleanup', 'airoha_npu_wlan_rro_close_session', 'airoha_npu_put']
        stats = Counter(k for k, _ in self.calls)
        need(self.native == expected and self.close_rc == [0] and len(self.host.wires) == wire_count == 23
             and self.detached == self.w.pools.keys() and self.removed == self.w.napis.keys()
             and rd(u, MT+27245, 1) == 1 and rd(u, MT+26728, 8) == 0 and stats['pci_free_irq_vectors'] == 1
             and stats['devm_free_irq'] == 3 and stats['napi_disable'] == stats['__netif_napi_del_locked'] == 11
             and not any(stats[n] for n in ('dma_unmap_page_attrs', 'dma_free_attrs', 'ieee80211_free_hw')),
             'Missing detach observation or unexpected release')
        poll = None
        if profile == 'chain':
            poll = verify_poll(self.poll_events, mask=7, target=7, timeout_ms=1000, tick_ms=10)
            need(poll == dict(reads=101, sleeps=101, success=False) and self.ready['reads'] == [1]*101,
                 'Wrong ready poll terminal')
        else:
            need(self.ready is None and not self.poll_events, 'FWDL refusal reached the ready check')
        pre = Counter(self.host.kcalls)
        for reg, val in zip(l.A, (PDEV, ID)):
            u.reg_write(reg, val)
        u.reg_write(l.A[30], l.END)
        u.emu_start(self.host.sym['mt7996_pci_probe'][0], l.END, count=100000)
        reprobe = hc.s32(u.reg_read(l.A[0]))
        delta = self.host.kcalls - pre
        need(reprobe == -16 and u.reg_read(l.PC) == l.END and u.reg_read(l.SP) == hc.SPTOP
             and delta['dev_err_probe'] == 1 and not delta['pcim_enable_device'] and self.owners() == after,
             'Retained PCI identity was not refused before enable')
        return dict(profile=profile, prefix=trace, mcu_error=self.observed_rc, pci_error=rc, reprobe=reprobe,
                    reprobe_services=dict(delta), provider_table=self.transport.provider_table, irq_registers=self.mask_ops,
                    close_return=self.close_rc[0], additional_wire_calls=len(self.host.wires)-wire_count,
                    pool_count=len(self.detached), removed_napi=len(self.removed), poll=poll,
                    poll_events=self.poll_events, native=self.native, calls=self.calls,
                    retained=after, hardware=False, physical_drain=False)


def run(out, profile, diagnostic):
    raw, asset = selected_asset(ROOT, g.S)
    previous = _dma.cohort
    try:
        _dma.cohort = selected
        _dma.run(out, diagnostic, 'mcu-wait', on_radio_wait=lambda w, *_: Unwind(w, raw, asset).advance(profile),
                 mcu_factory=ProviderTransport)
    finally:
        _dma.cohort = previous


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('out', type=Path)
    p.add_argument('profile', choices=('chain', 'hold'))
    p.add_argument('--diagnostic', type=Path)
    a = p.parse_args()
    if a.diagnostic:
        need(digest(a.diagnostic) == WIRE, 'Wrong diagnostic transcript')
    run(a.out, a.profile, a.diagnostic)
