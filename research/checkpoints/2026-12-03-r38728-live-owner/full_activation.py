"""Run all profile-0 RRO control operations from a freshly booted published RV32 image."""
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-03-tx5-cold-inflight'))
import cold_bus as cold
import live_map

g, hc = cold.g, cold.hc
LOCK = '68910d19cf49666b4ad2fc9c56508c35d50fdd2ff168d67aa20202436c96b188'
EXPORT = '99a1c7aca26c987a64325e29de63e163dcc45ff3172476cf718cf3dd7d47f1fb'
need = g.need


def source_cohort():
    selected = json.loads(g.j.checked(g.ROOT/'firmware/source-lock.json', LOCK))
    predecessor = json.loads(g.j.checked(g.S/'dec03-e5a5-tx5p1/firmware/source-lock.json', cold.i.LOCK))
    receipt = json.loads(g.j.checked(HERE.parent/'2026-12-03-openwrt-ft-sync/EVIDENCE.json', EXPORT))
    need(receipt['native_package']['source_lock'] == LOCK and receipt['native_package']['missing_data_refused']
         and cold.MANIFEST in receipt['native_package']['extracted'].values(), 'Wrong materialized NPU package')
    for name in ('checked_npu_pair','component_sources','kernel','mt76','wlan_npu','firmware_core','board'):
        need(selected[name] == predecessor[name], 'NPU input changed: '+name)
    prefixes = ('target/linux/airoha/', 'package/kernel/mt76/', 'package/firmware/linux-firmware/')
    def pins(lock):
        return {r['path']:(r['mode'],r['sha256']) for r in lock['openwrt']['changed_files'] if r['path'].startswith(prefixes)}
    current=pins(selected)
    audio='target/linux/airoha/patches-6.18/250-00-v7.4-ASoC-mediatek-common-permit-to-provide-dedicated-reg.patch'
    need(current.pop(audio,None)==('0o644','2c3a7dbdbcc5001310288edc1944de40d3e4c4a819325e1cc5693e1dc843cf29')
         and audio in receipt['source']['direct'] and current==pins(predecessor),'Changed checked NPU integration')
    return receipt['native_package']['archive_sha256']


def check_live_map(arm, peer, layout):
    pointers = [peer.h.get32(g.rpc.BLOCK_TABLE+4*k) for k in range(128)] + [peer.h.get32(g.rpc.SESSION_TABLE)]
    def alloc(k):
        return struct.unpack('<QQI',bytes(arm.u.mem_read(hc.OWNER+30696+24*k,20)))
    return live_map.inspect(layout,peer.regions,bytes(arm.u.mem_read(hc.JOURNAL,30356)),peer.journal(),
                            alloc,pointers,lambda a,n:bytes(peer.u.mem_read(a,n)))


def run(out):
    need(os.statvfs(g.ROOT).f_flag & os.ST_RDONLY and out.is_dir(), 'Use the admitted read-only sandbox')
    apk = source_cohort()
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        tmp = Path(work)
        arm,peer,rows,blob=cold.machine(tmp,stack,LOCK)
        layout=live_map.expected(g.frames(blob))
        arm.initialize(rows,blob,through=291)
        state=g.words(peer.journal()[:60])
        need(state==(0x314f5252,0,2,139,129,129,1,0,0,0,0,0,0,0,0),'Not a complete LIVE owner')
        need(next(peer.frames,None) is None and next(peer.refs,None) is None and
             [r['sequence'] for r in peer.records]==list(range(22,292)) and
             Counter(r['op'] for r in peer.records)=={1:1,2:139,3:129,4:1},'Incomplete live exchanges')
        peer.h.check_hooks()
        initial=check_live_map(arm,peer,layout)
        pointers=[peer.h.get32(g.rpc.BLOCK_TABLE+4*k) for k in range(128)]+[peer.h.get32(g.rpc.SESSION_TABLE)]
        need(layout[1][0][1]==layout[1][1][1] and pointers[0]!=pointers[1],'Alias control has no equal-content pair')
        for label,change in [('duplicate',lambda p:p.__setitem__(1,p[0])),
                             ('swapped',lambda p:p.__setitem__(slice(0,2),p[:2][::-1]))]:
            mutated=pointers.copy();change(mutated)
            try:live_map.check_publications(layout[1],mutated,lambda a,n:bytes(peer.u.mem_read(a,n)))
            except ValueError as e:need('Published address differs' in str(e),'Control failed for another reason')
            else:raise ValueError(label+' map was accepted')
        cases=cold.close_cases(arm,peer,291,tmp,audit=lambda:check_live_map(arm,peer,layout))
        need(all(row['map_after_close']==initial for row in cases) and check_live_map(arm,peer,layout)==initial,
             'Close changed backing, contents or exposure')
        return dict(source_lock=LOCK,package_sha256=apk,manifest=cold.MANIFEST,loader=cold.LOADER,
                    caller_receipt=g.CALLPIN,through=291,prefix=len(peer.pre),bootstrap_callbacks=len(peer.setup),
                    parked=peer.parked,operations=dict(Counter(r['op'] for r in peer.records)),mapped=initial,
                    memory_totals=[sum(r['counts'][k] for r in peer.records) for k in range(4)],
                    last_broker=peer.records[-1]['broker'],wire_receipt_sha256=cold.sha(
                        json.dumps(peer.records,sort_keys=True,separators=(',',':')).encode()),
                    close_cases=cases,negative_map_controls=['duplicate','swapped'],inserted_broker_snapshot=False,
                    actual_linux_control=True,actual_rv32_dispatch=True,simulated_allocator=True,hardware=False)


if __name__=='__main__':
    dest=Path(sys.argv[1]).resolve()
    result=run(dest)
    with (dest/'result.json').open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print('Full cold owner verified:',result['mapped']['map_sha256'],flush=True)
