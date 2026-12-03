"""Qualify seven independent resets without publishing the firmware or raw guest memory."""
import argparse
import json
from pathlib import Path
import re

from crosscheck import check_region, raw_tx_room, runtime_binding, source_reference
from qual_radio import qualify_runs
from response_witness import validate
from rom_asset import NAME, PIN, digest, need

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
DATA=ROOT/'.local/maintenance-disk-20261203/radio-response-runs'
LABELS={'accepted':'v3-accepted','stale-then-accepted':'v3-stale',
        'short-then-accepted':'v2-short','already-loaded':'v2-loaded',
        'denied':'v2-denied','patch-release':'v3-patch-ok',
        'patch-release-denied':'v4-patch-refused'}
LOCK='b9765e92c3edcee83f20cdb798c811b05ca867153e711e8bba5a46b7d654fdd0'
WIRE='04a72fe99c0e52b68c6666f8403d04b906eaa791cdef3b2ca01e75d51e885fa9'
PREFIX='e91a626298c1ca3ffa0ad216458056f523b73bef8d40e06bd19b15f74a183c33'


def check_polls(polls):
    prefix=['mt76_dma_rx_poll','mt7996_rx_check','mt7996_queue_rx_skb']
    routed=['mt7996_mcu_rx_event','mt76_mcu_rx_event']
    pages=set();replacements=set()
    for i,p in enumerate(polls):
        need(p['index']==i and p['kernel_syncs']==1 and
             p['trace']==prefix+(routed if p['length']>=44 else []),'Missing native WM ingress stages')
        need(p['page'] not in pages and p['replacement'] not in replacements,'Repeated RX page or refill')
        pages.add(p['page']);replacements.add(p['replacement'])
    need(pages.isdisjoint(replacements),'An RX buffer was recycled while still referenced')


def check_events(polls,events):
    recorded=[(p['length'],p['seq'],p['status'],p['event_id']) for p in polls]
    delivered=[(e['len'],e['seq'],e['status'],4) for e in events if e['kind']=='rx']
    need(recorded==delivered,'Ingress is not the event seen by native dispatch')


def check_release(t,profile,ingress,ref):
    ok=profile=='patch-release'
    native=(['__mt76_mcu_send_firmware']+['mt76_dma_tx_queue_skb_raw']*10+
            ['mt76_connac_mcu_start_patch','mt76_connac_mcu_patch_sem_ctrl','release_firmware']+
            (['request_firmware:WM'] if ok else []))
    need(t['profile']==profile and t['native']==native and
         t['boundary']==('wm-file-request' if ok else 'release-error'),'Wrong native release path')
    check_polls(t['rx'])
    need(ingress==t['rx'][:1] and
         [(p['length'],p['event_id'],p['seq'],p['status']) for p in t['rx']]==
         [(44,4,1,2),(44,1,2,0),(44,1,13,0),(44,4,14,3 if ok else 0)],
         'Transfer is not the native continuation of the initial response')
    check_region(t['region'],ref)


def collect(area,labels):
    normalized={};sources={};extra={};layout=None;binding=None
    ref=source_reference()
    need(digest(ROOT/'firmware/source-lock.json')==LOCK,'Wrong selected source lock')
    prefix_file=HERE.parent/'2026-12-03-tx6-pci-dma/EVIDENCE.json'
    need(digest(prefix_file)==PREFIX,'Wrong predecessor reference')
    prefix=json.loads(prefix_file.read_bytes())
    for profile,label in labels.items():
        need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Invalid run label')
        out=area/label
        current=runtime_binding(out)
        if binding is None:binding=current
        need(current==binding,'Profiles used different runtime inputs')
        f=out/'proof/result.json';doc=json.loads(f.read_bytes());wire=out/'proof/wire.json';r=doc['response']
        need(doc['source_lock']==LOCK and doc['mode']=='native-reset' and doc['wire_count']==23 and
             doc['parked']==[1]*8 and doc['masks']==[255]*3 and doc['drain_state']==[0]*13 and
             doc['hardware'] is False and doc['physical_irqs'] is False,'Invalid original PCI reset')
        need(doc['modules']==prefix['module_pins'] and doc['loader']==prefix['loader'] and
             doc['manifest']==prefix['manifest'] and doc['radio_mcu']==prefix['radio_mcu'],
             'Different compiled modules, loader, or initial WM submission')
        need(digest(wire)==WIRE and len(json.loads(wire.read_bytes()))==23 and doc['verified']['bidirectional_checks']
             and doc['verified']['posted_pages']==7670 and not doc['radio_mcu']['actual_mcu_reply'],
             'Not the selected native owner/first request')
        need(r['radio_reply_origin']=='modeled' and not r['physical_irq'],'Unqualified radio response provenance')
        initial='accepted' if profile.startswith('patch-release') else profile
        v=validate(r['events'],profile=initial);need(r['validation']==v,'Inconsistent native parser trace')
        check_polls(r['ingress'])
        check_events(r['ingress'],r['events'])
        native=[]
        for poll in r['ingress']:
            native.extend(poll['trace'])
            if poll['length']>=44:native.append('mt7996_mcu_parse_response')
        if v['requested_file']:native.extend(('mt76_connac2_patch_check','mt76_connac_mcu_init_download'))
        elif initial=='already-loaded':native.append('__mt7996_load_ram')
        need(native==r['native'],'Unexpected initial native caller order')
        need(r['skb_releases']==len(r['ingress']) and r['wait_queue_wakes']==sum(x['length']>=44 for x in r['ingress']),
             'Receive bookkeeping does not match delivery')
        a=r['selected_patch'];need(a['name']==NAME and a['layout']['sha256']==PIN,'Wrong ROM patch')
        reg,=a['layout']['regions']
        need((reg['offset'],reg['target'],reg['length'],reg['sha256'])==
             (ref['offset'],ref['target'],ref['bytes'],ref['sha256']),'Worker ROM layout differs from reference')
        if layout is None:layout=a
        else:need(layout==a,'Different selected asset across runs')
        req=r['download_request'];tx=None
        if v['requested_file']:
            reg=a['layout']['regions'][0]
            need(bool(req) and (req['target'],req['length'],req['mode'],req['request_bytes'])==
                 (reg['target'],reg['length'],0x80000009,76) and (req['producer_index'],req['consumer_index'])==(2,0),
                 'Wrong native WM download request')
        if profile.startswith('patch-release'):
            t=r['transfer'];x=t['region'];check_release(t,profile,r['ingress'],ref)
            need(r['host_posted_patch_bytes']==ref['bytes'] and r['physical_patch_transfer'] is False,
                 'Wrong host publication provenance')
            need([(c['producer'],c['bytes']) for c in t['wm_controls']]==[(2,76),(3,68),(4,68)]
                 and t['wm_controls'][0]['sha256']==req['packet_sha256'],'Unrelated WM control requests')
            need(x['sha256']==a['layout']['regions'][0]['sha256'] and x['target']==0x900000 and
                 t['retained_fwdl_skbs']==10 and not (t['device_completion'] or t['actual_radio_firmware_running']) and
                 not x['physical_completion'] and [c['slot'] for c in x['chunks']]==list(range(10)) and
                 [c['producer'] for c in x['chunks']]==list(range(1,11)),'Wrong FWDL ownership')
            tx=dict(bytes=x['bytes'],sha256=x['sha256'],chunk_lengths=[c['length'] for c in x['chunks']],
                    chunk_hashes=[c['sha256'] for c in x['chunks']],radio_parses=t['radio_parses'],
                    wm_cids=[c['cmd'] for c in t['wm_controls']],wm_seqs=[c['seq'] for c in t['wm_controls']],
                    release_status=t['release_status'],next_file=t['next_file'],
                    linux_file_released=t['linux_firmware_released'],fwdl_consumer_idx=t['observed_fwdl_consumer_index'],
                    physical_completion=t['device_completion'])
            extra[profile]=dict(boundary=t['boundary'],native=t['native'],wm_controls=t['wm_controls'],rx=t['rx'])
            fwdl,=(q for q in doc['queues'] if q['name']=='download')
            need((fwdl['hw'],fwdl['n'])==(16,128),'Unexpected selected FWDL ring')
            outstanding=t['retained_fwdl_skbs']
            extra[profile]['fwdl']=dict(entries=fwdl['n'],outstanding=outstanding,
                                        room_without_retirement=raw_tx_room(fwdl['n'],outstanding))
        else:
            need('transfer' not in r and r['patch_data_transferred'] is False,
                 'Initial response must not claim a patch transfer')
        normalized[profile]=dict(mode=doc['mode'],result_hash=digest(f),wire_hash=digest(wire),source_lock=LOCK,
                 rom_sha256=PIN,parser_results=v['parser_results'],ingress_lengths=[x['length'] for x in r['ingress']],
                 requests_file=v['requested_file'] is not None,patch_check=r['patch_check'],
                 download_cmd=req['command_id'] if req else None,next_request_seq=req['sequence'] if req else None,
                 physical_reply=v['physical_mcu_reply'],physical_irq=r['physical_irq'],transfer=tx)
        sources[profile]=dict(label=label,harness=digest(out/'inputs.json'),ingress=r['ingress'],
                              doorbell=req['packet_sha256'] if req else None)
    return dict(qualification=qualify_runs(normalized),runs=normalized,source=sources,patch=layout,
                reviewed_runtime=binding,predecessor_evidence_sha256=PREFIX,
                worker_review_sha256=digest(HERE/'REVIEW.json'),
                final_paths=extra,firmware_version='r38728-merged-3e2654d3e6-tx6p1',
                physical_radio=False,wm_ram_loaded=False,tx1=False,hardware_drains=False,full_fit=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('--area',type=Path,default=DATA)
    p.add_argument('--series',help='Use fresh run labels with this common prefix')
    args=p.parse_args()
    labels=LABELS if args.series is None else {k:args.series+'-'+v.split('-',1)[1] for k,v in LABELS.items()}
    doc=collect(args.area,labels)
    with args.out.open('x') as f:json.dump(doc,f,indent=2);f.write('\n')
