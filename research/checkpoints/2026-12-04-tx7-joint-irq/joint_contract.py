"""Portable checks for native join, pending queue, and first-doorbell experiment records."""
from copy import deepcopy
import re

MODES=('forced','l1','busy','irq','held0','held1','first')
KICKS=['mt76_dma_kick_queue','mt76_npu_tx_kick']
TAIL='17d07b23c17c040f234019b12f473775952b83333976baa1cf3cf08f78bae7d1'
BODY='c345c6a69f1dde01fe9c4e20ebae7d432e41e231c0f206369689e3328c563376'


def need(value,why):
    if not value:raise ValueError(why)


def digest(s):return isinstance(s,str) and re.fullmatch(r'[a-f0-9]{64}',s) is not None


def suite(files,approved):
    need(set(files)=={'probe.py','irq_window.py','burst.py'} and all(digest(v) for v in files.values()) and
         files in approved,'Unreviewed instrumentation, even if its adjacent hashes agree')


def joint(mode,j,smoke,registrations):
    need(mode in MODES and j['mode']==mode and j['registered']==registrations and
         j['retained'] and not j['physical'] and j['status']==341,'Wrong terminal packet mode or registrations')
    baseline=smoke['cases'][0]['joins'];need(j['joins']==baseline and
         [v[:2] for v in baseline]==[[n,line] for line in (70,71,None) for n in ('call','return')] and
         baseline[0][2]==baseline[2][2]!=baseline[4][2],'Incomplete linked IRQ joins')
    after=j['late'];need(after['native']==KICKS and after['provider']==after['bar']==[] and after['queue_unlocked']
                         and after['tail']==TAIL and not after['first_doorbell'],'Late doorbell or wrong native caller')
    if mode in ('held0','held1'):
        k=int(mode[-1]);s=smoke['cases'][k];line=70+k;events=j['window'];frames=j['frames']
        need(s['index']==k and events==s['events'] and j['joins']==s['joins'] and frames['cut']==s['frames']['cut']==(412 if k else 80) and
             frames['disjoint'] and digest(frames['process']) and digest(frames['irq']) and frames['process']!=frames['irq'] and
             events.index(['wait',line])<events.index(['irq-return',line])<events.index(['joined',line])<events.index(['grace']),
             'Did not wait for the outstanding registered interrupt')
    else:need(j['window'] is None and j['frames'] is None,'Unexpected suspended ISR')
    expect=['mt76_npu_io_admit','modeled-completion','mt7996_rx_poll_complete','mt76_npu_rearm_irq'] if mode=='held1' else []
    need(after['poll']==expect,'Uncorrelated pending NAPI poll or refill')


def hold_mode(mode,h,baseline,packet,validate):
    cls=mode if mode in ('l1','busy','irq') else 'forced'
    if mode not in ('held0','held1'):validate(cls,h,packet);return
    # The original four-mode contract has no running ISR. Account for exactly
    # its W1C or its earlier mask, and retain every other host invariant.
    original=baseline['irq_events'];expected=deepcopy(original)
    need(original[4]==['read',0x30d030,0] and original[5]==['mask',0x30d038,1<<17,0],'Unknown idle IRQ baseline')
    if mode=='held0':expected[4][-1]=1<<16
    else:expected[5][2]=0
    need(h['irq_events']==expected,'Unexplained IRQ mask, W1C, or status history')
    normal=dict(h,irq_events=original);validate(cls,normal,packet)


def burst(data,packet,expected_joins):
    need(set(data)=={'active','stopped'},'Missing matched first-doorbell control')
    a,b=data['active'],data['stopped'];owner=a['owner'];addr=packet['provider_index_register']
    need(owner==b['owner'] and [owner[k] for k in ('token','head','tail','queued')]==[8192,1,0,1] and
         all(owner[k]>0 for k in ('txwi','skb','dma')) and owner['descriptor']==packet['descriptor_sha256'] and
         owner['payload']==packet['packet_sha256'] and digest(a['stack']) and a['stack']==b['stack'],
         'Different pre-doorbell owner, descriptor, payload, or scheduler stack')
    for key,stopped in (('active',False),('stopped',True)):
        x=data[key]
        need(x['stopped'] is stopped and x['body']==BODY and x['tail']==TAIL and x['cut']==0x214 and
             x['wire']==339 and x['frames']==1 and x['queue_returns']==[0] and x['dequeues']==2 and
             x['calls']==['mt76_dma_tx_queue_skb',*KICKS] and x['before_producer']==x['consumer']==0 and
             x['producer']==int(not stopped) and x['provider_writes']==([] if stopped else [[addr+8,1]]) and
             not x['retired'] and not x['physical'],'Wrong native first publication: '+key)
    need(a['stop'] is a['admission'] is None and not a['joins'] and not a['bar_writes'] and b['stop']==-95 and
         b['admission']==-108 and b['joins']==expected_joins and
         [v[:3] for v in b['bar_writes']]==[['stop',0x200d4208,4],['stop',0x200d8208,4]] and
         all(v[3]&5==0 for v in b['bar_writes']),'Wrong A/B stop or physical register path')
