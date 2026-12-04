"""Independently validate a second STATUS and the host observations on a pending TX owner."""
import struct

MODES={'forced':-95,'busy':-110,'l1':-22,'irq':-95}
STATUS=0x30d030


def need(v,msg):
    if not v:raise ValueError(msg)


def second_status(first,last):
    def words(s):return struct.unpack('<20I',bytes.fromhex(s))
    n,a,flags,b=first;m,x,flags2,y=last
    req,resp=words(a),words(b)
    need((n,m,flags,flags2)==(340,341,7,7) and req[:7]==(63,0,0x3243514e,2,80,3,1)
         and resp[:7]==(63,0,0x3252514e,2,80,3,1) and not any(req[9:16]) and resp[9:16]==(0,39,255,0,0,0,0)
         and req[7:9]==resp[7:9] and req[16:]==resp[16:] and req[16]==334,'Not a same-session STATUS baseline')
    for source,target in ((req,words(x)),(resp,words(y))):
        need(target==source[:16]+(335,)+source[17:],'Post-stop session, generation, flags, or sequence differ')
    return dict(wire=m,sequence=335,generation=1,capabilities=39,parked=255,ready=0,drained=0,released=0,armed=0)


def validate(mode,h,packet):
    need(mode in MODES and h['mode']==mode and h['rc']==MODES[mode] and h['admission']==-108,'Wrong stop class')
    need(h['token']==packet['token']==8192 and h['retained'] and h['producer']==packet['producer']==1 and
         h['consumer']==packet['consumer']==0 and h['descriptor']==packet['descriptor_sha256'] and
         h['payload']==packet['packet_sha256'] and not h['txfree'] and not h['physical'] and h['journal_unchanged'],'Lost or recycled owner')
    need(len(h['before'])==2 and all(x&5==5 and x!=0xffffffff for x in h['before']) and h['after']==[x&~5 for x in h['before']]
         and h['writes']==[list(x) for x in zip((0xd4208,0xd8208),h['after'])]
         and (h['busy_reads'],h['waits'])==((101,101) if mode=='busy' else (1,0)),'Wrong host fetch stop')
    ev=h['irq_events'];masks=(0x30d034,0x30d038);bits=(1<<16,1<<17)
    need([x[1] for x in ev if x[0]=='cpu-mask']==[70,71] and len(h['irq_before'])==2 and
         all(v&bit for v,bit in zip(h['irq_before'],bits)) and h['irq_after']==[v&~b for v,b in zip(h['irq_before'],bits)]
         and [x for x in ev if x[0]=='mask']==[list(x) for x in zip(('mask','mask'),masks,h['irq_before'],h['irq_after'])],
         'Did not suppress both IRQ sources')
    expected=[['w1c',STATUS,bits[0],sum(bits),bits[1]],['w1c',STATUS,bits[1],bits[1],0],
              ['injected-reassertion',STATUS,bits[0]]] if mode=='irq' else []
    need([x for x in ev if x[0] in ('w1c','injected-reassertion')]==expected and
         h['late_status']==(bits[0] if mode=='irq' else 0),'Lost or invented interrupt retirement')
    seq=[['cpu-mask',70],['cpu-mask',71]];pending=sum(bits) if mode=='irq' else 0
    for i,(reg,bit) in enumerate(zip(masks,bits)):
        seq.extend([['mask',reg,h['irq_before'][i],h['irq_after'][i]],['read',reg,h['irq_after'][i]],['read',STATUS,pending]])
        if pending&bit:
            seq.append(['w1c',STATUS,bit,pending,pending&~bit]);pending &= ~bit
    if mode=='irq':seq.append(expected[-1])
    need(seq==ev,'IRQ mask, readback, status and W1C ordering changed')
    actions=['mt7996_dma_hold_npu','mt76_npu_disable_irqs','__mt76_poll','mt76_npu_io_admit']
    if mode=='l1':actions=['mt7996_npu_hw_stop','mt7996_npu_rro_reset_close','mt7996_npu_rro_reset_join']+actions
    need(actions==h['actions'],'Reset bypassed a required owner')
    need(h['local_rro_joined']==(mode=='l1') and ('ieee80211_stop_queues' in h['host_services'])==(mode=='l1') and
         'mt7996_dma_hold_npu' in h['actions'] and 'mt7996_tx_token_put' not in h['actions'] and
         (h['second_status'],h['second_status_sequence'])==(341,335) and
         [h[k] for k in ('parked','ready','drained','released','armed')]==[255,0,0,0,0],'Unqualified release')
