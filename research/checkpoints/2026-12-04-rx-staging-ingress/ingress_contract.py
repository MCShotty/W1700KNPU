"""Portable RX evidence contracts. The mac80211 call is not an acceptance or DMA-drain report."""
def need(ok,message):
    if not ok:raise ValueError(message)

START=['mt76_npu_rx_poll','mt76_npu_io_admit','owner0','dmb','info0']
SECOND=['owner1','dmb','info1']
COPY=['sync0','build','sync1','frag','kernel-frag','frag-return','consumer','mt7996_queue_rx_skb','mt7996_mac_fill_rx']
RADIO=['pull','pull-return','mt76_rx','mt76_rx_poll_complete','mt76_rx_complete','mt76_rx_convert','ieee80211_rx_list']

def host(row):
    mode=row['mode'];split=row['split'];complete=mode in ('complete','down');tr=START+SECOND
    if mode=='complete':order=tr+COPY+RADIO
    elif mode=='down':order=tr+COPY+['sk_skb_reason_drop']
    elif mode=='first':order=START+['owner1','mt76_npu_fill_rx_queue']
    elif mode=='queued-short':order=START+['mt76_npu_fill_rx_queue']
    elif mode=='missing-posted':order=tr+['mt76_npu_fill_rx_queue']
    else:raise ValueError('Unknown recorded receive case')
    need(row['events']==order and row['completed']==complete and row['frontier']==order[-1] and
         row['head'] in (37,511) and row['marker'] in (0,1),'Incorrect ordered host path')
    need(not row['physical'] and not row['irq_injected'] and not row['mac80211_acceptance'],'Overclaimed physical evidence')
    expected_services=['__dma_sync_single_for_cpu','napi_build_skb','__dma_sync_single_for_cpu','skb_add_rx_frag_netmem','regmap_write']
    expected_services+=['skb_pull','ieee80211_rx_list'] if mode=='complete' else ['sk_skb_reason_drop']
    need(row['services']==(expected_services if complete else []),'Missing or premature native services')
    if complete:
        s=row['skb'];translated=int(mode=='complete')
        need(len(s)==18 and s[:5]==[1800-32*translated,split[1],split[0]-32*translated,split[0],1800] and
             s[6]==s[5]+32*translated and s[7:11]==[1,0xfffffffec1040240,128,split[1]] and
             s[14]==4816 and s[15]==s[5]+0x9080 and s[16:]==[0xfffffffec1040000,0xfffffffec1040240] and
             (s[11:14]==[1,2412,0] if translated else s[11:14]==[0,0,0]),'Wrong nonlinear skb')
        from hashlib import sha256
        import struct
        header=bytes.fromhex('02000000000202000000000188b5')
        data=b''.join(sha256(struct.pack('<II',row['marker'],k)).digest() for k in range(57))[:1754]
        expected=(struct.pack('<8I',2<<27|1800,0,128,0,0,0,0,0) if not translated else b'')+header+data
        need(row['payload']==sha256(expected).hexdigest(),'Observed skb fragments do not reproduce the original Ethernet')
    else:need(row['skb'] is None and row['payload'] is None,'An unowned fragment constructed an skb')

def flow(row):
    head=row['head'];split=row['split'];need(sum(split)==1800,'Different wire packet')
    need(row['source_returns']==[7,13] and row['host_indices']==[(head+1)%512,(head+2)%512] and
         row['staging_indices']==[127 if head==511 else 17,1 if head==511 else 19] and
         row['copies']==split and row['early_wait'] and row['first_second_unowned'] and
         row['record_writers']==[0x8400c900]*2,'Missing source-to-host causality')
    need(row['sem']==[['request',3,24],['grant',3,24],['release',3,24]]*2 and
         not row['physical'] and not row['forced_ready'],'Wrong source retirement scope')
    need(len(row['host'])==5 and [r['mode'] for r in row['host']]==['first','complete','queued-short','down','missing-posted'],
         'Incomplete host controls')
    for h in row['host']:host(h)
    for h in row['host']:
        need(h['head']==head and h['split']==split and h['marker']==row['marker'] and
             h['pages']==row['snapshots'][0 if h['mode']=='first' else 1]['pages'] and
             h['descriptors']==row['snapshots'][0 if h['mode']=='first' else 1]['descriptors'],'Unbound RV-produced pages')
