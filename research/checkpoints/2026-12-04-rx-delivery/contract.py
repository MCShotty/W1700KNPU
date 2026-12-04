"""Portable checks on the cross-ISA RX transcript. A producer cursor is not a completion."""
def need(ok,message):
    if not ok:raise ValueError(message)


def check(row):
    g,h,sc,kind,fill=row['case']
    busy=sc=='busy';held=sc=='held'
    copied=not held and (not busy or g==0)
    expected=['normal','down'] if copied and kind=='normal' else ['naked'] if copied else ['empty']
    need(row['modes']==expected and row['copies']==int(copied) and row['source_returns']==int(not held),
         'Wrong source disposition or host handoff')
    writes=[(h-1)%512,h] if busy else []
    if copied:writes.append((h+1)%512)
    need(row['producer_writes']==writes and row['status_register_accesses']==0,'Wrong producer or IRQ transaction')
    need(row['source_held_after_first']==(held or (busy and g==0)) and
         row['source_returns_first']==int(not held and not (busy and g==0)),'Premature or missing FIFO return')
    need(not any(row[k] for k in ('physical_irq','tx_token_returned','mac80211_accepted')),'Unsupported physical or TX claim')
    fw=row['ordered']
    order=['writer','extra','info','fence','owner','fence','index','ring-ok','free-call','source-id']
    need((fw==order if copied else fw==(['writer'] if held else [])) and row['early_blocked']==(sc in ('early','held')),
         'Lost guarded copy or publication order')
    native=['mt76_npu_rx_poll','mt76_npu_io_admit','read-owner']
    handoff=['dmb oshld','read-info','dma-sync','allocate-skb','consumer','mt7996_queue_rx_skb']
    for mode,r in zip(expected,row['host'],strict=True):
        need(r['mode']==mode and r['page']==row['page'] and r['descriptor']==row['descriptor'] and
             r['head']==h and r['group']==g and not r['irq_injected'],'Unbound native consumer')
        if mode=='normal':
            trail=native+handoff+['mt7996_mac_fill_rx','Linux skb_pull','Linux skb_pull return','mt76_rx','mt76_rx_poll_complete',
                                'mt76_rx_complete','mt76_rx_convert','ieee80211_rx_list']
            need(r['status']==[1,2412,0,64],'Wrong mac80211 status or Ethernet length')
        elif mode=='down':trail=native+handoff+['mt7996_mac_fill_rx','sk_skb_reason_drop']
        elif mode=='naked':trail=native+handoff+['mt7996_mac_add_txs']
        else:trail=native+['mt76_npu_fill_rx_queue']
        need(r['events']==trail and r['frontier']==trail[-1] and (mode=='normal' or r['status'] is None),
             'Incorrect native frontier')


def matrix(rows):
    cases={(g,h,s,'normal',f) for g in (0,1) for h in (37,511) for s in ('normal','early','busy','held') for f in (0,165)}
    cases.update((g,h,'normal','naked',0) for g in (0,1) for h in (37,511))
    need(len(rows)==len(cases)==36 and {tuple(r['case']) for r in rows}==cases,'Missing independent case')
    for row in rows:check(row)
    return {mode:sum(mode in r['modes'] for r in rows) for mode in ('normal','down','naked','empty')}
