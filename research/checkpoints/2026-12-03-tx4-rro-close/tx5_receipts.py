"""Independent acceptance rules for the tx5 CLOSE and retained mapping receipts."""
ERRORS={'normal':0,'pre-doorbell-error':-5,'reply-lost':-5,'stale-reply':-71,'peer-boot-changed':-71,
        'prior-owner-error':-12,'prior-session-error':-110,'busy':-16,'local-ticket-only':-71,
        'endpoint-mismatch':-116,'no-owner':0,'no-provider':-19,'unchecked-pair':-95}
WIRE=('normal','pre-doorbell-error','reply-lost','stale-reply','peer-boot-changed')
GUARDS=('endpoint-mismatch','no-owner','no-provider','unchecked-pair')


def need(ok,msg):
    if not ok:raise ValueError(msg)


def matrix(rows,fixed):
    index={(v['entry'],v['case']):v for v in rows}
    expected=[('mt76-close',n) for n in ERRORS]
    expected += [(e,n) for e in ('mt7996-without-queue-ops','mt7996-after-dma-cleanup') for n in WIRE]
    need(len(rows)==len(index)==len(expected) and set(index)==set(expected),'Missing or repeated teardown case')
    for e,n in expected:
        v=index[e,n];err=ERRORS[n];delivered=n in ('normal','reply-lost','stale-reply','peer-boot-changed')
        first=err if fixed or n in WIRE+GUARDS else 0
        second=err if fixed or n in GUARDS else 0
        need((v['first'],v['second'])==(first,second),'Incorrect retained result: '+n)
        need(v['deliveries']==int(delivered) and v['wire_sequence']==(292 if delivered else None)
             and v['completed_status_reads']==int(delivered and n!='reply-lost'),'Incorrect delivery: '+n)
        retired=delivered and n!='peer-boot-changed'
        need(v['local_phase']==(2 if n in GUARDS else 3) and v['remote_phase']==(3 if retired else 2)
             and v['firmware_retirement_calls']==int(retired),'Wrong side closed: '+n)
        need(v['retained_extents']==139 and v['joined'] is False and v['drains']==0,'Invented reclamation')
        calls=v['linux_calls']
        need(calls['mt76_npu_rro_close']==2 and calls.get('airoha_npu_wlan_rro_close_session',0)==
             (0 if n=='no-provider' else 2),'Not a matched real caller')
        if e!='mt76-close':
            need(calls['mt7996_npu_rro_reset_close']==3 and calls['cancel_work_sync']==calls['synchronize_rcu']==1,
                 'Missing radio reset closure or modeled CPU join')
        if fixed:need(v['owner_ack_slot']==(292 if n=='normal' else 0),'Uncorrelated ACK credit')
    return index


def held(rows):
    need(len(rows)==2 and {v['case'] for v in rows}=={'normal','reply-lost'},'Missing held cases')
    for v in rows:
        normal=v['case']=='normal';events=v['events']
        need(v['token']==8194 and v['bytes']==4096 and v['unmaps']==0 and v['retained_skb'] is True and
             v['queue_cleanup'] is False and v['hold'] is True and v['same_rv32_broker_and_queue'] is True
             and v['provider_unlinked'] is True and v['reset_errno']==-95 and not v['hardware'],'Lost the mapping')
        need(v['doorbells']==1 and v['accepted_status_reads']==int(normal) and v['provider_error']==(0 if normal else -5),
             'False delivered/accepted status')
        markers=['mt7996_cleanup_device','mt7996_npu_rro_reset_close','mt7996_npu_rro_reset_join',
                 'pci-mask','tasklet_kill','_dev_warn','mt76_free_device','mt76_npu_deinit',
                 'synchronize_rcu','airoha_npu_put','module_put','put_device']
        need([events.index(m) for m in markers]==sorted(events.index(m) for m in markers)
             and all(events.count(n)==3 for n in ('mt76_npu_shutdown_irqs','mt76_napi_cleanup')) and
             not {'mt7996_tx_token_put','mt7996_dma_cleanup','mt76_npu_queue_cleanup'}&set(events),
             'Incorrect production detach order')
    for key in ('ring_sha256','idr_nodes_sha256','private_ring_sha256','firmware_host_ring_sha256'):
        need(len(rows[0][key])==64 and rows[0][key]==rows[1][key],'Different retained hardware/host model')
