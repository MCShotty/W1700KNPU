"""Observe real radio/provider queue construction and supply only external Linux services."""
from collections import Counter
import struct
from bus import BAR, COHERENT, DMA_DEV, EP, HW, LIFE, MT, P, PAGE, PLATFORM, WIPHY, Memory, g, hc, l, meta, need, put, rd
from unicorn import UC_HOOK_CODE

RX = MT+13416
LABEL = {0:'main',1:'wm-event',2:'wa-event',5:'main-wa',6:'band2',7:'band2-wa',
         8:'rro0',10:'rro2',14:'txfree0',16:'txfree2',19:'npu-rx0',20:'npu-rx1'}


class World:
    def __init__(self, host, peer, starve=None):
        self.host,self.u,self.peer = host,host.u,peer
        self.mem = Memory(host,peer)
        self.platform = False
        self.irq_sources, self.objects, self.netdevs = [],[],[]
        self.active = None; self.rows = []; self.pools = {}; self.counts = Counter()
        self.starve,self.refused,self.rx_result=starve,0,None
        self.hook('mt7996_npu_rx_queues_init',self.rx_init)
        self.returns,self.regs,self.napis,self.irqs,self.names = set(),[],{},[],{}
        self.values = {};self.mcu=None
        put(self.u,WIPHY+464,WIPHY+0x800,8);self.u.mem_write(WIPHY+0x800,b'phy0\0')
        self.hook('mt76_dma_alloc_queue',self.begin)
        self.hook('airoha_npu_wlan_alloc_queue_mem',self.provider)
        for offset,suffix in ((752,'irq_read_checked'),(760,'irq_ack_checked'),
                              (768,'irq_arm_checked'),(776,'irq_mask_checked')):
            put(self.u,P+offset,host.sym['airoha_npu_wlan_'+suffix][0],8)

    def hook(self,name,function):
        pc = self.host.sym[name][0]
        self.u.hook_add(UC_HOOK_CODE,lambda *_:function(),begin=pc,end=pc)

    def prepare(self):
        host,u = self.host,self.u
        # Resume the selected platform probe immediately after its final watchdog
        # registration. Execute its WLAN IRQ loop and all eight mailbox allocations.
        start = host.sym['airoha_npu_probe'][0]
        begin,end = start+0x4d8,start+0x558
        need(rd(u,begin)==0x91084398 and rd(u,end-4)==0x54fffda1 and
             rd(u,end)==0x910243e2,'Platform loop changed')
        for i in range(8):
            put(u,P+64+i*64,0,8); put(u,P+72+i*64,0,8)
        for i,val in ((19,DMA_DEV),(21,PLATFORM),(27,0),(28,P)): u.reg_write(l.A[i],val)
        self.platform = True
        u.reg_write(l.SP,hc.SPTOP);u.emu_start(begin,end,count=2000)
        self.platform = False
        need(u.reg_read(l.PC)==end and self.irq_sources==list(range(9,15)) and len(self.mem.allocs)==8,
             'Incomplete native pre-publication loops')
        for i,row in enumerate(self.mem.allocs):
            va,dma = row['cpu'],row['dma']
            need((rd(u,LIFE+24+16*i,8),rd(u,LIFE+32+16*i,8)) ==
                 (rd(u,P+64+64*i,8),rd(u,P+72+64*i,8)) == (va,dma) and
                 dma==COHERENT+PAGE*i and va==hc.BUF+PAGE*i,'Wrong native mailbox owner')
        need(rd(u,P+72,8)==hc.DMA and not rd(u,LIFE+2248),'Unexpected preinstalled queue')

    def rx_init(self):
        u=self.u;ret=u.reg_read(l.A[30])
        def returned(vm,pc,size,_):
            self.rx_result=hc.s32(vm.reg_read(l.A[0]))
            if self.rx_result:
                self.host.stop='npu-rx-init-error';self.host.reached=True
                self.host.retargs=[self.rx_result];vm.emu_stop()
        u.hook_add(UC_HOOK_CODE,returned,begin=ret,end=ret)

    def begin(self):
        u = self.u
        dev,q,hw,n,buf,base = [u.reg_read(r) for r in l.A[:6]]
        offset = q-RX
        idx = offset//128 if 0<=offset<21*128 and offset%128==0 else None
        name = LABEL.get(idx) if idx is not None else ('tx0','wm','wa','download')[len(self.objects)-1]
        need(dev==MT and self.active is None and n and not rd(u,q+32,8) and not rd(u,q+16,8)
             and name and name not in [r['name'] for r in self.rows], 'Unexpected or duplicate queue')
        self.active = dict(name=name,q=q,idx=idx,hw=hw,n=n,buf=buf,bar=base+16*hw,
                           count=rd(u,LIFE+2248),pool=0,entry=0,desc=0,dma=0)
        ret = u.reg_read(l.A[30])
        if ret not in self.returns:
            self.returns.add(ret)
            def returned(vm,pc,width,_,ret=ret):
                if self.active and self.active['ret']==ret: self.finish()
            u.hook_add(UC_HOOK_CODE,returned,begin=ret,end=ret)
        self.active['ret']=ret

    def provider(self):
        r=self.active
        a,b,c,n,stride,entry,event = [self.u.reg_read(k) for k in l.A[:7]]
        need(r and (a,b,c,n,entry,event)==(P,EP,DMA_DEV,r['n'],40,int(r['name']=='txfree0')),
             'Incorrect coherent allocation arguments')
        want = 208 if r['name']=='tx0' else 24 if r['name'].startswith('npu-rx') else 16
        need(stride==want,'Wrong native descriptor stride')
        r.update(stride=stride,event=bool(event))

    def finish(self):
        u,r = self.u,self.active
        self.active=None
        status=hc.s32(u.reg_read(l.A[0])); r['rc']=status
        self.rows.append(r)
        if status:
            print('Native queue refusal',r['name'],status,'provider error',hc.s32(rd(u,P+1468)),flush=True)
            return
        n,stride,q,dma,va,entry=r['n'],r['stride'],r['q'],r['dma'],r['desc'],r['entry']
        dbytes = 0 if r['event'] else n*stride
        need(va and entry and rd(u,LIFE+2248)==r['count']+1 and
             bytes(u.mem_read(LIFE+320+40*r['count'],40))==struct.pack('<5Q',va,dma,entry,dbytes,n*40)
             and (rd(u,q,8),rd(u,q+16,8),rd(u,q+32,8),rd(u,q+104,8))==(BAR+r['bar'],entry,va,dma),
             'Returned queue differs from retained allocation: '+r['name'])
        if r['event']:
            need(rd(u,LIFE+296,8)==va and rd(u,LIFE+304,8)==dma and rd(u,LIFE+312)==n*stride and
                 rd(u,LIFE+2300,1) and rd(u,LIFE+2301,1),'Unpublished RX-event extent')
        if r['idx'] is None or r['name'].startswith('npu-rx'): return
        need(r['pool'] and rd(u,q+120,8)==r['pool'],'RX pool not owned')

    def external(self,name,v):
        h,u,r = self.host,self.u,self.active
        if self.mcu and self.mcu.external(name,v):return True
        a,b,c,d,e,f,k=v
        if name=='platform_get_irq' and self.platform:
            need(a==PLATFORM and b==9+len(self.irq_sources),'Bad platform IRQ lookup')
            self.irq_sources.append(b); answer=70+b-9
        elif name=='__kmalloc_cache_noprof':
            need(a==h.cache128 and c==128 and not r and h.lock==[MT+26992] and len(self.objects)<8,
                 'Unexpected dynamic queue allocation')
            answer=h.alloc(c);self.objects.append(answer)
        elif name=='__kvmalloc_node_noprof' and r:
            need(not r['entry'] and a==r['n']*40,'Unaccounted host-only entries')
            answer=r['entry']=h.alloc(a)
        elif name=='dma_alloc_attrs' and self.platform:
            i=len(self.mem.allocs)
            need((a,b,c,e)==(DMA_DEV,256,P+72+64*i,0),'Wrong platform mailbox allocation')
            answer,dma=self.mem.coherent(b,'mailbox',hc.BUF+i*PAGE)
            put(u,c,dma,8)
        elif name=='dma_alloc_attrs' and r:
            need((a,b,e)==(DMA_DEV,r['n']*r['stride'],0) and r['entry'] and not r['desc'] and
                 rd(u,LIFE+2248)==r['count'],'Unowned descriptor allocation')
            if r['event']: need(c==LIFE+304,'Event descriptor was double allocated')
            else: need(l.STACK<=c<hc.SPTOP,'Bad ordinary allocation out parameter')
            answer,dma=self.mem.coherent(b,r['name'])
            r.update(desc=answer,dma=dma);put(u,c,dma,8)
        elif name=='page_pool_create':
            need(r and r['idx'] is not None and rd(u,a+16,8)==DMA_DEV and
                 rd(u,a+24,8)==MT+0x960+r['idx']*496 and rd(u,a+36)==PAGE,'Invalid streaming page pool')
            answer=h.alloc(256);r['pool']=answer
            put(u,answer+32,rd(u,a+32))
            self.pools[answer]=dict(r=r,used=0,va=0,dma=0)
        elif name=='page_pool_alloc_frag':
            pp=self.pools[a]; row=pp['r']; index=pp['used']
            need(c==row['buf'] and 0<c<=PAGE and index<row['n']-1,'Unexpected buffer size or RX overflow')
            if self.starve==(row['name'],index):
                self.refused+=1;answer=0
            else:
                if not pp['va']: pp['va'],pp['dma']=self.mem.stream(row['n'])
                va,dma=pp['va']+index*PAGE,pp['dma']+index*PAGE
                # This allocator provides a distinct page at offset 0 for each fragment.
                answer=meta(va);put(u,b,0);put(u,answer+32,dma,8);pp['used']+=1
        elif name in ('regmap_read','regmap_write') and 0x30d000<=b<0x30e000:
            need(a==l.REGMAP,'Wrong NPU queue register map')
            addr=0x1e900000+b
            if name=='regmap_write':
                value=c;self.values[b]=c
                if self.peer:self.peer.h.put32(addr,c)
            else:
                value=self.peer.h.get32(addr) if self.peer else self.values.get(b,0)
                put(u,c,value)
            self.regs.append((name,b,value));answer=0
        elif name=='alloc_netdev_dummy':
            need(a==8 and len(self.netdevs)<2,'Unexpected NAPI device')
            answer=h.alloc(8192);self.netdevs.append(answer)
        elif name=='snprintf' and self.netdevs and a==self.netdevs[0]+0x110:
            need(b==16 and d==WIPHY+0x800 and bytes(u.mem_read(c,3))==b'%s\0','Unexpected NAPI name format')
            label=b'phy0';u.mem_write(a,label+b'\0');answer=len(label)
        elif name=='__tasklet_schedule':
            need(a==MT+0x3408 and self.counts[name]==0,'Unexpected or repeated radio tasklet')
            # Leave the scheduled tasklet pending; no hardware IRQ is delivered.
            answer=0
        elif name=='__init_swait_queue_head':
            answer=0
        elif name=='netif_napi_add_weight_locked':
            need(a in self.netdevs and b not in self.napis and d==64,'Duplicate or incorrect NAPI addition')
            self.napis[b]=[a,h.where(c),False];put(u,b+48,a,8);answer=0
        elif name=='napi_enable':
            need(a in self.napis and not self.napis[a][2],'Enabling unowned NAPI')
            self.napis[a][2]=True;answer=0
        elif name=='devm_kasprintf':
            need(a==EP and d in (0,1),'Unexpected NPU IRQ name')
            answer=h.alloc(32);u.mem_write(answer,('mt76-npu.'+str(d)).encode()+b'\0');self.names[d]=answer
        elif name=='devm_request_threaded_irq' and b in (70,71):
            i=b-70
            need((a,c,d,e,f,k)==(EP,h.sym['mt76_npu_irq_handler'][0],0,0x280000,self.names[i],RX+(19+i)*128),
                 'Wrong NPU RX IRQ')
            self.irqs.append(b);answer=0
        else:return False
        self.counts[name]+=1
        u.reg_write(l.A[0],answer);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
