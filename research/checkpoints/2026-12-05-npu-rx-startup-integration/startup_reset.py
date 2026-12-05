"""Observe both raw loader views on fresh eight-hart machines. A different allocator route is a failure even if the final bytes match."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

from startup_pair import HERE,LEAVES,ROOT,COLD,OLD,BASE,need,get,sha,digest
OBSERVER=COLD/'workers/09-cold-observer';sys.path.insert(0,str(OBSERVER))
import cold_observer as co
from elftools.elf.elffile import ELFFile
MARK='RX_START_RESULT '
SCOPE='loaded-rv32-reset-observation/no-manual-release'
DRAFT_CACHE=Path('/run/user')/str(os.getuid())/'w1700k-rx-integrated-20'
FINAL_CACHE=DRAFT_CACHE.with_name('w1700k-rx-integrated-20-final')
GET=0x84005200;POP=0x84004c16
SIX=dict(fill='w19_memfill',anchors='w19_b928',strided='w19_baae',ids='w19_id_ring_init',
         lookup='w19_ring_lookup',rx='w19_rx_setup_9fc8')
EXPECTED=['fill','anchors','strided','lookup','lookup','ids','rx']
class RouteObserved(Exception):pass


def paths(parent):
    m=get(parent.i['RAW']/'manifest.json');found={};want=('npu_emulation_allocator_startup_dispatch',
            'npu_emulation_startup_allocate','npu_emulation_callback_allocate','npu_emulation_rx_stats2','npu_emulation_rx_stats0')
    for k in ('allocator','base','rx-stats'):
        entry=m['components'][k];f=parent.i['RAW']/Path(entry['path']).relative_to(parent.i['LOGICAL'])
        need(sha(f)==entry['sha256'],'Changed selected component: '+k)
        with f.open('rb') as fd:
            e=ELFFile(fd);t=e.get_section_by_name('.symtab')
            for name in want:
                for sym in t.get_symbol_by_name(name) or []:
                    if isinstance(sym['st_shndx'],int):
                        need(name not in found,'Ambiguous selected function');found[name]=sym['st_value']
    need(set(found)==set(want),'Missing selected allocator/stat route');return found,m


def checked_views(mode):
    pair=get(HERE/('DRAFT_PAIR.json' if mode=='draft' else 'PAIR.json'))
    cache=DRAFT_CACHE if mode=='draft' else FINAL_CACHE
    rows=pair['loader']['rows'];old=get(LEAVES/'PAIR.json')['loader']['rows']['candidate'];out={}
    for n,r in [('selected',rows['parent']),('prior',old),('startup',rows['candidate'])]:
        code,data=[(cache/n/k).read_bytes() for k in ('CODE','DATA')]
        need((digest(code),digest(data))==(r['copied'],r['runtime_data']),'Not the actual checked loader view: '+n)
        out[n]=SimpleNamespace(code=code,data=data)
    return pair,out


def run_view(mode,name,boot,rb,prior,parent,peer,pair,views,syms,manifest,expected,*,nominal_only=False):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import riscv_const as rv
    import test_native_wifi_boot as wifi
    v=views[name];plan=v.data[0x6300:0x6330];ident=v.data[0x63a0:0x63a8];request,size=struct.unpack('<II',plan[40:48])
    need(size==256 and any(ident) and v.data[0x6380:0x6394]==bytes(20),'Unprovisioned candidate')
    h,hostfiles=rb.observers(ROOT,parent,prior,request);cpu=h.cpu;loc=get(LEAVES/'PAIR.json')['build']['symbols']
    pcs={k:(OLD[f] if name=='prior' else pair['build']['symbols'][f]['pc']) for k,f in SIX.items()}
    sites=boot.gate_sites(manifest,views['selected'].code,v.code,BASE,lambda *args:None)
    pre=co.initial_copy(cpu,parent.image,v);X=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
    reg=lambda i:cpu.reg_read(X[i])
    cut={};table=loc['tables']['pc'];reference={};active=False;focus=None;gst=None;pop_open=False;halt=RouteObserved()
    calls=[];gets=[];decisions=[];credits=[];ids=[];buses=[];stats=[];gate=[];waits={};installed=set()
    base_ids=None;base_rx=None;id_count=clear_count=0
    def finish():
        at=h.run(cpu.reg_read(rv.UC_RISCV_REG_PC),[table]);cut['stop']=at
        need(at==cpu.reg_read(rv.UC_RISCV_REG_PC)==table and h.l2_writes*4==wifi.L2_BYTES and
             bytes(cpu.mem_read(wifi.L2,wifi.L2_BYTES))==bytes(wifi.L2_BYTES),'Actual clear window changed')
        h.l2_clear_active=False;g,w=h.raw_cold_ring_gate
        need(g==0x84047000 and h.run(at,[g])==g,'Coordinator did not reach the selected gate')
        footprint=wifi.footprints(h);reference.update(footprint)
        def rings():return [h.get32(0x1ec0d000+x) for x in (0xa0,0xa4,0xb0,0xb4,0x180,0x190)]
        values=rings()
        need(h.run(g,[w])==w and h.get32(prior.STATE+20)==1 and not h.get32(prior.STATE+52) and
             not h.get32(parent.image.SRAM+0x4708) and not h.get32(parent.image.SRAM+0x472c) and
             cpu.reg_read(rv.UC_RISCV_REG_MSTATUS)&8 and rings()==values,'Changed parked gate')
        cut['resume']=at;h.contexts[0]=cpu.context_save()
        return dict(footprint,host_ring_fixture_used=False,startup_ring_registers=values)
    h.finish_coordinator=finish
    def retpoint(add,target,sp,action):
        waits.setdefault(target,[]).append((sp,action))
        if target in installed:return
        installed.add(target)
        def returned(u,pc,n,_):
            if not active or h.hart!=0:return
            pending=waits[pc]
            while pending and pending[-1][0]==reg(2):
                _,fn=pending.pop();fn()
        add(UC_HOOK_CODE,returned,begin=target,end=target)
    def make(add,label):
        def at(u,pc,n,_):
            nonlocal active,focus,gst,pop_open
            if h.hart!=0:return
            if label=='public':active=True
            if not active:return
            if label in ('public','gate_call','gate','after_gate'):
                gate.append(dict(label=label,pc=pc,ra=reg(1),sp=reg(2)))
                if label=='gate':active=False
                return
            if label in SIX:
                need(focus is None,'Nested startup role '+label+' inside '+str(focus));focus=label
                arity={'fill':3,'lookup':3}.get(label,0);row=dict(role=label,pc=pc,ra=reg(1),sp=reg(2),args=[reg(10+j) for j in range(arity)])
                calls.append(row)
                def finish_call():
                    nonlocal focus
                    need(focus==label,'Unexpected return order: '+label);row['returned']=reg(10);focus=None
                retpoint(add,row['ra'],row['sp'],finish_call)
            elif label=='getter':
                need(gst is None,'Nested getter');row=dict(id=reg(10),ra=reg(1),sp=reg(2),owner=focus,decisions=[])
                gets.append(row);gst=row
                def finish_get():
                    nonlocal gst,base_ids,base_rx
                    row['returned']=reg(10)
                    if focus=='rx' and row['id']==0x182:base_rx=reg(10)
                    if focus=='ids' and row['id']==0x106:base_ids=reg(10)
                    gst=None
                retpoint(add,row['ra'],row['sp'],finish_get)
            elif label in ('dispatch','checked','callback','fallback'):
                if gst is not None:
                    event=dict(route=label,pc=pc,a0=reg(10))
                    if label in ('checked','callback'):event['caller_arg']=reg(11)
                    gst['decisions'].append(event)
                    if mode=='draft' and gst['owner']=='anchors' and gst['id']==1 and label in ('checked','fallback','callback'):
                        decisions.append(dict(id=gst['id'],ra=gst['ra'],actual_route=label,pc=pc));raise halt
            elif label in ('stats0','stats2','mode'):
                stats.append(dict(label=label,pc=pc,ra=reg(1),a0=reg(10)))
            elif label=='pop' and focus=='rx':
                need(not pop_open,'Nested ID pop');pop_open=True
                def finish_pop():
                    nonlocal pop_open
                    need(pop_open,'Unexpected allocator return');pop_open=False
                    idx=len(ids);ids.append(reg(10));credits.append(['id',idx,reg(10)])
                retpoint(add,reg(1),reg(2),finish_pop)
        return at
    def memory(u,op,address,n,value,_):
        nonlocal id_count,clear_count
        if not active or h.hart!=0 or focus is None:return
        val=value&((1<<(n*8))-1)
        if focus=='fill' and wifi.L2<=address<wifi.L2+wifi.L2_BYTES:
            need(n==4 and address==wifi.L2+clear_count*4 and val==0,'Source clear order differs');clear_count+=1
        elif focus=='ids' and base_ids is not None and base_ids<=address<base_ids+0x4000:
            need(n==2 and address==base_ids+2*id_count and val==id_count,'ID constructor order differs');id_count+=1
        elif focus=='rx' and base_rx is not None and base_rx<=address<base_rx+0x10000:
            idx,field=divmod(address-base_rx,32)
            need(idx==len(ids)-1 and n==4 and field in (4,8),'Unexpected RX descriptor access')
            if field==8:
                pool=h.get32(parent.image.SRAM+0x2ab8)
                need(val==(((pool+(ids[-1]<<11))&0x3fffffff)|0x80000000),'RX packet pointer differs')
            else:
                old=int.from_bytes(cpu.mem_read(address,4),'little')
                need(val==((old&0x7fff0000)|0x800),'RX metadata differs')
            credits.append(['pointer' if field==8 else 'metadata',idx,val])
        elif focus=='rx' and address in (parent.image.SRAM+0x46dc,parent.image.SRAM+0x46d4):
            if address==parent.image.SRAM+0x46d4:raise ValueError('Unexpected RX refusal on normal reset')
            need(n==4 and val==len(ids),'Unexpected posted-credit count')
            credits.append(['count',len(ids)-1,val])
        elif focus=='rx' and address in (0x1fb50908,0x1fb5090c,0x1fb50918,0x1fb5091c):
            buses.append([len(ids),address,n,val])
    labels={**pcs,'public':0x8400e330,'gate_call':0x8400e37a,'gate':0x84047000,'after_gate':0x8400e37e,
        'getter':GET,'pop':POP,'dispatch':syms['npu_emulation_allocator_startup_dispatch'],
        'checked':syms['npu_emulation_startup_allocate'],'callback':syms['npu_emulation_callback_allocate'],
        'fallback':0x84005204,'stats0':syms['npu_emulation_rx_stats0'],'stats2':syms['npu_emulation_rx_stats2'],'mode':0x8400a364}
    with boot.hooks(cpu) as add:
        for label,pc in labels.items():
            need(bytes(cpu.mem_read(pc,2))==v.code[pc-BASE:pc-BASE+2],'Observed PC not from publication')
            add(UC_HOOK_CODE,make(add,label),begin=pc,end=pc)
        for low,high in ((wifi.L2,wifi.L2+wifi.L2_BYTES-1),(parent.image.SRAM+0x46d4,parent.image.SRAM+0x46df),(0x1fb50908,0x1fb5091f)):
            add(UC_HOOK_MEM_WRITE,memory,begin=low,end=high)
        try:events,coordinator,hart3,samples=boot.native_boot(h,hostfiles,prior,peer,plan,ident,sites,h.rv.symbols['npu_barrier_poll'])
        except Exception as exc:
            chain=exc
            while chain is not None and chain is not halt:chain=chain.__cause__
            if mode=='draft' and chain is halt:
                need(len(decisions)==1,'Missing draft comparison')
                return dict(pre=pre,cut=decisions[0],getters=gets,calls=calls,gate=gate,source=name)
            raise
    if nominal_only:
        keys=('workers','setup','parked','version_before_discover')
        need(mode=='final' and rb.event_id(expected)==co.EVENT_PIN and events=={k:expected[k] for k in keys} and
             samples==[dict(parked=[1]*8,admission=0)]*2,'Different nominal reset/parking projection')
    else:
        need(mode!='draft' and events==expected and rb.event_id(events)==co.EVENT_PIN and samples==[dict(parked=[1]*8,admission=0)]*5,
             'Unexpected native reset or parking result')
    need([r['role'] for r in calls]==EXPECTED and all('returned' in r for r in calls) and focus is None and gst is None,
         'Incomplete startup call scope: '+str([(r['role'],r.get('returned')) for r in calls]))
    need(clear_count==65536 and id_count==8192 and ids==list(range(2048)) and len(credits)==2048*4 and
         [x[0] for x in credits]==['id','pointer','count','metadata']*2048,'Incomplete startup write chronology')
    need(buses==[[1024,0x1fb50908,4,1023],[1024,0x1fb5090c,4,0],[2048,0x1fb50918,4,1023],[2048,0x1fb5091c,4,0]],
         'RX ring index publication differs')
    need([k['label'] for k in gate]==['public','gate_call','gate'] and gate[-1]['ra']==0x8400e37e,'Unexpected gate return')
    h.check_hooks()
    return dict(pre=pre,owner=name,events=rb.event_id(events),source_calls=calls,getters=gets,stats=stats,gate=gate,footprint=reference,
                clear_words=clear_count,ids_constructed=id_count,pops=len(ids),popped_ids_sha256=digest(struct.pack('<2048I',*ids)),
                descriptor_event_count=len(credits),descriptor_events_sha256=digest(json.dumps(credits,separators=(',',':')).encode()),
                publication=buses,closed_samples=samples,post_clear=cut,coordinator=coordinator,
                observer_writes=False,physical=False)


def inner(mode):
    rt=co.project_runtime(ROOT);boot=rt.stage_boot_module(ROOT);boot.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    ip=co.scoped(rb,ROOT,boot.INGRESS,'ingress_inputs');prior=co.scoped(rb,ROOT,boot.DELIVERY,'boot_candidate');parent=ip.parent
    peer=prior.raw.composition;_,_,expected=rb.read_reference(ROOT,parent);s,m=paths(parent);pair,v=checked_views(mode)
    result={k:run_view(mode,k,boot,rb,prior,parent,peer,pair,v,s,m,expected) for k in ('prior','startup')}
    a,b=result['prior'],result['startup']
    if mode=='draft':
        need(a['cut']['ra']==0x8400b932 and a['cut']['actual_route']=='checked' and
             b['cut']['ra']!=a['cut']['ra'] and b['cut']['actual_route']=='fallback','Draft did not distinguish actual allocator class')
    else:
        for k in ('events','footprint','clear_words','ids_constructed','pops','popped_ids_sha256','descriptor_event_count',
                  'descriptor_events_sha256','publication','closed_samples','coordinator'):
            need(a[k]==b[k],'Natural reset differed in '+k)
        def normalize(rows):
            return [(r['owner'],r['id'],[v['route'] for v in r['decisions']],r['returned']) for r in rows]
        need(normalize(a['getters'])==normalize(b['getters']),'Selected getter route or result changed')
        for r in b['getters']:
            if r['owner'] in ('anchors','strided'):
                need(r['ra']=={'anchors':0x8400b932,'strided':0x8400bab8}[r['owner']] and
                     [e['route'] for e in r['decisions']]==['dispatch','checked'] and r['decisions'][-1]['caller_arg']==r['ra'],
                     'Did not retain the original validated allocator callsite')
    return dict(schema='w20-reset-'+mode,scope=SCOPE,mode=mode,views=result,physical=False,production_selected=False)


def main(mode='final',script=Path(__file__)):
    p=argparse.ArgumentParser();p.add_argument('--inner',action='store_true');p.add_argument('--root',type=Path,default=ROOT)
    p.add_argument('--write',action='store_true');args=p.parse_args();need(args.root.resolve()==ROOT,'Wrong checkout')
    if args.inner:print(MARK+json.dumps(inner(mode),sort_keys=True),flush=True);return
    rt=co.project_runtime(ROOT);result=rt.sandbox_run(ROOT,script,label='rx-start-'+mode,marker=MARK,schema='w20-reset-'+mode,scope=SCOPE,
        extra_paths=tuple(p.relative_to(ROOT) for p in (HERE,LEAVES,COLD,OBSERVER)))
    out=HERE/('DRAFT_BOOT.json' if mode=='draft' else 'BOOT.json');text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if args.write:out.write_text(text)
    else:need(out.read_bytes()==text.encode(),'Different startup reset result')
    print(mode,'selected allocation decisions checked on two fresh reset owners')


if __name__=='__main__':main()
