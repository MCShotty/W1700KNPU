"""Compose only already-compared startup sources. Original native helper bodies and the selected gate are not patched."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
LEAVES=HERE.with_name('2026-12-05-cold-init-leaves');W19=HERE.with_name('2026-12-05-npu-startup-workers')
sys.path.insert(0,str(LEAVES));import leaf_pair as previous
from leaf_machine import ROOT,COLD,BASE,need,get,sha,digest
cold=previous.cold
FW=ROOT/'firmware/npu/rx-startup'
CACHE=Path('/run/user')/str(os.getuid())/'w1700k-rx-integrated-20-final'
PREFIX,LEAF,RX,LIMIT=0x84055600,0x84055800,0x84055b00,0x84056000
UNITS={'id_ring':'01-id-ring','rx_setup':'02-rx-setup','ring_lookup':'03-ring-lookup','bootstrap_anchors':'06-bootstrap-anchors','memfill':'08-memory-fill'}
OLD={'w19_id_ring_init':0x8400a3bc,'w19_rx_setup_9fc8':0x84009fc8,'w19_ring_lookup':0x8400fab2,
     'w19_b928':0x8400b928,'w19_baae':0x8400baae,'w19_memfill':0x840103aa}
LENS={'.cold_prefix':(PREFIX,194),'.cold_leaf':(LEAF,536)}
ANCHORS={'.checked_base':('w19_b928',0x8400b928,38,0x8400b932),'.checked_slots':('w19_baae',0x8400baae,40,0x8400bab8)}
COUNTS={'w19_ring_lookup':2,**{n:1 for n in OLD if n!='w19_ring_lookup'}}


def sources():
    expected=get(W19/'WORKERS.json')['workers'];out={}
    for n,role in UNITS.items():
        d=W19/'workers'/role;h,=d.glob('*.h');c=d/'routine.c';inp=expected[role]['integrated']
        need((sha(c),sha(h))==(inp[c.name],inp[h.name]),'Changed qualified proposal '+role)
        a=c.read_bytes().replace(('#include "'+h.name+'"').encode(),('#include "'+n+'.h"').encode(),1)
        need((FW/(n+'.c')).read_bytes()==a and (FW/(n+'.h')).read_bytes()==h.read_bytes(),'Canonical source differs from '+role)
        out[n]=dict(implementation=sha(FW/(n+'.c')),header=sha(FW/(n+'.h')),proposal=sha(c))
    need(sha(FW/'w19.h')==sha(W19/'w19.h') and get(W19/'PRIMITIVES.json')['fill']['stats']=={'functional':1043,'exact_order_and_width':1043},
         'Missing order-qualified fill or changed IO ABI')
    return out


def sandbox(td,command):
    libs=('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives')
    args=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
          *[x for p in libs for x in ('--ro-bind',p,p)],'--ro-bind',ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin','/linker',
          '--ro-bind',FW,'/rx','--ro-bind',HERE/'draft.ld','/draft.ld','--ro-bind',ROOT/'firmware/npu/cold-prefix','/prefix','--ro-bind',ROOT/'firmware/npu/cold-init','/leaves',
          '--bind',td,'/objects','--chdir','/objects','/usr/bin/env','-i','PATH=/usr/bin:/bin','LC_ALL=C','HOME=/tmp',*command]
    subprocess.run(args,check=True,timeout=100)


def compile_once(td,draft=False):
    td.mkdir()
    flags=['--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror','-ffixed-x8','-DW17_FIXED_S0',
           '-ffreestanding','-fomit-frame-pointer','-fno-builtin','-fno-stack-protector','-fno-pic','-fno-jump-tables',
           '-mno-relax','-msmall-data-limit=0']
    src=['/prefix/prefix.c','/prefix/enter.S',*['/leaves/'+x+'_init.c' for x in ('l2','tables','aux')],
         *[('/rx/checked_anchors.S' if n=='bootstrap_anchors' and not draft else '/rx/'+n+'.c') for n in UNITS]]
    objs=[]
    for name in src:
        o=Path(name).stem+'.o';objs.append(o)
        sandbox(td,['clang',*flags,'-c',name,'-o',o])
    sandbox(td,['clang',*flags,'-nostdlib','--ld-path=/linker/ld.lld','-Wl,--no-relax,--build-id=none',
                '-Wl,-T,'+('/draft.ld' if draft else '/rx/startup.ld'),*objs,'-o','startup.elf'])
    f=td/'startup.elf'
    with f.open('rb') as fd:
        e=ELFFile(fd);t=e.get_section_by_name('.symtab')
        secs={s.name:s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']}
        need(set(secs)==({*LENS,'.rx_startup'} if draft else {*LENS,*ANCHORS,'.rx_startup'}) and (e['e_machine'],e.elfclass,e.little_endian,e['e_entry'])==('EM_RISCV',32,True,PREFIX)
             and all(s['sh_type']=='SHT_PROGBITS' and s['sh_flags']==6 for s in secs.values()),'Unexpected ELF layout')
        for k,(lo,n) in LENS.items():need((secs[k]['sh_addr'],secs[k]['sh_size'])==(lo,n),'Inherited section moved')
        if not draft:
            for k,(_,lo,n,_) in ANCHORS.items():need((secs[k]['sh_addr'],secs[k]['sh_size'])==(lo,n),'Checked anchor moved')
        new=secs['.rx_startup'];need(new['sh_addr']==RX and 0<new['sh_size']<=LIMIT-RX,'New startup section range')
        syms={}
        for name in OLD:
            r,=t.get_symbol_by_name(name);lo,n=r['st_value'],r['st_size']
            in_body=r['st_shndx']==e.get_section_index('.rx_startup') and RX<=lo<lo+n<=RX+new['sh_size']
            in_anchor=not draft and any(s==name and (lo,n)==(a,l) and r['st_shndx']==e.get_section_index(k) for k,(s,a,l,_) in ANCHORS.items())
            need(r['st_info']['type']=='STT_FUNC' and (in_body or in_anchor),'Wrong linked role '+name)
            syms[name]=dict(pc=lo,bytes=n)
        return {k:s.data() for k,s in secs.items()},syms,sha(f)


def parcels(data,low):
    off=0
    while off<len(data):
        half=int.from_bytes(data[off:off+2],'little');n=4 if half&3==3 else 2
        need(half&0x1f!=0x1f and off+n<=len(data),'Unknown or truncated instruction parcel')
        yield low+off,n,int.from_bytes(data[off:off+n],'little')
        off+=n


def call_pairs(data,low):
    prior=None;decoded=[]
    for pc,n,w in parcels(data,low):
        if prior and n==4 and w&0x707f==0x67 and prior[1]==4 and prior[2]&127==0x17:
            at,_,u=prior;r=u>>7&31;link=w>>7&31
            if r and w>>15&31==r and link in (0,1):
                target=(at+(u&0xfffff000)+(((w>>20)^0x800)-0x800))&0xfffffffe
                decoded.append(dict(auipc=at,jalr=pc,base_register=r,link_register=link,target=target))
        prior=pc,n,w
    return decoded


def audit(parent,child,pdata,cdata,secs,syms,manifest,draft=False):
    offset=lambda a:a-BASE
    v=secs['.rx_startup'];lo=offset(RX);end=lo+len(v);d=cold.image.DESCRIPTOR_OFFSET
    need(len(parent)==len(child) and len(pdata)==len(cdata) and parent[lo:end]==bytes(len(v)) and child[lo:end]==v and v,
         'Bad startup body or parent reservation')
    need(all(not cold.image.overlaps((RX,BASE+end),(s['start'],s['end'])) for s in [*manifest['sections'],*manifest['memory_layout']['occupied']]),
         'Startup body intersects selected layout')
    if not draft:
        for section,(symbol,at,length,ret) in ANCHORS.items():
            seq=secs[section];i=at-BASE;call=ret-4-at
            need(seq==parent[i:i+length]==child[i:i+length] and syms[symbol]['pc']==at and
                 seq[call:call+4]==cold.image.jal(ret-4,0x84005200,1),'Native body or genuine checked call changed: '+symbol)
    allowed=[(lo,end)];rows=[];counts={n:0 for n in OLD}
    lookup={v:k for k,v in OLD.items()}
    for section,(start,nbytes) in LENS.items():
        frag=parent[offset(start):offset(start)+nbytes];new=child[offset(start):offset(start)+nbytes]
        need(new==secs[section],'Published code differs from linked '+section)
        x=call_pairs(frag,start);y=call_pairs(new,start)
        need(len(x)==len(y),'Call inventory changed')
        for a,b in zip(x,y,strict=True):
            need({k:v for k,v in a.items() if k!='target'}=={k:v for k,v in b.items() if k!='target'},'Call ABI changed')
            spec=lookup.get(a['target'])
            if spec is None:need(a==b,'Other known call changed');continue
            need(b['target']==syms[spec]['pc'],'Wrong target for '+spec)
            if a['target']!=b['target']:allowed.append((offset(a['auipc']),offset(a['jalr'])+4))
            else:need(spec in ('w19_b928','w19_baae') and not draft,'Unexpected stationary helper')
            counts[spec]+=1
            rows.append(dict(symbol=spec,section=section,old=a['target'],new=b['target'],auipc=a['auipc'],jalr=a['jalr'],link=a['link_register']))
    need(counts==COUNTS,'Missing real call instances')
    cursor=0
    for a,b in sorted(allowed):
        need(cursor<=a<b and parent[cursor:a]==child[cursor:a],'Changed CODE outside admitted ranges')
        cursor=b
    need(parent[cursor:]==child[cursor:] and cdata[:d+64]==pdata[:d+64] and cdata[d+96:]==pdata[d+96:] and
         cdata[d+64:d+96]==sha256(child).digest() and pdata[d+64:d+96]==sha256(parent).digest(),'Raw CODE/DATA or descriptor delta')
    return rows


def build(td,draft=False):
    source=sources();pre=td/'previous';pre.mkdir();stock,_,parent,pm=previous.build(pre)
    need(pm==get(LEAVES/'PAIR.json')['build'],'Stale experimental predecessor')
    secs,syms,elf=compile_once(td/'compile-a',draft)
    need((secs,syms,elf)==compile_once(td/'compile-b',draft),'Non-reproducible startup link')
    raw,old=parent;buffer=bytearray(raw)
    for sec,addr in [('.cold_prefix',PREFIX),('.cold_leaf',LEAF),('.rx_startup',RX)]:
        o=addr-BASE;buffer[o:o+len(secs[sec])]=secs[sec]
    code=bytes(buffer);d=cold.image.DESCRIPTOR_OFFSET;data=old[:d]+cold.image.descriptor(code,old[:d]);m=get(cold.parent.i['RAW']/'manifest.json')
    rows=audit(raw,code,old,data,secs,syms,m,draft);control=[]
    for tag,at in [('gate-call',0x8400e37a),('outside-body',RX+len(secs['.rx_startup'])),('original-allocator',0x84005200),
                   ('old-stats-route',0x8400a39a),('changed-bridge',PREFIX),('misdirect-first-call',rows[0]['jalr']),
                   ('anchor-getter-call',0x8400b92e),('anchor-return-site',0x8400bab8)]:
        altered=bytearray(code);altered[at-BASE]^=0x10;altered=bytes(altered)
        changed=old[:d]+cold.image.descriptor(altered,old[:d])
        try:audit(raw,altered,old,changed,secs,syms,m,draft)
        except ValueError:control.append(tag)
        else:raise ValueError('Unapproved re-hashed delta accepted: '+tag)
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:cold.parent.checker.selected_pair(code,data,'mt7996-native-cold-v3',lock,lock,pm['production_lock'])
    except ValueError as e:need(str(e)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Experiment passed production selection')
    return stock,parent,(code,data),dict(elf=elf,parent_elf=pm['elf'],parent_code=digest(raw),parent_data=digest(old),code=digest(code),raw_data=digest(data),
       production_lock=pm['production_lock'],source=source,linker=sha(HERE/'draft.ld' if draft else FW/'startup.ld'),io_header=sha(FW/'w19.h'),symbols=syms,
       anchor_source=None if draft else sha(FW/'checked_anchors.S'),anchor_c_reference_only=not draft,
       sections={s:dict(bytes=len(b),sha256=digest(b)) for s,b in secs.items()},calls=rows,redigested_refusals=control)


def published(td,draft=False):
    prod,old,new,m=build(td,draft);left=td/'left';right=td/'right';left.mkdir();right.mkdir()
    oldprod,oldview,p1=cold.parent.publication(left,prod,old)
    need(p1==get(LEAVES/'PAIR.json')['loader'],'Earlier loader publication differs')
    current,newview,p2=cold.parent.publication(right,prod,new)
    need(oldprod==current,'Different selected loader publication')
    wrong={};binary=cold.parent.BASE/'publication/gate-loader/test'
    for name,(c,d) in {'prior-code-new-data':(old[0],new[1]),'new-code-prior-data':(new[0],old[1])}.items():
        sub=td/name;sub.mkdir();a=sub/'CODE';b=sub/'DATA';a.write_bytes(c);b.write_bytes(d)
        p=subprocess.run([binary,a,b,sub,name,'-22'],text=True,capture_output=True,check=True,timeout=60,
                         env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1'))
        row=json.loads(p.stdout)
        need(row['result']==-22 and row['requests']==2 and not any(row[f] for f in ('copies','exposed','published','io_reads','io_writes','module_pins','random_calls'))
             and (sub/'CODE-copied.bin').read_bytes()==b'\xa5'*len(c) and (sub/'DATA-published.bin').read_bytes()==b'\xa5'*len(d),'Wrong-pair side effect')
        wrong[name]=row
    return (current,oldview,newview),dict(build=m,previous=sha(LEAVES/'PAIR.json'),loader=p2,wrong_parent=wrong,physical=False,production_selected=False)


def views(cache=CACHE,draft=False):
    pair=get(HERE/('DRAFT_PAIR.json' if draft else 'PAIR.json'));rows=pair['loader']['rows'];old=get(LEAVES/'PAIR.json')['loader']['rows']['candidate']
    expected={'selected':rows['parent'],'prior':old,'startup':rows['candidate']}
    all_views={n:tuple((cache/n/f).read_bytes() for f in ('CODE','DATA')) for n in expected}
    for n,(code,data) in all_views.items():
        r=expected[n];need((digest(code),digest(data))==(r['copied'],r['runtime_data']),'Wrong checked loader view: '+n)
    return all_views


def check_draft(receipt):
    # The original negative control predates the two stationary-anchor checks.
    m=dict(receipt['build'])
    need(m.pop('anchor_source') is None and m.pop('anchor_c_reference_only') is False,'Unexpected draft assembly')
    checks=m['redigested_refusals']
    need(checks[-2:]==['anchor-getter-call','anchor-return-site'],'Unexpected additional checks')
    m['redigested_refusals']=checks[:-2]
    need(dict(receipt,build=m)==get(HERE/'DRAFT_PAIR.json'),'Different rejected draft or loader result')


if __name__=='__main__':
    ap=argparse.ArgumentParser();mode=ap.add_mutually_exclusive_group()
    mode.add_argument('--write',action='store_true');mode.add_argument('--draft',action='store_true')
    ap.add_argument('--export',type=Path,metavar='NEW_DIRECTORY');a=ap.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as t:v,r=published(Path(t),a.draft)
    if a.draft:check_draft(r)
    else:
        out=HERE/'PAIR.json';txt=json.dumps(r,sort_keys=True,indent=2)+'\n'
        if a.write:out.write_text(txt)
        else:need(out.read_bytes()==txt.encode(),'Different integrated firmware pair')
    if a.export is not None:
        a.export.mkdir(mode=0o700,exist_ok=False)
        for n,t in zip(('selected','prior','startup'),v,strict=True):
            sub=a.export/n;sub.mkdir()
            for f,b in zip(('CODE','DATA'),t,strict=True):(sub/f).write_bytes(b)
        views(a.export,a.draft)
    print(r['build']['code'],r['build']['sections']['.rx_startup']['bytes'],'new linked bytes;',sum(v['old']!=v['new'] for v in r['build']['calls']),'changed calls')
