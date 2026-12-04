"""Qualify an unselected RV32 producer-ordering candidate against the selected firmware's actual RX stores."""
import argparse
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
from npu_image import jal
from rx_publication import CODE,HERE,PAIR,images,require,trial
from rx_copy import finish
from test_command_ring_order import HERD_SOURCE,HERD_COMMIT,MODEL

SITE,ISLAND=0x8400f5fe,0x8405402c
PREIMAGE=bytes.fromhex('a2471cc0');FENCE=bytes.fromhex('0f00f00f');NOP=bytes.fromhex('13000000')
def sha(b):return sha256(b).hexdigest()


def build(p):
    p.mkdir();source=HERE/'rx_publish_order.S';obj=p/'owner.o';elf=p/'owner.elf'
    subprocess.run(['riscv64-linux-gnu-as','-march=rv32imac','-mabi=ilp32','-o',obj,source],check=True)
    subprocess.run(['riscv64-linux-gnu-ld','-m','elf32lriscv','--no-relax','-Ttext='+hex(ISLAND),
        '--defsym=w1700k_after_rx_owner='+hex(SITE+4),'-e','w1700k_rx_publish_owner','-o',elf,obj],check=True)
    with elf.open('rb') as f:
        e=ELFFile(f);text=e.get_section_by_name('.text')
        require(e['e_entry']==text['sh_addr']==ISLAND and text['sh_flags']==6,'Wrong RX sidecar layout')
        blob=text.data()
    require(blob==PREIMAGE[:2]+FENCE+PREIMAGE[2:]+FENCE+jal(ISLAND+12,SITE+4),'Displaced instructions or return changed')
    return blob,sha(elf.read_bytes())


def litmus(p,order,mask,edge,fresh):
    code={'extra':None,'info':'sw x4,0(x1)','owner':'sw x4,0(x2)','index':'sw x4,0(x3)','fence':'fence rw,rw'}
    writes=['li x4,1']+[code[t] for t in order if code[t]]
    a,b=(2,1) if edge=='Meta' else (3,2)
    reads=[f'lw x4,0(x{a})','fence r,r',f'lw x5,0(x{b})']
    name=f'RxPublish{edge}M{mask}'+('New' if fresh else 'Stale')
    source='\n'.join(['RISCV '+name,'{','meta=0; owner=0; idx=0;',
          '0:x1=meta; 0:x2=owner; 0:x3=idx; 1:x1=meta; 1:x2=owner; 1:x3=idx;','}','P0 | P1 ;',
          *[a+' | '+b+' ;' for a,b in zip(writes,reads+['']*(len(writes)-len(reads)),strict=True)],
          'exists (1:x4=1 /\\ 1:x5='+str(int(fresh))+')',''])
    file=p/(name+'.litmus');file.write_text(source)
    r=subprocess.run(['herd7','-I',str(MODEL),'-model','riscv.cat',file],capture_output=True,text=True,timeout=30)
    match=re.search(r'^Observation '+name+r' (Never|Sometimes) (\d+) (\d+)$',r.stdout,re.M)
    require(not r.returncode and not r.stderr and match,'Unexpected herd result: '+r.stderr)
    require(match[1]==('Never' if not fresh and mask & (1 if edge=='Meta' else 2) else 'Sometimes'),'Unexpected weak-memory outcome')
    return dict(edge=edge,fresh=fresh,observation=match[1],positive=int(match[2]),negative=int(match[3]),source=sha(source.encode()))


def run():
    code,data,pins=images();manifest=json.loads((PAIR/'manifest.json').read_bytes())
    site=SITE-CODE;pad=ISLAND-CODE
    require(code[site:site+4]==PREIMAGE and code[pad:pad+16]==bytes(16) and
            any(r['component']=='order' and r['end']==ISLAND for r in manifest['sections']) and
            not any(r['start']<ISLAND+16 and r['end']>ISLAND for r in manifest['sections']) and
            not any(SITE<=r['site']<SITE+4 for r in manifest['hooks']),'Different selected layout or overlap')
    require(subprocess.check_output(['git','-C',HERD_SOURCE,'rev-parse','HEAD'],text=True).strip()==HERD_COMMIT
            and not subprocess.check_output(['git','-C',HERD_SOURCE,'status','--porcelain']) and
            subprocess.check_output(['herd7','-version'],text=True).strip()=='7.58, Rev: exported','Wrong herd/model')
    scenarios=[(g,h,e) for g in (0,1) for h in (37,511) for e in (False,True)]
    def replay(image):
        return [trial(image,data,g,h,False,False,partial(finish,early=e)) for g,h,e in scenarios]
    def normalized(row):
        return {k:v for k,v in row.items() if k not in ('publication','order')}|{'stores':[v[1:] for v in row['order']]}
    original=replay(code);base=['extra','info','owner','index']
    require(all(v['publication']==base for v in original),'Existing ordering instructions changed')
    rows=[]
    with tempfile.TemporaryDirectory() as folder:
        p=Path(folder);body,elf=build(p/'first');require((body,elf)==build(p/'again'),'Unstable sidecar')
        for mask in range(4):
            if not mask:image=code
            else:
                b=bytearray(body)
                for bit,off in ((1,2),(2,8)):
                    if not mask&bit:b[off:off+4]=NOP
                image=bytearray(code);image[site:site+4]=jal(SITE,ISLAND);image[pad:pad+16]=b;image=bytes(image)
            tested=replay(image) if mask else original
            trace=['extra','info']+(['fence'] if mask&1 else [])+['owner']+(['fence'] if mask&2 else [])+['index']
            require(all(v['publication']==trace for v in tested) and list(map(normalized,tested))==list(map(normalized,original)),
                    'Changed registers, packet, descriptor, copy order or ring result')
            if mask==3:
                for g,h,e in scenarios:
                    require(trial(image,data,g,h,True,e)==trial(code,data,g,h,True,e),'Changed congestion branch')
            rows.append(dict(mask=mask,image=sha(image),trace=trace,native=len(tested),matches_selected=True,
                litmus=[litmus(p,trace,mask,edge,fresh) for edge in ('Meta','Owner') for fresh in (False,True)]))
    return dict(selected=pins['selected'],site=SITE,sidecar=ISLAND,sidecar_bytes=len(body),elf=elf,
                source=sha((HERE/'rx_publish_order.S').read_bytes()),model_commit=HERD_COMMIT,cases=rows,
                memory_projection_only=True,congestion_comparisons=8,installed=False,cache_or_irq_visibility=False,drain_witness=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    s=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'RX_ORDER.json').write_text(s)
    else:print(s,end='')
