"""Match Ghidra's view of the two authentic links and the actual RX routine to the final ELF/reset observations."""
import argparse
import json
from pathlib import Path
from startup_pair import HERE,need,digest,sha,get


def run(path):
    pair=get(HERE/'PAIR.json')['build'];b=get(HERE/'BOOT.json')['views']['startup'];bundle=get(path)
    rec={r['normalized_result']['procedure']['name']:r for r in bundle['records'] if r['operation']=='analyze_function'
         and r['subject']['identity']['sha256']==pair['elf']}
    want=('w19_b928','w19_baae','w19_rx_setup_9fc8');need(set(rec)==set(want),'Missing or extra analyzed role');out={}
    for f in want:
        r=rec[f];z=r['normalized_result'];p=z['procedure'];sym=pair['symbols'][f]
        need(r['subject']['identity']['sha256']==pair['elf'] and r['provider']['id']=='ghidra' and int(p['address'],16)==sym['pc'] and
             p['body']['total_bytes']==sym['bytes'],'Unbound Ghidra function')
        tag={'w19_b928':'anchors','w19_baae':'strided','w19_rx_setup_9fc8':'rx'}[f]
        call,=[c for c in b['source_calls'] if c['role']==tag];need(call['pc']==sym['pc'],'Reset entered another function')
        row=dict(pc=sym['pc'],bytes=sym['bytes'],dossier=r['evidence_id'],assembly=digest('\n'.join(z['assembly']).encode()),
                 pseudocode=digest(z['pseudocode'].encode()))
        if tag!='rx':
            hit,=[g for g in b['getters'] if g['owner']==tag];site=hit['ra']-4
            need(f'{site:#x}: jal ra, 0x84005200' in z['assembly'] and hit['decisions'][-1]['caller_arg']==site+4,'Missing genuine JAL/link')
            row.update(getter_jal=site,checked_return=site+4)
        out[f]=row
    return dict(elf=pair['elf'],boot=sha(HERE/'BOOT.json'),procedures=out,scope='Static linked code; independent guarded reset trace; no device')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('bundle',type=Path);p.add_argument('--write',action='store_true');a=p.parse_args()
    r=run(a.bundle);s=json.dumps(r,sort_keys=True,indent=2)+'\n';dest=HERE/'GHIDRA.json'
    if a.write:dest.write_text(s)
    else:need(dest.read_bytes()==s.encode(),'Different bound static review')
    print('Both original JAL link PCs and final 416-byte RX source function matched')
