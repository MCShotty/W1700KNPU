"""Verify the Ghidra dossier against the final linked ELF and separately captured native access counts."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
def get(p):return json.loads(p.read_bytes())
def digest(s):return sha256(s.encode()).hexdigest()


def run(path):
    e,=[r for r in get(path)['records'] if r['operation']=='analyze_function']
    v=e['normalized_result'];p=v['procedure'];b=get(HERE/'PAIR.json')['build'];boot=get(HERE/'BOOT.json')
    check=b['symbols']['aux'];asm=v['assembly'];ops=[s for s in asm if '-0x5fc, s2' in s]
    if not (e['subject']['identity']['sha256']==b['elf'] and e['provider']['id']=='ghidra' and p['name']=='w18_aux_init' and
            p['body']['total_bytes']==check['bytes'] and int(p['address'],16)==check['pc'] and
            [s.split(': ')[1].split()[0] for s in ops]==['lw','sw']*3 and
            all(['aux',op,'0x1fb50a04',4,3] in boot['bus'] for op in ('r','w'))):
        raise ValueError('Unbound dossier or volatile-access sequence')
    return dict(elf=b['elf'],provider=e['provider'],procedure=p['name'],pc=p['address'],bytes=p['body']['total_bytes'],
                evidence=e['evidence_id'],assembly=digest('\n'.join(asm)),pseudocode=digest(v['pseudocode']),
                io_instructions=ops,scope='Static selected experimental ELF. Three distinct reads and writes were separately observed in reset emulation, not on hardware.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('bundle',type=Path);p.add_argument('--write',action='store_true');a=p.parse_args()
    r=run(a.bundle);s=json.dumps(r,sort_keys=True,indent=2)+'\n';out=HERE/'GHIDRA.json'
    if a.write:out.write_text(s)
    elif out.read_bytes()!=s.encode():raise ValueError('Different linked static review')
    print(r['procedure'],r['bytes'],'bytes; six RMW load/store instructions')
