"""Classify exact request/reply bytes; derive the envelope's mailbox function from the actual replay code."""
import argparse
import ast
from collections import Counter
from hashlib import sha256
import inspect
import json
from pathlib import Path
import struct
import sys
import textwrap
from capture_gate import HERE,STAGE,owner,need,get,sha

sys.path.insert(0,str(HERE/'workers/08-barrier-wire'))
import barrier_wire_verify as v


def transport():
    from test_provider_plan_native import ProviderRequest
    peer=owner.c._dma.Peer
    tree=ast.parse(textwrap.dedent(inspect.getsource(peer.wire)))
    call,=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='message']
    arg,=[k.value for k in call.keywords if k.arg=='flags']
    need(isinstance(arg,ast.Constant) and type(arg.value) is int and arg.value==1,'Unrecognized incoming flags')
    need(owner.c.g.j.Joint.message is ProviderRequest.message and
         'self.put32(MBOX + 0x3c, flags)' in inspect.getsource(ProviderRequest.message),'Different selected mailbox binding')
    source=HERE.parents[2]/'tests/npu/admission-platform-emulation.c'
    need('function = flags >> 11 & 15;' in source.read_text(),'Different mailbox function selector')
    return (arg.value>>11)&15, dict(input_flags=arg.value,peer=sha(Path(inspect.getfile(peer))),receiver=sha(Path(inspect.getfile(ProviderRequest))),
                                     selector=sha(source),function_source='request flags supplied to the measured peer, not returned flags')


def run():
    wire=owner.BASE/'proof/trial-01/wire.json';original=wire.read_bytes()
    need(sha256(original).hexdigest()==v.WIRE339,'Unidentified transcript bytes')
    old,digest=v.read_json(STAGE.with_name('2026-12-04-rx-staging-ingress')/'OWNER.json')
    pr,_=v.read_json(STAGE.with_name('2026-12-04-primary-rx-workers')/'PRIMARY_OWNER.json')
    anchors=v.receipt_anchors(old,pr,digest);fn,flags=transport();items=[];kinds=Counter();ops=Counter()
    raw=json.loads(original)
    for i,row in enumerate(raw,1):
        need(len(row)==4 and i==row[0],'Different wire serial/shape')
        serial,req,out_flags,rep=row
        reqbytes,reply=bytes.fromhex(req),bytes.fromhex(rep);a=struct.unpack('<'+'I'*(len(reqbytes)//4),reqbytes)
        b=struct.unpack('<'+'I'*(len(reply)//4),reply)
        if len(a)==3:
            need(a[0] in (16,17) and a==b,'Different native bootstrap envelope')
            key='native-bootstrap'
        elif (len(a),a[0],a[1],a[2])==(20,63,0,0x3243514e):
            need(len(b)==20 and b[2]==0x3252514e,'Different control-v2 response')
            key='control-v2';ops[v.OPS[a[5]]]+=1
        elif (len(a),a[0],a[1],a[2])==(20,63,1,0x3253434e):
            need(len(b)==20 and b[:2]==a[:2] and b[2]==0x3252434e,'Different cold setup reply tag')
            key='cold-setup'
        elif (len(a),a[0],a[1],a[2])==(64,63,2,0x3151524e):
            need(len(b)==64 and b[2]==0x3152524e,'Different RRO response envelope')
            key='rro'
        else:raise ValueError(f'Unrecognized wire class at {serial}')
        kinds[key]+=1
        items.append(dict(serial=serial,request=req,reply=rep,flags=out_flags,function=fn))
    scan=v.scan_full(raw,anchors);normalized=v.scan_full(items,anchors)
    need(sum(kinds.values())==339 and len(scan['control_pairs'])==kinds['control-v2'] and
         {k:t for k,t in scan.items() if k!='scope'}=={k:t for k,t in normalized.items() if k!='scope'} and
         not scan['unresolved_rows'] and scan['mailbox']['function_counts']=={fn:339},'Missing or inconsistent control observation')
    return dict(wire_sha256=sha(wire),owner_digest=digest,transport=flags,coverage=dict(kinds),control_operations=dict(ops),
                control_pairs=scan['control_pairs'],linked_bind=scan['ncs2_identity_correlated_to_observed_v2_bind'],
                classes=scan['class_counts'],unmodeled_non_control_rows=len(scan['unmodeled_non_control_rows']),
                bootstrap_headers=scan['bootstrap_header_counts'],outgoing_flags=scan['mailbox']['outgoing_reply_flags_counts'],
                safe_reclaim_or_restart_advertised=False,physical=False,
                limit='All envelope types recognized. Uninterpreted non-control payloads are not proofs of their individual semantics.')


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args();d=run()
    s=json.dumps(d,sort_keys=True,indent=2)+'\n';p=HERE/'WIRE.json'
    if a.write:p.write_text(s)
    else:need(s.encode()==p.read_bytes(),'Wire classification differs')
    print(d['coverage'],d['control_operations'])
