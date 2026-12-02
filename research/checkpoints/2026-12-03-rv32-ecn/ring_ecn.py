"""Run one complete vendor queue-processing call with a local, single-descriptor MMIO model."""
from collections import Counter
import hashlib
import json
import struct
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from carrier_ecn import CODE,SRAM,STACK,ENABLE,DEBUG,QID,THRESHOLD,MARK,Image,checksum,frame,need,word

REG=0x1ec12000
PORTS=(0x1fb55000,0x1fb57000)
PHYS=0x80080
DESC=PHYS|0x20000000
GUARD=b'\xa5'*16


def memory(img):
    for base in (REG,*PORTS,DESC&~4095):
        img.uc.mem_map(base,4096,UC_PROT_READ|UC_PROT_WRITE)


def one(img,ring,port,depth,raw,off,ip,ecn,disabled=False,queue=7):
    img.uc.mem_write(SRAM,img.data+bytes(65536-len(img.data)))
    img.control(3,queue);img.control(0 if disabled else 1,0)
    need(img.rd(QID)==queue and img.rd(ENABLE)==int(not disabled) and img.rd(DEBUG)==0 and img.rd(THRESHOLD)==100,
         'Control did not reach expected state before the queue call')
    for base in (REG,*PORTS):img.uc.mem_write(base,bytes(4096))
    img.put(REG+0x50+4*ring,0x101)
    img.put(REG+0x80+16*ring,PHYS)
    img.put(PORTS[port-1]+0x104,depth)
    desc=bytearray(32);struct.pack_into('<II',desc,0,len(raw),0x1234)
    struct.pack_into('<H',desc,18,(port<<5)|3)
    img.uc.mem_write(DESC-16,GUARD+desc+raw+GUARD)
    img.call(CODE+0x6c4a,{10:ring},(CODE+0x6efe,) if disabled else ())
    queue_writes=[(a,s,v) for a,s,v in img.writes if REG<=a<REG+4096]
    port_writes=[(a,s,v) for a,s,v in img.writes if any(base<=a<base+4096 for base in PORTS)]
    packet_writes=[(a,s,v) for a,s,v in img.writes if DESC+32<=a<DESC+32+len(raw)]
    other=[a for a,s,v in img.writes if not any(lo<=a and a+s<=hi for lo,hi in (
        (SRAM,SRAM+65536),(STACK,STACK+4096),(DESC,DESC+32+len(raw)),(REG,REG+4096),*((b,b+4096) for b in PORTS)))]
    mark=not disabled and depth>100
    expected=bytearray(raw)
    if mark:expected[off+1]|=3 if ip==4 else 0x30
    out=img.read(DESC+32,len(raw))
    need(not other and not img.logs and img.read(DESC-16,16)==GUARD and img.read(DESC+32+len(raw),16)==GUARD,
         'Operation escaped the modeled buffers')
    need(out==expected and (MARK in img.executed)==mark and
         packet_writes==([(DESC+32+off+1,1,expected[off+1])] if mark else []),'Unexpected queue data write')
    if disabled:
        need(img.end==CODE+0x6efe and not queue_writes and not port_writes and img.read(DESC,32)==desc,
             'Disabled queue performed work before its idle timer')
    else:
        need(img.end is None and (CODE+0x10a82) in img.executed and port_writes==[(PORTS[port-1]+0x100,4,0x1000000|queue)],
             'Wrong modeled queue-depth read')
        need(queue_writes==[(REG+0x104+32*ring,4,(len(raw)+32)<<16),(REG+0x108+32*ring,4,0xc0000000|ring),
                            (REG+0x100+32*ring,4,PHYS)],'Descriptor handoff differs')
    return out,dict(marked=mark,not_ect_to_ce=mark and ecn==0,ipv4_checksum_valid=checksum(out[off:off+20])==0 if ip==4 else None,
                    port_queries=len(port_writes),handoff_writes=len(queue_writes))


def matrix(img):
    memory(img)
    counts=Counter();chain=hashlib.sha256();controls=0
    for ring in (0,1):
        for port in (1,2):
            for ip in (4,6):
                for ecn in range(4):
                    for tags,ppp in [((),False),((0x8100,),False),((0x88a8,0x8100),True)]:
                        raw,off=frame(ip,46,ecn,tags,ppp)
                        for depth in (99,100,101):
                            out,r=one(img,ring,port,depth,raw,off,ip,ecn,queue=3 if ring else 7)
                            counts['calls']+=1;counts['marked']+=r['marked'];counts['not_ect_to_ce']+=r['not_ect_to_ce']
                            counts['ipv4_invalid_at_handoff']+=r['ipv4_checksum_valid'] is False
                            counts['port_queries']+=r['port_queries'];counts['handoff_writes']+=r['handoff_writes']
                            chain.update(struct.pack('<7I',ring,port,ip,ecn,len(tags),ppp,depth)+out)
                        one(img,ring,port,101,raw,off,ip,ecn,disabled=True)
                        controls+=1
    return dict(**counts,disabled_pre_idle_controls=controls,rolling_sha256=chain.hexdigest(),
                dispatch_and_ring_code_executed=True,device_registers_modeled=True,physical_dma=False,
                on_wire_checksum_observed=False)


if __name__=='__main__':
    import argparse
    from pathlib import Path
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('carrier',type=Path)
    print(json.dumps(matrix(Image(cli.parse_args().carrier,'v08')),indent=2))
