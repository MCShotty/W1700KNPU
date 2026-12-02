"""Compare the selected Linux ECN functions to an independent wire-header oracle, never to a live interface."""
import argparse
from collections import Counter
import ctypes as ct
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from carrier_ecn import checksum,frame,need,sha

HERE=Path(__file__).resolve().parent
PINS={'inet_ecn.h':'ecd0c958702ca4edc575f4c015c6ffb11b7c8829cc6fb83dc2df67236ad6d0a9',
      'checksum.h':'4251ff74db367041713098ed0723713532bfe1436a380fd0a4ad05a8ed16a38a',
      'dsfield.h':'bf42b1ae18ebfe3cb05f50f110c3e3ca6c6d020ffd9f9fe476c742fb88ec4c6b'}
FUNCTIONS=[('checksum.h','csum_add'),('checksum.h','csum_sub'),('checksum.h','csum16_add'),
           ('dsfield.h','ipv6_get_dsfield'),('inet_ecn.h','INET_ECN_is_not_ect'),
           ('inet_ecn.h','IP_ECN_set_ce'),('inet_ecn.h','IP6_ECN_set_ce')]


def selected(kernel):
    headers={k:(kernel/'include/net'/k).read_bytes() for k in PINS}
    need({k:sha(v) for k,v in headers.items()}==PINS,'Linux reference is not the reviewed source')
    enum,=re.findall(rb'enum \{\n\s*INET_ECN_NOT_ECT = 0,[^}]*?\};',headers['inet_ecn.h'])
    parts=[enum]
    for source,fn in FUNCTIONS:
        pattern=rb'^static [^\n]*\b'+fn.encode()+rb'\([^\n]*?\)\n\{\n.*?^\}'
        fragment,=re.findall(pattern,headers[source],flags=re.M|re.S)
        parts.append(fragment)
    return b'\n'.join(parts)+b'\n'


def load(tmp,body):
    (tmp/'selected.inc').write_bytes(body);out=tmp/'ecn.so'
    subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fno-strict-aliasing','-fPIC','-shared',
                    '-I',tmp,HERE/'linux_ecn_fixture.c','-o',out],check=True,timeout=40)
    fn=ct.CDLL(str(out)).mark_ce
    fn.argtypes=[ct.c_uint,ct.POINTER(ct.c_ubyte),ct.c_uint,ct.c_uint,ct.POINTER(ct.c_uint32)];fn.restype=ct.c_int
    return fn


def cadd(a,b):
    n=a+b
    return (n&0xffffffff)+(n>>32)


def visit(fn,brief=False):
    counts=Counter();chain=hashlib.sha256()
    for ip in (4,6):
        for tags,ppp in [(t,p) for t in ((),(0x8100,),(0x88a8,0x8100)) for p in (False,True)]:
            for dscp in ([13] if brief else range(64)):
                for ecn in range(4):
                    raw,off=frame(ip,dscp,ecn,tags,ppp);length=20 if ip==4 else 40
                    for complete in (False,True):
                        before=raw[off:off+length];expected=bytearray(before)
                        if ecn:
                            expected[1]|=3 if ip==4 else 0x30
                            if ip==4:
                                expected[10:12]=b'\0\0';expected[10:12]=checksum(bytes(expected)).to_bytes(2,'big')
                        buf=(ct.c_ubyte*length).from_buffer_copy(before);initial=0xf1234567;cs=ct.c_uint32(initial)
                        ret=fn(ip,buf,length,complete,ct.byref(cs))
                        need(ret==int(ecn!=0) and bytes(buf)==expected,'Bad Linux mark or return')
                        want=initial
                        if ip==6 and complete and ecn:
                            old=int.from_bytes(before[:4],sys.byteorder);new=int.from_bytes(expected[:4],sys.byteorder)
                            want=cadd(cadd(initial,old^0xffffffff),new)
                        need(cs.value==want,'Wrong CHECKSUM_COMPLETE adjustment')
                        need(ip!=4 or checksum(bytes(buf))==0,'Invalid IPv4 header after Linux helper')
                        counts['calls']+=1;counts['not_ect_unchanged']+=ecn==0;counts['valid_ipv4_headers']+=ip==4
                        chain.update(bytes(buf)+bytes([ip,ecn,complete,ret])+cs.value.to_bytes(4,'little'))
    return dict(**counts,rolling_sha256=chain.hexdigest())


def run(kernel):
    body=selected(kernel);mutants=[
        ('allow-not-ect',b'if (INET_ECN_is_not_ect(ipv6_get_dsfield(iph)))',b'if (0 && INET_ECN_is_not_ect(ipv6_get_dsfield(iph)))'),
        ('omit-v4-checksum',b'iph->check = csum16_add(iph->check, check_add);',b'(void)check_add;'),
        ('wrong-v6-field',b'htonl(INET_ECN_CE << 20)',b'htonl(INET_ECN_CE << 16)')]
    with TemporaryDirectory() as base:
        root=Path(base);normal=root/'reference';normal.mkdir()
        ref=visit(load(normal,body));rejected=[]
        for tag,old,new in mutants:
            need(body.count(old)==1,'Unbound negative control')
            dest=root/tag;dest.mkdir();fn=load(dest,body.replace(old,new))
            try:visit(fn,True)
            except ValueError as err:
                need(str(err) in ('Bad Linux mark or return','Wrong CHECKSUM_COMPLETE adjustment','Invalid IPv4 header after Linux helper'),
                     'Mutant failed for the wrong reason');rejected.append(tag)
            else:raise ValueError('Incorrect marker accepted: '+tag)
    return dict(source_headers=PINS,selected_sha256=sha(body),fixture_sha256=sha((HERE/'linux_ecn_fixture.c').read_bytes()),
                **ref,rejected=rejected,native_host=True,live_kernel=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('kernel',type=Path)
    print(json.dumps(run(p.parse_args().kernel),indent=2))
