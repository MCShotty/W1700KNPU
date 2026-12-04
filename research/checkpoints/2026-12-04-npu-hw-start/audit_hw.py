"""Independently decode the MT7996 V3 dual-PCI cold startup from its actual bound plan."""
from hashlib import sha256
import json
import struct

CONSTRUCTOR='113006dda7d747966e4903dbb1032245c9c9650e7ef62c7220f162da9ca07545'
OFFSETS=(0,0x22020,0x18020,0x19020,0x1b020,0x1f020,0x6020,0x26040)
SELECTORS=(0,2,10,11,12,8,5,7)
NAMES=('rro0','rro2','msdu0','msdu1','msdu2','rro-ind','tx1','tx0')


def check(ok,why):
    if not ok:raise ValueError(why)


def commands(bar,tx,event):
    result=[(0x30,10,0),(0x10,14,2),(0x10,1,1536),(0x12,1,1024)]
    for i,n in enumerate((256,512,1024)):
        result.extend([(0x15+i,0,bar+0xd45a0+i*16),(0x15+i,1,n)])
    result.extend([(0x18,0,bar+0xa040),(0x18,1,1536),(0x13,19,bar+0xa050),
                   (0x10,19,bar+0xd4420),(0x12,19,bar+0xd8450),(0x10,33,8192)])
    result.extend((0x30+i,4,0) for i in SELECTORS[:6])
    for i,band in enumerate((0,2)):
        result.append((0x35+band,4,0))
        result.extend((0x10+band+j*5,21,tx[3*i+j]) for j in range(3))
    result.extend([(0x10,22,event),(0x1a,1,512),(0x1a,0,bar+0xd4590),
                   (0x10,0,bar+0xd4580),(0x12,0,bar+0xd8560),(0x1f,0,0),
                   (0x12,24,0),(0x17,24,0)])
    return result


def audit(rows,complete=True):
    check(len(rows)>=301 and rows[300][0]==301,'Missing constructor boundary')
    check(sha256((json.dumps(rows[:301])+'\n').encode('ascii')).hexdigest()==CONSTRUCTOR,
          'Different constructor wire')
    request=struct.unpack('<64I',bytes.fromhex(rows[31][1]))
    check(request[:7]==(63,2,0x3151524e,1,256,26,1) and request[17]==0,'Wrong OPEN')
    return decode(request,rows[301:],complete)


def decode(request,suffix,complete=True):
    tx=request[34:46:2];event,bar=request[46],request[60]
    wanted=commands(bar,tx,event);values={};arena=None
    check(len(suffix)<=len(wanted) and (not complete or len(suffix)==len(wanted)),'Incomplete/excess hardware startup')
    digest=sha256()
    for i,(serial,raw,flags,answer) in enumerate(suffix):
        a=struct.unpack('<20I',bytes.fromhex(raw));b=struct.unpack('<20I',bytes.fromhex(answer))
        cmd=wanted[i];check(serial==302+i and flags==7 and a[:7]==(63,1,0x3253434e,2,80,1,296+i)
              and a[7:11]==(*request[14:16],*request[12:14]) and a[11:14]==cmd and not any(a[14:]),'Wrong command '+str(serial))
        expected=list(a);expected[2]=0x3252434e
        if cmd[0]>>4==3:
            if cmd[1]==10:expected[13]=0x457
            else:
                step=SELECTORS.index(cmd[0]&15)
                if step==0:
                    arena=(b[13]|0x20000000)
                    check(arena&31==0 and 0x3e800000<=arena<=0x3e878000-303168,'Invalid native descriptor arena')
                expected[13]=(arena+OFFSETS[step])&0x1fffffff
                values[NAMES[step]]=expected[13]
        check(tuple(expected)==b,'Incorrect firmware value or release at '+str(serial))
        digest.update(bytes.fromhex(raw));digest.update(bytes.fromhex(answer))
    return dict(messages=len(suffix),total=301+len(suffix),sha256=digest.hexdigest(),bar=bar,tx=list(tx),event=event,
                arena=arena,descriptor_bases=values,complete=len(suffix)==len(wanted))
