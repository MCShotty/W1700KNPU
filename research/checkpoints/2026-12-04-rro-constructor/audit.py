"""Independently decode the constructor transcript; an unfinished prefix is never a pass."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def require(ok,message):
    if not ok:raise ValueError(message)


def audit(rows,previous,complete):
    require(len(previous)==36 and len(rows)>=31 and rows[:min(36,len(rows))]==previous[:min(36,len(rows))],
            'Different qualified TX/first-element prefix')
    old_open=struct.unpack('<64I',bytes.fromhex(previous[31][1]))
    operations=[]
    for i in range(139):
        operations.append(('enroll',i))
        if 2<=i<130:operations.append(('publish',i-2))
        if i==138:operations.append(('publish',128))
    operations=[('open',None),*operations,('hardware',None)]
    extra=rows[31:];require(len(extra)<=len(operations),'Unrequested commands')
    extents=[];published=[];last='tx'
    for j,(serial,req,flags,ack) in enumerate(extra):
        name,index=operations[j];p=bytes.fromhex(req);reply=bytes.fromhex(ack);a=struct.unpack('<64I',p)
        op={'open':1,'enroll':2,'publish':3,'hardware':4}[name]
        require(serial==j+32 and flags==7 and a[:8]==(63,2,0x3151524e,1,256,j+26,op,0) and
                reply==p[:8]+b'NRR1'+p[12:] and a[8:18]==old_open[8:18],'Uncorrelated reply')
        if name=='open':require(a==old_open,'Changed OPEN plan')
        elif name=='enroll':
            slot,role,i,n,va,vhi,dma,dhi=a[18:26]
            expect=(0,slot,65536) if slot<2 else (1,slot-2,65536) if slot<130 else (
                (2,slot-130,65536) if slot<138 else (5,0,8192))
            require(slot==index==len(extents) and (role,i,n)==expect and not(vhi or dhi or any(a[26:]))
                    and not ((va|dma)&(n-1)) and 0x83000000<=dma<=0x84000000-n and
                    va-0x49000000==dma-0x83000000 and all(d+n0<=dma or dma+n<=d for _,d,n0 in extents),
                    'Wrong, repeating or overlapping extent')
            extents.append((va,dma,n))
        elif name=='publish':
            slot=138 if index==128 else 2+index
            require(a[18:23]==(index,index+1,int(index==128),0 if index==128 else index,extents[slot][1]) and
                    index==len(published) and not any(a[23:]),'Wrong publication identity')
            published.append(index)
        else:require(not any(a[18:]) and len(published)==129,'Premature HARDWARE')
        last=name
    if complete:require(len(extra)==270 and last=='hardware','Incomplete constructor wire')
    return dict(mailbox_count=len(rows),rro_messages=len(extra),extents=len(extents),publications=len(published),
                bytes=sum(n for _,_,n in extents),hardware_ack=last=='hardware',
                order_sha256=hashlib.sha256(json.dumps(extra,separators=(',',':')).encode()).hexdigest())


def audit_reset(rows,base,sid):
    require(len(base)==301 and rows[:301]==base and len(rows)==304,'Extra, missing, or different prefix')
    ident=struct.unpack('<64I',bytes.fromhex(base[-1][1]))[8:18]
    wanted=[(5,(sid,1,130,3,sid,0,0,0)),(6,(sid,1,130)),(8,(1,131))]
    calls=[]
    for i,(op,body) in enumerate(wanted):
        serial,request,flags,response=rows[301+i]
        req=bytes.fromhex(request);a=struct.unpack('<64I',req)
        require(serial==302+i and flags==7 and a[:8]==(63,2,0x3151524e,1,256,296+i,op,0) and
                a[8:18]==ident and a[18:18+len(body)]==body and not any(a[18+len(body):]) and
                bytes.fromhex(response)==req[:8]+b'NRR1'+req[12:],'Wrong reset, MCU_BEGIN or CLOSE wire')
        calls.append([serial,op,a[5],*body])
    return calls


def expected_journal(rows):
    """Reconstruct the V3 journal from accepted events, without either CPU's bytes or C routines."""
    header=[0x314f5252,0,1]+[0]*12
    plan=None;extents=[[0]*7 for _ in range(139)];exposure=[0]*139
    publications=[[0,0] for _ in range(129)];resets=[[1,0,0,0,0,0] for _ in range(1025)]
    for _,request,flags,reply in rows[31:]:
        raw=bytes.fromhex(request);a=struct.unpack('<64I',raw);op=a[6];i=a[18]
        require(flags==7 and bytes.fromhex(reply)==raw[:8]+b'NRR1'+raw[12:],'Cannot credit an unacknowledged operation')
        if op==1:
            require(plan is None and a[17]==0,'Not first V3 OPEN')
            plan=list(a[8:62])
        elif op==2:
            require(i==header[3] and i<139,'Noncontiguous enrollment')
            extents[i]=list(a[19:26]);exposure[i]=1;header[3]+=1
        elif op==3:
            slot=138 if i==128 else 2+i
            require(i==header[4] and i<129 and extents[slot][5]==a[22] and a[19]==header[5]+1,'Wrong publication')
            exposure[slot]|=6;publications[i]=[a[19],0];header[4]+=1;header[5]=a[19]
        elif op==4:
            require(header[3:5]==[139,129] and header[2]==1,'Premature activation')
            header[2],header[6]=2,1
            exposure=[v|8 for v in exposure]
        elif op in (5,6):
            require(header[2]==2 and i<1025 and a[19]==resets[i][0],'Wrong reset generation')
            if op==5:
                require(resets[i][3]==0 and a[20]==header[5]+1,'Unowned reset ticket')
                resets[i]=[a[19],a[19],a[20],3,0,0];header[5]=a[20]
            else:
                require(resets[i][2:4]==[a[20],3],'Missing NPU reset')
                resets[i][3]=4
        elif op==8:
            require(header[2]==2 and a[19]==header[5]+1,'Wrong close ticket')
            header[2],header[5],header[7],header[8]=3,a[19],a[19],i
        else:raise ValueError('Unknown accepted operation')
    require(plan is not None,'Missing OPEN')
    words=[*header,*plan,*(v for row in extents for v in row),*exposure,
           *(v for row in publications for v in row),*(v for row in resets for v in row)]
    require(len(words)*4==30356,'Incorrect V3 journal ABI')
    return hashlib.sha256(struct.pack('<7589I',*words)).hexdigest()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('current',type=Path)
    p.add_argument('previous',type=Path);p.add_argument('--prefix',action='store_true');a=p.parse_args()
    previous=a.previous.read_bytes()
    require(hashlib.sha256(previous).hexdigest()=='f5419815299273653424687c2fd4173a41b174ae41bfc7bf94868d693b70c08c',
            'Unqualified comparison transcript')
    print(json.dumps(audit(json.loads(a.current.read_bytes()),json.loads(previous),not a.prefix),indent=2))
