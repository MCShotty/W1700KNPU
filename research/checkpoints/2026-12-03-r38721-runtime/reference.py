"""Package the actual r38721 NPU firmware and independently generate the complete host reset reference."""
import argparse
from collections import Counter
import hashlib
import json
import shutil

from caller import AREA, HOST, LOCK, PAIR_PIN, PUBLISHED, SAFE, SCRATCH, SRC, cap, digest, known, need, predecessor_inputs, publication, room, save
from guest import CALLER
import apk_stage as apk
import caller_tail_reference as ref

OLD_REFERENCE='1454f8c14d130cea99b9ebaa3fdd38353a0aa0cad2d13702c629d0d5d8116476'
PREV_APK='080df967503e333a1cf831166c2bc0a85d746920a9c1ab91dc119b960525644f'


def package(out):
    base=AREA/'current-pair-a';r=json.loads(known(base/'result.json',PAIR_PIN).read_bytes());bins=base/'logical/deploy/bin'
    tree=SRC/'.build/openwrt-ubi2-20261203-e5a5';rel='package/firmware/linux-firmware';rule=tree/rel/'airoha.mk'
    parent=SCRATCH/'dec03-2cca-main/.build/openwrt-ubi2-20261203-2cca'
    for n in ('Makefile','airoha.mk'):need((tree/rel/n).read_bytes()==(parent/rel/n).read_bytes(),'Different package rule')
    body=rule.read_text().split('define Package/'+apk.FIRMWARE+'/install\n')[1].split('\nendef')[0]
    need(all(body.count('$(TOPDIR)/bin/npu-checked/'+n)==1 for n in r['staged']) and './files/' not in body,'Wrong firmware install rule')
    stamp=known(base/'logical/checked-pair/manifest.json',r['staged']['w1700k-npu-pair.json'])
    work=apk.new_work(out,'archive')
    def args(d):
        obj=d/'fw-obj';obj.mkdir()
        return apk.make_args(tree,d,rel,obj,stamp,['NPU_PACKAGE='+apk.FIRMWARE,'npu-package-archive'])
    apk.run_make(tree,work,args(work),'native',bins=bins)
    ar,=(work/'out').rglob('*.apk');info,files=apk.verify_firmware_archive(tree,work,ar,r['staged'],work/'readback')
    need(info['name']==apk.FIRMWARE and info['version']=='20261124-r4' and files==r['staged'],'Wrong package metadata or contents')
    bad=apk.new_work(work,'missing-data');inputs=bad/'bins/npu-checked';inputs.mkdir(parents=True)
    for n in r['staged']:
        if n!='en7581_MT7996_npu_data.bin':shutil.copyfile(known(bins/'fresh/package'/n,r['staged'][n]),inputs/n)
    denial=apk.sandbox(tree,bad,args(bad),bins=bad/'bins')
    (bad/'denied.log').write_bytes(denial.stdout)
    need(denial.returncode!=0 and b'cannot stat' in denial.stdout and b'en7581_MT7996_npu_data.bin' in denial.stdout and
         not list((bad/'out').rglob('*.apk')),'Package did not reject missing checked DATA')
    return dict(archive=ar.relative_to(out).as_posix(),sha256=digest(ar),identical_to_previous=digest(ar)==PREV_APK,
                recipe_sha256=digest(rule),files=files,version=info['version'],checked_acl=True,missing_data_rejected=True)


def run(name,wait):
    need(SAFE.fullmatch(name),'Unsafe run name');budget=room(wait);publication();out=AREA/name;out.mkdir(mode=0o700)
    save(out/'admission.json',budget);firmware=package(out)
    older=json.loads(known(SCRATCH/'ff3d-host-tail-a/reference.json',OLD_REFERENCE).read_bytes())
    need(older['raw_firmware_executed'] is False and older['positive_total']==19261,'Wrong reference predecessor')
    parent=AREA/'current-callers-a';source=json.loads(known(parent/'result.json',CALLER).read_bytes())
    classic,exe=ref.build(out);need(digest(exe)==older['host_oracle_sha256'],'Compiled host oracle differs')
    results=[];m=cap.old.m
    for p,rec in enumerate(source['profiles']):
        raw=known(parent/f'caller-{p}.bin',rec['trace_sha256']).read_bytes();_,geom,_=predecessor_inputs(p)
        first=next(cap.old.frames(raw));plan=first[3][32:248];need(m.digest(plan)==rec['plan_sha256'],'Wrong caller plan')
        dst=out/f'profile-{p}';dst.mkdir();h,seq=ref.advance_to_activation(dst,classic,exe,raw,plan,geom)
        okay=False
        try:
            active=m.digest(h.journal);need(active==rec['terminal_journal_sha256'],'C initialization oracle differs')
            chain=hashlib.sha256(bytes.fromhex(active));counts=Counter();boundaries={}
            for op,sid,gen in ref.tail_steps():
                seq+=1;ref.record(h,op,sid,gen,plan,seq,chain);counts[str(op)]+=1
                if (op==m.MCU_COMPLETE and sid==1024) or op==m.CLOSE:
                    boundaries[str(seq)]=dict(rolling_sha256=chain.hexdigest(),journal_sha256=m.digest(h.journal))
            ref.closing(h,len(geom['rro_enrollment']['extents']))
            row=dict(profile=p,activation_sequence=rec['terminal_sequence'],activation_journal_sha256=active,
                     caller_initialization_frames=rec['frames'],tail_counts=dict(counts),terminal_sequence=seq,
                     required_total=rec['frames']+sum(counts.values()),boundaries=boundaries,
                     rolling_sha256=chain.hexdigest(),close_keeps_allocations=True)
            need(row==older['profiles'][p],'A regenerated host reference changed');results.append(row);okay=True
        finally:h.close(okay)
    need(sum(r['required_total'] for r in results)==19261 and firmware['sha256']==digest(out/firmware['archive']) and
         digest(HOST/'firmware/source-lock.json')==digest(SRC/'firmware/source-lock.json')==LOCK,'Incomplete reference or changed input')
    save(out/'reference.json',dict(format='w1700k-current-world-host-reference-v1',source_lock_sha256=LOCK,pair_sha256=PAIR_PIN,
         publication_sha256=PUBLISHED,caller_sha256=CALLER,firmware=firmware,host_oracle_sha256=digest(exe),profiles=results,
         positive_total=19261,raw_firmware_executed=False,world_modules_bound=False,physical_dma_retirement=False,hardware=False))
    print('Actual APK and host reference:',digest(out/'reference.json'),firmware['sha256'],flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');cli.add_argument('--wait-admission',type=int,default=0)
    a=cli.parse_args();need(0<=a.wait_admission<=900,'Invalid wait');run(a.name,a.wait_admission)
