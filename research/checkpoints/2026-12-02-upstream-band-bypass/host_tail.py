"""Run the complete current host RRO reference, including both reset generations and CLOSE."""
import argparse
from collections import Counter
import hashlib

import published_runtime as current
import caller_tail_reference as old
from link_radio import digest, get, path_under, read_pinned, require, save

OLD_REFERENCE='85ba7e6983d8eb1709986091718a97209ee9fb77f40904763def0de774a370ca'


def run(name):
    old_ref,_=read_pinned(old.c.BASE/'sync-9fdf-tail-reference-a/reference.json',OLD_REFERENCE)
    require(old_ref['source_lock_sha256']==current.cap.PARENT and old_ref['positive_total']==19261 and
            old_ref['raw_firmware_executed'] is False,'Wrong historical reference')
    out=current.link.link.output_name(current.link.link.SCRATCH,name)
    out.mkdir()
    classic,exe=old.build(out)
    require(digest(exe)==old_ref['host_oracle_sha256'],'Oracle compiler output differs')
    results=[]
    for profile in range(3):
        _,lockpin,_,rec,raw,plan,prefix=current.cohort(profile)
        d=out/f'profile-{profile}';d.mkdir()
        h,seq=old.advance_to_activation(d,classic,exe,raw,plan,prefix)
        okay=False
        try:
            active=current.m.digest(h.journal)
            require(active==rec['terminal_journal_sha256'],'Current startup order and batch oracle did not converge')
            chain=hashlib.sha256(bytes.fromhex(active));counts=Counter();boundaries={}
            for op,sid,gen in old.tail_steps():
                seq+=1
                old.record(h,op,sid,gen,plan,seq,chain)
                counts[str(op)]+=1
                if (op==current.m.MCU_COMPLETE and sid==1024) or op==current.m.CLOSE:
                    boundaries[str(seq)]=dict(rolling_sha256=chain.hexdigest(),journal_sha256=current.m.digest(h.journal))
            old.closing(h,len(prefix['rro_enrollment']['extents']))
            row=dict(profile=profile,activation_sequence=rec['terminal_sequence'],activation_journal_sha256=active,
                     caller_initialization_frames=rec['frames'],tail_counts=dict(counts),terminal_sequence=seq,
                     required_total=rec['frames']+sum(counts.values()),boundaries=boundaries,
                     rolling_sha256=chain.hexdigest(),close_keeps_allocations=True)
            require(row==old_ref['profiles'][profile],'New host reference differs from prior full expected trace')
            results.append(row);okay=True
        finally:h.close(okay)
    require(sum(p['required_total'] for p in results)==19261 and digest(current.link.ROOT/'firmware/source-lock.json')==lockpin,
            'Incomplete host reference or input drift')
    save(out/'reference.json',dict(format='w1700k-rebased-rro-reference-v1',source_lock_sha256=lockpin,
         caller_sha256=current.CALLER,publication_sha256=current.cap.PUBLISHED,host_oracle_sha256=digest(exe),
         checker_sha256=digest(current.link.HERE/'host_tail.py'),profiles=results,positive_total=19261,
         raw_firmware_executed=False,physical_mcu_results=False,hardware=False))
    print('Actual host oracle (not a raw guest pass):',digest(out/'reference.json'),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('name');run(p.parse_args().name)
