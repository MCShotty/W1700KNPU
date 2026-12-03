"""Check source layouts with the selected compiler, and the three bounded API deliveries."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
OLD=HERE.parent/'2026-12-03-tx6p1-radio-response'
sys.path.insert(0,str(OLD))
from check_abi import CC,COMMAND,M,ROOT
from rom_asset import digest,need


def layout():
    cmd=M/'.npu.o.cmd';src=M/'mt7996/mcu.c'
    need(digest(cmd)==COMMAND and digest(src)=='7ce321020d0a41a1c58503cd448d69abfe520a4bbe00fd35cd938ab3504219f5',
         'Wrong Kbuild command or native RAM header declarations')
    args=shlex.split(cmd.read_text().splitlines()[0].split(' := ',1)[1])
    need(digest(Path(args[0]))==CC and args[-4:]==['-c','-o','npu.o','npu.c'],'Wrong compiler')
    text=src.read_text();decls=[]
    for name in ('mt7996_fw_trailer','mt7996_fw_region'):
        match,=re.findall(r'^struct '+name+r' \{\n[^}]+^} __packed;',text,re.M)
        decls.append(match)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp)/'ram-layout.inc').write_text('\n'.join(decls)+'\n')
        flags=[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')]
        subprocess.run([*flags,'-I',tmp,'-fsyntax-only',HERE/'wire_layout.c'],cwd=M,check=True,timeout=90,
                       env={**os.environ,'STAGING_DIR':str(ROOT/'.local/npu-build-scratch/native-c2/current-2cca-radio-a/work/stage')})
    return dict(compiler=CC,kbuild=COMMAND,source=digest(src),assertions=digest(HERE/'wire_layout.c'),result='pass')


def workers():
    private=ROOT/'.local/maintenance-disk-20261204'
    results={};ids=set()
    for task,base in [('plan','wm_plan'),('stream','stream_witness'),('start','start_control')]:
        rec=json.loads((private/('wm-stream-'+task+'-worker.json')).read_bytes())
        need((rec['http'],rec['status'],rec['model'],rec['effort'])==(200,'completed','gpt-6.2-sol','max')
             and rec['request_id'] and rec['request_id'] not in ids,'Wrong API delivery')
        ids.add(rec['request_id']);answer=json.loads(rec['answer'])
        need(set(answer)=={base+'.py','test_'+base+'.py'},'Unexpected delivered files')
        norm=lambda s:sha256((s.replace('\r\n','\n').rstrip('\n')+'\n').encode()).hexdigest()
        children=[a for a in rec['agents'] if a.startswith('/root/')]
        need(len(set(children))==len(children)>0,'Missing test child')
        results[task]=dict(children=len(children),files={
            k:dict(delivered=norm(v),reviewed=norm((HERE/k).read_text())) for k,v in answer.items()})
    cases={
        'plan':('wm_plan','range(0, length, _CHUNK_SIZE)','range(0, length - length % _CHUNK_SIZE, _CHUNK_SIZE)',
                'test_wm_plan.InspectImageTests.test_metadata_for_two_regions_with_gap_and_chunk_tails'),
        'stream':('stream_witness','if next_slot == 0:', 'if next_slot == 1:',
                  'test_independent_stream.IndependentStream.test_wrap_is_a_doorbell_transition_even_if_the_stream_stops_there'),
        'start':('start_control','return self._cpu, self._dma, _RECORD_SIZE',
                 'return self._cpu, self._dma + _HEADROOM, _RECORD_SIZE','test_start_control.StartControlTests.test_happy_path_and_one_shots'),
    }
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp)
        for name,_,_,_ in cases.values():
            for f in (name+'.py','test_'+name+'.py'):shutil.copyfile(HERE/f,work/f)
        shutil.copyfile(HERE/'test_independent_stream.py',work/'test_independent_stream.py')
        for task,(name,before,after,test) in cases.items():
            src=work/(name+'.py');text=src.read_text()
            need(text.count(before)==1,'Behavioral control no longer matches '+name)
            args=[sys.executable,'-E','-B','-m','unittest','-q',test]
            baseline=subprocess.run(args,cwd=work,capture_output=True,text=True,timeout=30)
            need(baseline.returncode==0 and 'Ran 1 test' in baseline.stderr,'Failed baseline: '+test)
            src.write_text(text.replace(before,after))
            changed=subprocess.run(args,cwd=work,capture_output=True,text=True,timeout=30)
            need(changed.returncode==1 and 'FAIL: '+test.split('.')[-1] in changed.stderr and test in changed.stderr
                 and 'ERROR:' not in changed.stderr,'Incorrect implementation not rejected by assertion: '+test)
            src.write_text(text);results[task].update(test=test,baseline='pass',changed='rejected')
    return dict(model='gpt-6.2-sol',reasoning='max',requests=len(ids),deliveries=results)
