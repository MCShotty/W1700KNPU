"""Reassemble the checked RV32 pair with current source and pinned component ELFs, not a fresh compile."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
HOST=Path(subprocess.check_output(['git','-C',ROOT,'rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip()).parent
sys.path.insert(0,str(ROOT/'tools'))
import build_npu_pair as builder
import npu_image as image

SCRATCH=HOST/'.local/npu-build-scratch/native-c2'
PAIR=SCRATCH/'openwrt-upgrade-20261202/checked-pair'
MANIFEST='9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6'
LOCK='bef7735e889e68d0da10e551ebd9cc58cdfabe02644bf615c3d65617591e1f71'
PUBLIC='rebase-ff3d-20261202/official-snapshot/selected-components/root/lib/firmware/airoha'
BLOBS=['en7581_MT7996_npu_rv32.bin','en7581_MT7996_npu_data.bin']
EXTRA={'inputs','memory_layout','host_inputs','symbol_files','host_files'}
sha=lambda b:hashlib.sha256(b).hexdigest()


def under(base,name):
    path=base/name
    image.require(path.is_relative_to(base) and path.resolve(strict=True)==path and path.is_file(),'unbound pair input')
    return path


def source():
    lock=under(ROOT,'firmware/source-lock.json').read_bytes()
    image.require(sha(lock)==LOCK,'wrong current lock')
    original=under(PAIR,'manifest.json').read_bytes()
    image.require(sha(original)==MANIFEST,'wrong component authority')
    doc=json.loads(original)
    sources=builder.source_inputs()
    historical={k:v for k,v in doc['inputs'].items() if not k.startswith('.local/')}
    public={Path(k).name:v for k,v in doc['inputs'].items() if k.startswith('.local/')}
    image.require(len(doc['inputs'])==len(sources)+2 and sources==historical and
                  public==dict(zip(BLOBS,(image.CODE_SHA,image.DATA_SHA),strict=True)),'source or original pin differs')
    image.require(set(doc['components'])==set(doc['symbol_files'])==image.COMPONENTS,'component set differs')
    components={}
    for name,row in doc['components'].items():
        stored=under(HOST,doc['symbol_files'][name])
        image.require(stored.is_relative_to(PAIR) and str(stored)==row['path'] and sha(stored.read_bytes())==row['sha256'],
                      'component ELF differs')
        components[name]=stored
    image.require(set(doc['host_files'])==doc['host_inputs'].keys() and
                  all(sha(under(HOST,n).read_bytes())==v for n,v in doc['host_inputs'].items()),'host fixture differs')
    return json.loads(lock),doc,sources,components


def run(emit=None):
    lock,doc,sources,components=source()
    official=[under(SCRATCH/PUBLIC,n).read_bytes() for n in BLOBS]
    alt=[under(ROOT/lock['build_directory']/'package/firmware/linux-firmware/files/airoha',n).read_bytes() for n in BLOBS]
    image.require([sha(x) for x in official]==[image.CODE_SHA,image.DATA_SHA] and [sha(x) for x in alt]==[
        '7068a987bb95e89129a69de10d598f234a4400023eb23aacc8eb377e5f0fe0ea','6fd9506e399ebb309801ac2ecc74d3e10fa66731afc828c76fde8a67b2153f49'],
        'unexpected raw publication')
    geometry=builder.composition.memory_layout(components,original_code_bytes=len(official[0]),negative_controls=False)
    image.require(geometry==doc['memory_layout'],'current layout does not reproduce')
    hooks=builder.hook_plan(official[0],components)
    args=(components,hooks,doc['edits'],doc['initializers'],doc['loader_slots'])
    code,data,core=image.assemble(*official,*args)
    image.require(core=={k:v for k,v in doc.items() if k not in EXTRA},'assembled manifest fields differ')
    image.validate(code,data,doc)
    image.require(code==under(PAIR,'CODE.bin').read_bytes() and data==under(PAIR,'DATA.bin').read_bytes(),
                  'full checked pair differs')
    denied=[]
    for label,left,right in [('carrier',*alt),('mixed-code',alt[0],official[1]),('mixed-data',official[0],alt[1])]:
        try:image.assemble(left,right,*args)
        except ValueError as exc:
            image.require(str(exc)=='wrong-original-pair','unrelated rejection');denied.append(label)
        else:raise ValueError('incorrect original accepted')
    image.require(source()[2]==sources,'source changed during assembly')
    if emit is not None:
        image.require(re.fullmatch(r'[a-z][a-z0-9-]{0,38}',emit) is not None,'invalid output name')
        parent=SCRATCH/'dec03-2cca-audit';out=parent/emit
        image.require(parent.resolve(strict=True)==parent and not out.is_symlink() and not out.exists(),'output exists or is aliased')
        out.mkdir()
        for filename,blob in [('CODE.bin',code),('DATA.bin',data),('manifest.json',under(PAIR,'manifest.json').read_bytes())]:
            with (out/filename).open('xb') as target:target.write(blob)
            image.require((out/filename).read_bytes()==blob,'failed reassembly readback')
    return dict(format='w1700k-current-component-reassembly-v1',source_lock_sha256=LOCK,component_manifest_sha256=MANIFEST,
                current_builder_sources=len(sources),checked_vendor_inputs=2,component_elfs=len(components),checked_host_files=len(doc['host_inputs']),
                hooks=len(hooks),sections=len(core['sections']),code=core['code'],data=core['data'],rejected=denied,
                full_pair_byte_identical=True,component_elfs_recompiled=False,loader_provisioned=False,world=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--emit',help='Create a new local scratch directory containing the verified raw pair and its unchanged ELF provenance')
    print(json.dumps(run(cli.parse_args().emit),indent=2))
