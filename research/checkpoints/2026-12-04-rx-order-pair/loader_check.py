"""Separate raw descriptor validation from the lifetime and bytes actually published by the Linux loader."""
from hashlib import sha256
import json
import struct
from run_pair import BASE,ROOT,cold,get,need,pair,sha

PLAN=(0x84000000,0xa00000,0x90c00000,0xe000,0x8a000000,0x2c00000,
      0x8cc00000,0x4000000,0x90c0e000,0x200000,0x83000000,0x100)
BOOT=0x9abcdef012345678
MUTANTS={'omit-code-digest':'code-byte','omit-data-digest':'data-byte','allow-seeded-session':'preseed-session',
         'fixed-runtime-identity':'nominal','omit-plan-writes':'nominal','approve-plan-readback':'readback-1',
         'omit-exposure-latch':'nominal','allow-second-load':'nominal'}
def digest(b):return sha256(b).hexdigest()


def selected_pair(code,data,profile,scheduled,requested,expected_lock):
    need(scheduled==requested,'Different source lock than the default build')
    lock=json.loads(requested)
    need(lock.get('checked_npu_startup')=='park-before-rings-v1' and lock.get('checked_npu_rx_publish')=='owner-fences-v1'
         and profile=='mt7996-native-cold-v3','Unexpected selected RX or startup profile')
    need(lock.get('checked_npu_pair')=={'code':digest(code),'data':digest(data)},'Selected raw CODE/DATA pin mismatch')
    need(digest(requested)==expected_lock,'Unrecognized selected source lock')
    return digest(requested)


def nominal(code,data,copied,published):
    off=0x6400
    need(len(data)==off+128 and len(code)>0x5403c and
         code[0x3f000:0x3f020]==struct.pack('<8I',0x32504e57,2,32,0x7996,off,128,1,0) and
         data[off:off+64]==struct.pack('<16I',0x32504e57,2,128,0x7996,1,0x84000000,len(code),len(data),
             0x3e900000,0x6300,0x6380,20,0x63a0,8,256,off) and
         data[off+64:off+96]==sha256(code).digest() and data[off+96:]==sha256(data[:off]).digest() and
         all(data[i:i+n]==bytes(n) for i,n in ((0x6300,48),(0x6380,20),(0x63a0,8))),'Incorrect unprovisioned descriptor')
    expected=bytearray(data);struct.pack_into('<12I',expected,0x6300,*PLAN);struct.pack_into('<Q',expected,0x63a0,BOOT)
    need(copied==code and published==expected and not any(published[0x6380:0x6394]),'Unexpected nominal publication')
    return dict(copied_code=digest(copied),published_data=digest(published),plan=list(PLAN),boot_identity=BOOT,
                raw_payload=digest(data[:off]),runtime_payload=digest(published[:off]),raw_descriptor_unchanged=published[off:]==data[off:])


def matrix(doc,prior):
    need(doc['passed'] is True and doc['sanitizers']==['address','undefined','leak'] and doc['cases']==prior['cases'],
         'Loader telemetry differs from selected predecessor')
    expected={'nominal':0,'rng-error':-4,'rng-zero':-11,'missing-ba':-22,'missing-lease':-16,'missing-buffer7':-22}
    expected.update((f'readback-{i}',-5) for i in range(1,20))
    errors=['mixed-code','mixed-data','code-byte','data-byte','code-magic','data-magic','code-digest','data-digest',
            *[f'header-{i}' for i in range(16)],*[f'tag-{i}' for i in range(8)],'preseed-plan','preseed-session','preseed-identity']
    expected.update(dict.fromkeys(errors,-22))
    rows=doc['cases'];need(len(rows)==len(expected)==60 and {r['name']:r['result'] for r in rows}==expected,'Wrong 60-case roster')
    for row in rows:
        ok=row['name']=='nominal';rb=row['name'].startswith('readback-');copied=ok or rb
        need((row['copies'],row['exposed'],row['module_pins'],row['io_writes'],row['published'])==
             (2*copied,copied,int(copied),14*copied,ok),'Invalid loader lifetime: '+row['name'])
        if copied:need(row['requests']==2 and row['checked_pair'] and row['random_calls']==1 and
                       row['io_reads']==(19 if ok else int(row['name'][9:])),'Wrong readback or identity')
    mutants=doc['rejected_mutants']
    need(len(mutants)==8 and {m['name']:m['case'] for m in mutants}==MUTANTS and
         all(m['exit_code']==11 and m['binary_sha256']!=doc['binary_sha256'] for m in mutants),'Incomplete loader mutation evidence')


def verify(out):
    raw=pair(out);base=out/'publication';p=base/'nominal';doc=get(base/'result.json')
    prior=get(BASE/'publication/gate-loader/result.json')
    files=('CODE.bin','DATA.bin','manifest.json')
    keys={str((cold.LOGICAL/'checked-pair'/n).relative_to(ROOT)):raw/n for n in files}
    inputs=doc['inputs'];need(inputs.keys()==prior['inputs'].keys() and set(keys)<=inputs.keys(),'Wrong source closure')
    for name,pin in inputs.items():
        f=keys.get(name,ROOT/name);need(f.resolve(strict=True).is_relative_to(ROOT) and sha(f)==pin,'Loader input drift: '+name)
    need(inputs[str(cold.SRC.relative_to(ROOT))]==prior['inputs'][str(cold.SRC.relative_to(ROOT))],'Different kernel loader')
    matrix(doc,prior)
    code,data=[(raw/f).read_bytes() for f in files[:2]];copied,published=[(p/n).read_bytes() for n in ('CODE-copied.bin','DATA-published.bin')]
    n=nominal(code,data,copied,published);need(doc['publication_output']=={'CODE-copied.bin':n['copied_code'],
          'DATA-published.bin':n['published_data']},'Unbound output digests')
    cross=get(base/'mixed.json');need(set(cross)=={'new-code-old-data','old-code-new-data'},'Missing paired-version control')
    old=pair(BASE)
    for label,(c,d) in [('new-code-old-data',(raw,old)),('old-code-new-data',(old,raw))]:
        x=cross[label];need((x['input_code'],x['input_data'])==(sha(c/'CODE.bin'),sha(d/'DATA.bin')) and x['result']==-22 and
             x['requests']==2 and not any(x[k] for k in ('copies','published','exposed','module_pins','io_writes','random_calls')),
             'Mixed revision was not rejected before exposure')
    return dict(cases=len(doc['cases']),readback_faults=19,rejected_mutants=list(MUTANTS),sanitizers=doc['sanitizers'],
        compiled_loader=doc['binary_sha256'],kernel_source=inputs[str(cold.SRC.relative_to(ROOT))],nominal=n,cross_revision=cross,
        publication_receipt=sha(base/'result.json'),second_nominal_checked=True,hardware=False)
