"""Compare every accepted ENROLL with the C journal, using the modeled current-board coherent pool."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

from refresh_inputs import ROOT, digest, require
from verify_coherent_budget import first_fit, order_pages
import test_rro_wire_native_pair as matrix


def place(spans, geometry, base, capacity):
    bitmap = 0
    page = 4096
    require(capacity % page == 0, 'Unaligned pool size')
    for span in spans:
        length = span['reserved'] // page
        start = (span['dma'] - base) // page
        require(span['reserved'] == length*page and span['dma'] == base+start*page and
                length == order_pages(span['bytes'],page) and start >= 0 and start%length == 0 and
                start+length <= capacity//page, 'Bad prior coherent allocation')
        taken = ((1 << length)-1) << start
        require(not bitmap & taken, 'Overlapping prior coherent allocations')
        bitmap |= taken
    result = []
    for role, index, size in geometry:
        count = order_pages(size,page)
        offset, bitmap = first_fit(bitmap,capacity//page,count)
        result.append(dict(role=role, index=index, bytes=size, dma=base+offset*page, reserved=count*page))
    return result, bitmap.bit_count()*page


def enroll(h, port, plan, oracle_layout, spans, pool_bytes, output):
    src = ROOT / 'tests/npu/fixtures/current_pool_rro_oracle.c'
    core = ROOT / 'firmware/npu'
    exe = output / 'pool-oracle'
    cmd = ['clang','-std=c11','-O1','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',
           '-fno-sanitize-recover=all','-fno-omit-frame-pointer','-I',core,core/'rro-lifetime.c',
           core/'rro-wire.c',src,'-o',exe]
    build = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=120,preexec_fn=matrix.no_core)
    (output/'pool-oracle-build.log').write_bytes(build.stdout)
    require(build.returncode == 0, build.stdout.decode(errors='replace')[-1800:])
    env = dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1', UBSAN_OPTIONS='halt_on_error=1')
    def run(mode, data, check=True):
        return subprocess.run([exe,mode], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env, timeout=60,check=check,preexec_fn=matrix.no_core)
    g = matrix.words(run('geometry',plan).stdout)
    count, size = g[:2]
    require(len(g) == 2+3*count and size == oracle_layout['journal_bytes'] and count in (137,139),
            'Unexpected host extent geometry')
    extents, charged = place(spans,list(zip(g[2::3],g[3::3],g[4::3],strict=True)),spans[0]['dma'],pool_bytes)
    start = matrix.next_sequence(h)-1
    values = [s['dma'] for s in extents]
    make_input = lambda addresses: plan + matrix.packed([start,*addresses])
    bad = values.copy()
    bad[0] = spans[0]['dma']
    require(run('records',make_input(bad),False).returncode == 7, 'Host journal accepted mailbox overlap')
    records = run('records',make_input(values)).stdout
    require(len(records) == count * (256+size), 'Truncated expected transactions')
    for span in extents:
        port.map_span(span)
    before_writes = port.extent_writes
    chain = hashlib.sha256()
    stream = (output/'enrollment.jsonl').open('x',buffering=1)
    try:
        return run_frames(h,port,plan,oracle_layout,output,records,size,count,start,extents,charged,
                          before_writes,chain,stream,src)
    finally:
        stream.close()


def run_frames(h,port,plan,oracle_layout,output,records,size,count,start,extents,charged,before_writes,chain,stream,src):
    import json
    for i in range(count):
        begin = i*(256+size)
        wire, journal = records[begin:begin+256], records[begin+256:begin+256+size]
        words = matrix.words(wire)
        require(words[5:7] == [start+i+1,matrix.ENROLL], 'Oracle sequence changed')
        flags, actual, report = h.mailbox(wire, address=port.request_address)
        require(flags == 7 and report['counts'].get('mailbox_binding') and report['counts'].get('blocks'),
                'Firmware rejected coherent extent or skipped its binding: '+str(i))
        matrix.reply(wire,actual)
        broker = matrix.compare_broker(h,SimpleNamespace(layout=oracle_layout,journal=journal),plan,
                                      start+i+1,output,'current-enroll-'+str(i))
        chain.update(wire+actual+journal+bytes.fromhex(broker))
        stream.write(json.dumps(dict(ordinal=i, sequence=start+i+1, extent=extents[i],
                     broker_sha256=broker, rolling_sha256=chain.hexdigest()))+'\n')
    require(port.extent_writes == before_writes, 'Enrollment unexpectedly wrote the RRO DMA buffers')
    return dict(operations=count, first_sequence=start+1, last_sequence=start+count, journal_bytes_per_frame=size,
                rolling_sha256=chain.hexdigest(), input_helper_sha256=digest(src), reserved_bytes=charged,
                host_mailbox_overlap_refused=True, extent_writes_during_enrollment=0,
                rpc_instruction_limit=matrix.RPC_INSTRUCTIONS, rpc_timeout_us=matrix.RPC_TIMEOUT_US,
                exact_block_limit=matrix.MAX_UNIQUE_BLOCKS,
                extents=extents, publication_tested=False)
