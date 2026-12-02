"""Replay the batched RRO control matrix from the current Linux provider's published firmware."""
import argparse
import hashlib
from pathlib import Path

from refresh_inputs import HERE, LOCK, ROOT, current_evidence, digest, link, path_under, read_pinned, require, save
from published_boot_state import FIXED, Mailbox, boot_state, layout
import test_rro_wire_native_pair as matrix


def run(args):
    evidence = current_evidence()
    producer_pin = None
    if args.producer or args.producer_pin or args.lifecycle == 'full':
        require(args.producer and args.producer_pin, 'Full replay needs an independently pinned current producer')
        pdir = path_under(ROOT/'.local/npu-current-package-stage',args.producer,directory=True)
        producer, producer_pin = read_pinned(path_under(pdir,'producer.json'),args.producer_pin)
        require(producer['format'] == 'w1700k-december-module-producer-v1' and
                producer['source_lock_sha256'] == digest(LOCK) and
                producer['checked_pair'] == evidence['firmware_install']['installed'] and
                producer['package_readback']['autoload_verified'] is True, 'Wrong kernel/radio producer')
    require(not args.lifecycle or args.enroll, 'Lifecycle requires the real enrollment prefix')
    state = boot_state(args,scoped=args.enroll)
    h,port,spans,cold_plan=state.h,state.port,state.spans,state.plan
    dest = link.output_name(ROOT/'.local/npu-current-package-stage',args.name)
    dest.mkdir()
    binary, _ = matrix.build_oracle(dest)
    oracle = matrix.Oracle(binary,cold_plan,dest)
    okay = False
    try:
        opseq = matrix.next_sequence(h)
        request, expected = oracle.request(matrix.OPEN,opseq)
        response = port.message(matrix.words(request))
        require(response['flags'] == 7, 'RRO OPEN was not acknowledged')
        matrix.reply(request, matrix.packed(response['words']))
        h.broker = state.broker
        broker_sha = matrix.compare_broker(h,oracle,cold_plan,opseq,dest,'published-open')
        okay = True
    finally:
        oracle.close(okay)
    enrollment = None
    lifecycle = None
    if args.enroll:
        import pool_enrollment
        enrollment = pool_enrollment.enroll(h,port,cold_plan,oracle.layout,spans,state.dt['pool_size'],dest)
        enrollment['checker_sha256'] = digest(Path(pool_enrollment.__file__))
        if args.lifecycle:
            import pool_lifecycle
            lifecycle = pool_lifecycle.run(h,port,cold_plan,spans,enrollment,oracle.layout,opseq,dest,args.lifecycle)
    save(dest/'result.json',dict(**state.proof,guest_pool_accesses=port.accesses,
         rro_enrollment=enrollment,lifecycle=lifecycle,producer_sha256=producer_pin,
         rro_open=dict(sequence=opseq,journal_bytes=len(expected),journal_sha256=hashlib.sha256(expected).hexdigest(),
                       broker_sha256=broker_sha),runner_sha256=digest(Path(__file__)),
         boot_helper_sha256=digest(HERE/'published_boot_state.py'),full_rro_replay=False,
         physical_dma_placement=False,image=False,hardware=False))
    print('Actual published reset, eight parked harts and',len(state.proof['cold_frames']),'cold frames:',digest(dest/'result.json'))

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('publication','publication-pin','adapter','adapter-pin','name'):
        p.add_argument('--'+key,required=True)
    p.add_argument('--profile',type=int,choices=(0,1,2),default=0)
    p.add_argument('--enroll',action='store_true')
    p.add_argument('--lifecycle',choices=('first','pilot','full'))
    p.add_argument('--producer')
    p.add_argument('--producer-pin')
    run(p.parse_args())
