#!/usr/bin/env python3
"""Observe the still-native primary routine on the existing checked stage cold replay."""
from unittest.mock import patch

from primary_cold_checks import (
    BOOT_FILE, PAIR, POINTS, SCHEMA, SCOPE, STAGE,
    bind_stage_boot, check_copy, check_pair, check_watched_memory,
    closed_counts, compare_cold_receipt, digest, need, pc_counts, watch_bytes,
)
from primary_cold_runtime import receipt_cli, sandbox_run, stage_boot_module

MARKER = 'PRIMARY_COLD_RESULT '


def inner(root):
    """One checked stage publication and one native boot, inside the sandbox."""
    stage_dir = root / STAGE
    boot = stage_boot_module(root)
    boot.check_sandbox(root, stage_dir)
    from unicorn import UC_HOOK_CODE

    saved_stage_boot = (root / BOOT_FILE).read_bytes()
    publish, native_boot, trace_worker = boot.publication, boot.native_boot, boot.trace_worker
    observed = {}

    def publication(build, image, reference):
        need('publication' not in observed, 'Repeated publication')
        out = publish(build, image, reference)
        code, data, _, ids, _ = out
        code, data = bytes(code), bytes(data)
        check_pair(ids['consumer'], digest(code), digest(data))
        observed['publication'] = (image, code, data, ids['consumer'])
        return out

    def worker_trace(h, sites, poll, state, adm):
        live = observed.get('active_counts')
        need(live is not None and 'hart3_counts' not in observed, 'Unexpected hart3 trace window')
        first = live.copy()
        result = trace_worker(h, sites, poll, state, adm)
        observed['hart3_counts'] = {k: live[k] - first[k] for k in POINTS}
        return result

    def native(h, paths, prior, peer, plan, identity, sites, poll):
        # The checkpoint has already copied and invalidated the checked pair.
        # Check read-back before the first native instruction of this boot.
        need('publication' in observed and 'pre_reset_copy' not in observed, 'Unexpected boot invocation')
        image, code, data, ids = observed['publication']
        cpu = h.cpu
        loaded_code = check_copy(cpu, image.CODE, image.CODE_LIMIT, code)
        loaded_data = check_copy(cpu, image.SRAM, 0x8000, data)
        check_pair(ids, loaded_code['sha256'], loaded_data['sha256'])
        observed['pre_reset_copy'] = dict(code=loaded_code, runtime_data=loaded_data)
        watches = watch_bytes(code, image.CODE)
        check_watched_memory(cpu, watches)
        with pc_counts(cpu, UC_HOOK_CODE) as counts:
            observed['active_counts'] = counts
            try:
                result = native_boot(h, paths, prior, peer, plan, identity, sites, poll)
            finally:
                del observed['active_counts']
        check_watched_memory(cpu, watches)
        observed['watch'] = {k: dict(pc=hex(pc), size=size, bytes=watches[k].hex(), sha256=digest(watches[k]))
                             for k, (pc, size) in POINTS.items()}
        observed['whole_counts'] = counts.copy()
        return result

    # Only host observation seams in this private module instance. The original
    # stage publisher, boot and hart3 trace execute; no reset method is replaced.
    with patch.object(boot, 'publication', publication), patch.object(boot, 'native_boot', native), \
            patch.object(boot, 'trace_worker', worker_trace):
        baseline = boot.inner(root, stage_dir)

    stage_id = bind_stage_boot(saved_stage_boot, baseline)
    need(all(k in observed for k in ('pre_reset_copy', 'watch', 'whole_counts', 'hart3_counts')),
         'Incomplete same-run coverage')
    primary_hits = closed_counts(observed['whole_counts'], observed['hart3_counts'], baseline['hart3'])
    return dict(schema=SCHEMA, scope=SCOPE, stage_boot=stage_id,
                checked_publication=dict(via=baseline['publication']['via'], **PAIR),
                pre_reset_copy=observed['pre_reset_copy'], watch=observed['watch'],
                primary_pc_hits=primary_hits, hart3_gate=baseline['hart3'], stage_hits=baseline['stage_hits'],
                admission_and_park=dict(admission=baseline['admission'], samples=baseline['parked_samples']))


def run(root):
    return sandbox_run(root, __file__, label='primary-cold-stage', marker=MARKER, schema=SCHEMA, scope=SCOPE,
                       required=(BOOT_FILE,))


def main():
    receipt_cli(__doc__, run, inner, compare_cold_receipt, MARKER)


if __name__ == '__main__':
    main()
