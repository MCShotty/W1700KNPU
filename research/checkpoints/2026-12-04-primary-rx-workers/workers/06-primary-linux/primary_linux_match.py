#!/usr/bin/env python3
"""Match selected and source primary RX on the same offline r7 Linux singleton path."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import primary_linux_checks as c
from primary_linux_match_core import NAMES, bind, digest

HEADS, MARKERS = (37, 511), (0, 1)
POLL_CASES = [('unowned', 'posted', 'retained'), ('active_done', 'posted', 'retained'),
              ('pre_owner', 'posted', 'retained'), ('published', 'posted', 'skb'),
              ('published', 'no-credit', 'retained'), ('published', 'no-buffer', 'retained')]


def _readback(polls, marker):
    c.need([(p['cut'], p['mode'], p['result']) for p in polls] == POLL_CASES,
           'Missing Linux retention controls or positive published/posted poll')
    skb, = (p['skb'] for p in polls if p['result'] == 'skb')
    eth = bytes.fromhex(skb['ethernet_hex'])
    c.need(eth == c.wire(marker)[c.PULL:] and skb['ethernet_sha256'] == digest(eth),
           'Native Linux Ethernet readback does not match the independent stimulus oracle')
    return eth


def verify(primary_cache=None):
    """Authenticate both complete published pairs, then run the matched qualification."""
    from primary_views import HERE, NAMES as INPUT_NAMES, get, inputs

    c.need(INPUT_NAMES == NAMES, 'Unexpected primary_views order')
    receipt = get(HERE / 'PRIMARY_PAIR.json')
    views = bind(inputs(primary_cache), receipt)

    from primary_linux_match_rv import capture
    from primary_linux_host import HostFrontier

    trials, seen = [], {m: set() for m in MARKERS}
    with TemporaryDirectory(prefix='primary-linux-match-') as tmp:
        host = HostFrontier(Path(tmp))
        for head in HEADS:
            for marker in MARKERS:
                captures = []
                for view in views:
                    try:
                        captures.append(capture(view, head, marker))
                    except Exception as exc:
                        raise c.HandoffError(f'{view.name} RV32 head={head} marker={marker}: {exc}') from exc
                (old_cuts, old_rv), (new_cuts, new_rv) = captures
                c.need(old_cuts == new_cuts and old_rv['effects'] == new_rv['effects'],
                       f'Selected/primary byte cuts or target actions differ at head={head}, marker={marker}')
                host_rows = []
                for view, (cuts, rv) in zip(views, captures, strict=True):
                    try:
                        # Replay THIS execution's cuts, not the comparator's and not a generated slot.
                        polls = host.exercise(head, marker, cuts)
                        seen[marker].add(_readback(polls, marker))
                    except Exception as exc:
                        raise c.HandoffError(f'{view.name} ARM64 head={head} marker={marker}: {exc}') from exc
                    host_rows.append(polls)
                    trials.append(dict(view=view.name, head=head, host_wrap=head == 511, marker=marker,
                                       rv32=rv, linux=polls))
                c.need(host_rows[0] == host_rows[1], f'Linux witnesses differ at head={head}, marker={marker}')
        arm64 = dict(build=host.build.identity, mapped_code=host.mapped_identity)
    c.need(all(len(v) == 1 for v in seen.values()) and seen[0] != seen[1],
           'Markers are not stable and distinct across both heads and both images')
    return dict(scope='offline lane-0 primary function to r7 ARM64 Linux handoff call',
                input_origin='two synthetic singleton markers in a routine-local primary FIFO',
                real_client=False, irq_injected=False, physical=False, cold_boot=False,
                mac80211_acceptance=False, refill_executed=False, production_selected=False,
                loader_origin='pinned published cache' if primary_cache is not None else 'reproduced checked-loader publication',
                loader_receipt_binary_sha256=receipt['loader']['binary'],
                loader_views={v.name: dict(code=digest(v.code), loader_live_data=digest(v.data),
                                           worker_entry=v.entry, worker_sha256=v.body_sha256,
                                           worker_bytes=sum(op.size for op in v.body)) for v in views},
                arm64=arm64, marker_ethernet_sha256={m: digest(next(iter(v))) for m, v in seen.items()}, trials=trials)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--primary-cache', '--cache', type=Path,
                   help='primary_views published cache with selected/{CODE,DATA} and primary/{CODE,DATA}')
    args = p.parse_args()
    print(json.dumps(verify(args.primary_cache), indent=2))


if __name__ == '__main__':
    main()
