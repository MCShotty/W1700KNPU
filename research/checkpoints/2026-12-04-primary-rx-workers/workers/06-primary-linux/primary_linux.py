#!/usr/bin/env python3
"""Executable offline post-primary singleton qualifier. See PRIMARY_LINUX.md."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from primary_linux_checks import HandoffError, need


def verify(cache=None, *, baseline='selected'):
    """Run two recognized Linux loader views; return a JSON-compatible report."""
    need(baseline in ('selected', 'reader'), 'Unknown baseline')
    from stage_views import NAMES, inputs
    from primary_linux_rv import WORK, WORK_END, capture, r
    from primary_linux_host import HostFrontier

    views = inputs(cache)
    names = (baseline, 'consumer')
    chosen = {name: views[NAMES.index(name)] for name in names}
    body = [code[WORK-r.CODE:WORK_END-r.CODE] for code, _ in chosen.values()]
    need(len(body[0]) == WORK_END-WORK and body[0] == body[1], 'Public primary bytes differ between views')
    pins = {name: dict(code=sha256(pair[0]).hexdigest(), loader_live_data=sha256(pair[1]).hexdigest())
            for name, pair in chosen.items()}
    results, witnessed = [], {0: set(), 1: set()}
    with TemporaryDirectory(prefix='primary-linux-') as tmp:
        host = HostFrontier(Path(tmp))
        for name in names:
            for head in (37, 511):
                for marker in (0, 1):
                    try:
                        cuts, rv32 = capture(views, name, head, marker)
                        polls = host.exercise(head, marker, cuts)
                        received = [row['skb']['ethernet_sha256'] for row in polls if row['result'] == 'skb']
                        need(len(received) == 1, 'Expected exactly one successful post-publication poll')
                    except Exception as exc:
                        raise HandoffError(f'{name} host head={head}, marker={marker}: {exc}') from exc
                    witnessed[marker].update(received)
                    results.append(dict(view=name, host_head=head, host_wrap=head == 511,
                                        marker=marker, rv32=rv32, linux=polls))
        host_identity = dict(build=host.build.identity, mapped_code=host.mapped_identity)
    need(all(len(s) == 1 for s in witnessed.values()) and witnessed[0] != witnessed[1],
         'Readback did not preserve two distinct markers consistently across views and head positions')
    return dict(input_origin='synthetic singleton seeded into the primary FIFO',
                scope='offline RV32 primary entry to r7 ARM64 consumer call frontier',
                real_client=False, physical=False, irq_injected=False, mac80211_acceptance=False,
                loader_views=pins, primary_body_sha256=sha256(body[0]).hexdigest(), arm64=host_identity,
                marker_ethernet_sha256={i: next(iter(s)) for i, s in witnessed.items()}, trials=results)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache', type=Path, help='checked stage_views cache root (all three CODE/DATA pairs)')
    p.add_argument('--baseline', choices=('selected', 'reader'), default='selected',
                   help='authenticated comparator; the other run is always consumer')
    args = p.parse_args()
    print(json.dumps(verify(args.cache, baseline=args.baseline), indent=2))


if __name__ == '__main__':
    main()
