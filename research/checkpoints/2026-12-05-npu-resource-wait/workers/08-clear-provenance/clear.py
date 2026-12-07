"""Read-only W26 clear provenance checks.

WAIT.json and RESOURCES.json are *historical reduced summaries*. Matching them
never qualifies a new run or supplies the missing CPU bounds. The walk checker
is a Python primitive for a trusted instruction observer, not a receipt format.
"""

import argparse
import json
import re
from collections.abc import Iterable


RESET_STORE_PC = 0x84000096
ORIGINAL_FIRST_PC = 0x84004F0A
ORIGINAL_RETRY_PC = 0x84004F16
TXCHECK_ENTRY_PC = 0x8400E30E
TXCHECK_STORE_PC = 0x8400E320
GUEST_REPLY_PC = 0x840447BE
DELAY_ENTRY_PC = 0x8400420A
DELAY_ARG = 100
TXCHECK = 32
HISTORICAL_HALFWORDS = 28_672
_COHORTS = ('parent', 'child')
_TOKEN = re.compile(r'[0-9a-f]{64}\Z')


class EvidenceError(ValueError):
    """Missing or inconsistent evidence; no positive proof can be issued."""


def _require(condition, label):
    if not condition:
        raise EvidenceError(label)


def _member(obj, key, label):
    _require(type(obj) is dict and key in obj, label)
    return obj[key]


def _exact(got, expected):
    # JSON booleans/floats must not stand in for instruction counters or IDs.
    return type(got) is type(expected) and (
        all(_exact(a, b) for a, b in zip(got, expected)) and len(got) == len(expected)
        if type(expected) is list else got == expected
    )


def _token(obj, key, label):
    token = _member(obj, key, label)
    _require(type(token) is str and _TOKEN.fullmatch(token) is not None, label)
    return token


def audit_history(wait, resources):
    """Cross-check the s2/s3 original-path reductions, independently per cohort.

    In particular mailbox return 7 is not the guest reply or the bus reply;
    the bus reply in this reduction is after the retry. These are measurements
    reported by those documents, not step-level data for the current guest.
    """
    native = _member(resources, 'native', 'resources.native')
    tx = _member(native, 'txcheck', 'resources.native.txcheck')
    for key, expected in (
        ('operation', TXCHECK), ('entry', TXCHECK_ENTRY_PC),
        ('store_pc', TXCHECK_STORE_PC), ('same_word', False),
    ):
        label = 'resources.native.txcheck.' + key
        _require(_exact(_member(tx, key, label), expected), label)
    incoming = _token(tx, 'incoming', 'txcheck incoming token')
    stored = _token(tx, 'stored', 'txcheck stored token')
    _require(incoming != stored, 'setter input must not substitute for publication')
    _require(_exact(_member(resources, 'exercised', 'resources.exercised'),
                    list(_COHORTS)), 'expected both exercised historical cohorts')

    cohorts = _member(wait, 'cohorts', 'wait.cohorts')
    result = {}
    for name in _COHORTS:
        row = _member(cohorts, name, name)
        before = [
            ['store', RESET_STORE_PC, 'zero'],
            ['builder-read', ORIGINAL_FIRST_PC, 'zero'],
        ]
        chain = [
            ['submit', TXCHECK, 3],
            ['store', TXCHECK_STORE_PC, stored],
            ['guest-reply', TXCHECK, GUEST_REPLY_PC],
            ['mailbox-return', TXCHECK, 7],
            ['wait', DELAY_ENTRY_PC, DELAY_ARG],
            ['builder-read', ORIGINAL_RETRY_PC, stored],
            ['reply', TXCHECK, 3],
        ]
        for key, expected in (
            ('before', before), ('events', chain), ('resident_value', stored),
            ('setter_input', incoming), ('clear_halfwords', HISTORICAL_HALFWORDS),
        ):
            label = f'{name}.{key}'
            _require(_exact(_member(row, key, label), expected), label)
        result[name] = {
            'ordered_reduced_chain_matches': True,
            'historically_reported_clear_halfwords': row['clear_halfwords'],
        }
    return {
        'historical': result,
        'current_generation_verified': False,
        'cpu_clear': 'not established by reduced summaries',
        'missing': ['same-generation instruction observations',
                    'observed W26 loop bounds, store steps and exit',
                    'independent regular pool extent'],
        'device_ownership': 'not established',
        'device_readiness': 'not established',
    }


def verify_clear_walk(*, start: int, stop: int, regular_halfwords: int,
                      retry_step: int, enter_step: int, exit_step: int,
                      stores: Iterable[tuple[int, int, int, int]]) -> int:
    """Check observed coverage, returning the number of executed halfword stores.

    Internal API, not a public JSON schema. Use only with a host observer that
    independently identifies this generation's matched retry, W26 loop entry
    and normal exit, actual loop [start, stop) and regular pool extent. `stores`
    is the complete execution-order stream of loop stores (step, address,
    byte width, value), not a snapshot, inferred list or span-filtered sample.
    This checks the halfword sweep; it does NOT authenticate the observer or
    prove the upstream causal chain or any device-side effect.
    """
    _require(type(start) is int and type(stop) is int and
             0 <= start < stop <= (1 << 32) and not ((start | stop) & 1),
             'invalid observed RV32 halfword bounds')
    _require(type(regular_halfwords) is int and regular_halfwords > 0 and
             stop - start == 2 * regular_halfwords,
             'observed span and independently measured regular pool disagree')
    _require(all(type(i) is int for i in (retry_step, enter_step, exit_step)) and
             0 <= retry_step < enter_step < exit_step and
             exit_step - enter_step >= regular_halfwords,
             'observed interval cannot contain the sweep')

    previous = enter_step - 1
    expected_address = start
    for event in stores:
        _require(type(event) is tuple and len(event) == 4 and
                 all(type(i) is int for i in event), 'invalid store observation')
        step, address, width, value = event
        _require(previous < step < exit_step, 'store outside ordered loop execution')
        _require(address == expected_address and address < stop,
                 'missing, repeated or out-of-bounds halfword store')
        _require(width == 2 and value == 0, 'not a zero halfword store')
        previous, expected_address = step, expected_address + 2
    _require(expected_address == stop, 'loop did not cover the observed span')
    return (expected_address - start) // 2


def _object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def read_json(path):
    with open(path, 'r', encoding='utf-8') as file:
        return json.load(file, object_pairs_hook=_object)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('wait', help='historical WAIT.json')
    parser.add_argument('resources', help='historical RESOURCES.json')
    args = parser.parse_args(argv)
    try:
        result = audit_history(read_json(args.wait), read_json(args.resources))
    except EvidenceError as exc:
        print(json.dumps({'historical': 'unverified', 'reason': str(exc)}))
        return 1
    except (OSError, UnicodeError, ValueError, RecursionError):
        print(json.dumps({'historical': 'unverified', 'reason': 'unreadable JSON evidence'}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0  # Historical cross-check only; see cpu_clear in the JSON result.


if __name__ == '__main__':
    raise SystemExit(main())
