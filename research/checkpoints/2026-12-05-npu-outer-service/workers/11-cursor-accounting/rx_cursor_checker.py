"""Check the software cursor and index accounting of completed RX calls.

The public API takes JSON-shaped Python values (see README.md). The oracle
reduces independently supplied offers to a consumed prefix, then partitions
that prefix into publication groups. It never executes the candidate or takes
branch decisions from its observations.
"""

import argparse
import json
import random
import sys

SOURCE_SIZE = 1024
BATCH_SIZE = 8
BUDGET_CAP = 128
U32_MAX = (1 << 32) - 1


class TraceError(ValueError):
    """Malformed or unsupported input fixture, not a candidate mismatch."""


def _object(value, keys, path):
    if type(value) is not dict or set(value) != set(keys):
        raise TraceError(f"{path}: expected an object with keys {', '.join(keys)}")
    return value


def _array(value, path, length=None):
    if type(value) is not list or (length is not None and len(value) != length):
        size = "" if length is None else f" of length {length}"
        raise TraceError(f"{path}: expected an array{size}")
    return value


def _uint(value, maximum, path):
    if type(value) is not int or not 0 <= value <= maximum:
        raise TraceError(f"{path}: expected an integer in 0..{maximum}")
    return value


def _initial_state(trace):
    sizes = _array(trace["band_sizes"], "trace.band_sizes", 2)
    state = _object(trace["initial"], ("rx_next", "rx_last", "out_next"), "trace.initial")
    for band, size in enumerate(sizes):
        if _uint(size, U32_MAX + 1, f"trace.band_sizes[{band}]") == 0:
            raise TraceError(f"trace.band_sizes[{band}]: size must be positive")
    for field in state:
        path = f"trace.initial.{field}"
        for i, value in enumerate(_array(state[field], path, 2)):
            if field == "rx_last" and value is None:
                continue  # No prior index observation is known for this ring.
            maximum = sizes[i] - 1 if field == "out_next" else SOURCE_SIZE - 1
            _uint(value, maximum, f"{path}[{i}]")
    return state["rx_next"][:], state["rx_last"][:], state["out_next"][:]


def _call(raw, path):
    _object(raw, ("ring", "budget", "ready"), path)
    ring = _uint(raw["ring"], 1, f"{path}.ring")
    budget = _uint(raw["budget"], U32_MAX, f"{path}.budget")
    ready = _array(raw["ready"], f"{path}.ready")
    if len(ready) > SOURCE_SIZE:
        raise TraceError(f"{path}.ready: at most {SOURCE_SIZE} distinct source slots")
    for i, raw_step in enumerate(ready):
        where = f"{path}.ready[{i}]"
        step = _array(raw_step, where)
        if not step or not (
            (step[0] == "ok" and len(step) == 2)
            or (step[0] == "no_id" and len(step) == 1)
            or (step[0] == "refused" and len(step) in (1, 2))
        ):
            raise TraceError(f"{where}: expected ['ok', band], ['no_id'], or ['refused', (optional band)]")
        if len(step) == 2:
            _uint(step[1], 1, f"{where}[1]")
    return ring, budget, ready


def predict(trace):
    """Return expected completed-call records; raise TraceError for invalid stimuli.

    Only the supplied trace determines the result. The input is not modified.
    """
    _object(trace, ("band_sizes", "initial", "calls"), "trace")
    rx_next, rx_last, out_next = _initial_state(trace)
    sizes = trace["band_sizes"]
    unread = [[], []]
    records = []
    for n, raw in enumerate(_array(trace["calls"], "trace.calls")):
        path = f"trace.calls[{n}]"
        ring, budget, ready = _call(raw, path)
        carry = unread[ring]
        if ready[:len(carry)] != carry:
            raise TraceError(f"{path}.ready: must start with ring {ring}'s unread offer suffix")

        # Zero underflows on the first successful attempt. An immutable ready
        # snapshot (with no within-call reuse) bounds even this case.
        eligible = ready[:min(budget, BUDGET_CAP)] if budget else ready
        consumed = next((i for i, step in enumerate(eligible, 1) if step[0] != "ok"),
                        len(eligible))
        unread[ring] = ready[consumed:]

        start = rx_next[ring]
        band_byte = 0
        events = []
        for base in range(0, consumed, BATCH_SIZE):
            end = min(base + BATCH_SIZE, consumed)
            advances = [0, 0]
            for step in eligible[base:end]:
                if len(step) == 2:
                    band_byte = step[1]
                if step[0] == "ok":
                    advances[band_byte] += 1
            out_next = [(cursor + count) % size
                        for cursor, count, size in zip(out_next, advances, sizes)]
            rx_last[ring] = (start + end - 1) % SOURCE_SIZE
            events.append(["rx_index", ring, rx_last[ring]])
            if sum(advances):
                # The outer caller supplies one band byte and the group's total
                # success count. Posting samples that band's software cursor;
                # it does not add the argument to the cursor or signal retirement.
                events.append(["publish", band_byte, sum(advances)])
                events.append(["out_index", band_byte, out_next[band_byte]])

        rx_next[ring] = (start + consumed) % SOURCE_SIZE
        events.append(["rx_save", ring, rx_next[ring]])
        records.append({
            "state": {"rx_next": rx_next[:], "rx_last": rx_last[:], "out_next": out_next[:]},
            "events": events,
            "returned": 1 if consumed else 0,
        })
    return records


def _compare(expected, observed, path, differences):
    # Strict types: a JSON true or 1.0 is not the integer status word 1.
    if type(expected) is not type(observed):
        differences.append(f"{path}: expected {type(expected).__name__}, got {type(observed).__name__}")
    elif type(expected) is dict:
        for key, value in expected.items():
            if key not in observed:
                differences.append(f"{path}.{key}: missing")
            else:
                _compare(value, observed[key], f"{path}.{key}", differences)
        for key in observed:
            if key not in expected:
                differences.append(f"{path}.{key}: unexpected field")
    elif type(expected) is list:
        if len(expected) != len(observed):
            differences.append(f"{path}: expected {len(expected)} entries, got {len(observed)}")
        for i, (want, got) in enumerate(zip(expected, observed)):
            _compare(want, got, f"{path}[{i}]", differences)
    elif expected != observed:
        differences.append(f"{path}: expected {expected!r}, got {observed!r}")


def check(trace, observed):
    """Compare independent candidate records with the oracle. [] means match.

    Bad stimuli raise TraceError; missing, extra, malformed or unequal
    observations yield path-qualified differences. Observations never become
    the initial state for later calls in the oracle.
    """
    differences = []
    _compare(predict(trace), observed, "observation", differences)
    return differences


def generate(seed=0, extra_calls=12):
    """Build a reproducible stimulus plan without executing the oracle or candidate.

    The fixed prefix exercises both wraps, mixed full batches, idle after a
    full batch, refusal after a full batch, and resumption of its unread input.
    A seeded tail varies run lengths, rings, budgets, and stop reasons. Even
    the largest built-in plan needs no reuse of previously used storage slots.
    """
    _uint(seed, U32_MAX, "seed")
    _uint(extra_calls, 16, "extra_calls")
    rng = random.Random(seed)
    calls = []

    def add(ring, budget, ready):
        calls.append({"ring": ring, "budget": budget, "ready": ready})

    def ok(*bands):
        return [["ok", band] for band in bands]

    add(1, 0, [])
    add(0, 20, ok(0, 0, 1, 0, 1, 1, 1, 0))  # Exactly one full batch, then empty.
    add(0, 20, [])
    add(0, 20, ok(1, 1, 0, 0, 0, 1, 0, 1) + [["refused"]] + ok(1, 0))
    add(1, 1, ok(0))                          # Shares the per-band cursor, not RX cursor.
    add(0, 2, ok(1, 0))                       # Unread suffix after the refusal.
    add(1, 4, [["no_id"]])                    # Indexed, even with no handoff.
    add(1, 3, [])

    for _ in range(extra_calls):
        ring = rng.randrange(2)
        budget = rng.choice((0, 1, 6, 7, 8, 9, 16, 128, 255))
        length = rng.randrange(min(budget or 18, 18) + 1)
        band = rng.randrange(2)
        ready = []
        for _ in range(length):
            ready.append(["ok", band])
            if rng.randrange(4) == 0:
                band = 1 - band
        if ready and rng.randrange(3) == 0:
            ready[-1] = [rng.choice(("refused", "no_id"))]
        add(ring, budget, ready)

    return {
        "band_sizes": [512, 1024],
        "initial": {"rx_next": [1019, 73], "rx_last": [1018, 72], "out_next": [509, 1023]},
        "calls": calls,
    }


def _load(path):
    def object_without_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{path}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    with open(path, encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=object_without_duplicates)


def main(argv=None):
    """CLI: generate or predict to stdout; check exits 0/1/2 (match/mismatch/error)."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate", help="emit a deterministic input plan")
    gen.add_argument("--seed", type=int, default=0)
    gen.add_argument("--extra-calls", type=int, default=12)
    commands.add_parser("predict", help="emit oracle records for inspection").add_argument("trace")
    verify = commands.add_parser("check", help="compare candidate records with a plan")
    verify.add_argument("trace")
    verify.add_argument("observed")
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            result = generate(args.seed, args.extra_calls)
        elif args.command == "predict":
            result = predict(_load(args.trace))
        else:
            differences = check(_load(args.trace), _load(args.observed))
            if differences:
                print("\n".join(differences), file=sys.stderr)
                return 1
            print("PASS: software accounting matches; engine completion is not checked.")
            return 0
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
