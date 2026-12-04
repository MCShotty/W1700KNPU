"""Host interval oracle for the selected cold ring gate (s2); no device I/O."""

from dataclasses import dataclass
import json
import re
import sys

U32_MAX = (1 << 32) - 1
RAW = (0x80000000, 0xC0000000)
PAGE = 4096
POOL = 16 * 1024 * 1024
SHAPES = ((1024, 208), (512, 208), (512, 24), (512, 24))
CACHE_CELLS = (0x3E904718, 0x3E904714, 0x3E904710, 0x3E90470C, 0x3E904728, 0x3E904724)


def _u32(x):
    if type(x) is not int or not 0 <= x <= U32_MAX:
        raise ValueError("expected uint32")
    return x


def _words(values, size):
    values = tuple(map(_u32, values))
    if len(values) != size:
        raise ValueError(f"expected {size} words")
    return values


def _block(addr, length):
    q = addr // length
    return q * length, (q + 1) * length


def _contains(outer, inner):
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _intersects(a, b):
    return max(a[0], b[0]) < min(a[1], b[1])


def _diagnose(request, page, pool, ranges, counts):
    lo, hi = request
    for ok, code in (
        (hi - lo == 256, "request-size"),
        (_contains(RAW, request), "request-window"),
        (lo % 4 == 0, "request-align"),
        (_contains(page, request), "request-page"),
    ):
        if not ok:
            return code, -1, -1
    for i, count in enumerate(counts):
        if count != SHAPES[i][0]:
            return "tx-count", i, -1
    for i, span in enumerate(ranges):
        if span[0] % PAGE:
            return "ring-align", i, -1
        if not _contains(pool, span):
            return ("pool-low" if span[0] < pool[0] else "pool-end"), i, -1
        if _intersects(span, page):
            return "mailbox", i, -1
        for j, prior in enumerate(ranges[:i]):
            if _intersects(span, prior):
                return "overlap", i, j
    return "ok", -1, -1


def geometry(mailbox, words):
    """(request base, bytes) and (four raw bases, two TX entry count words)."""
    base, size = _words(mailbox, 2)
    words = _words(words, 6)
    request = base, base + size
    page, pool = _block(base, PAGE), _block(base, POOL)
    spans = [(a, a + count * stride) for a, (count, stride) in zip(words[:4], SHAPES)]
    counts = words[4:]
    code, ring, peer = _diagnose(request, page, pool, spans, counts)
    # Only project intervals wholly in the raw window. Translate the *end*,
    # do not apply the base bit pattern to an exclusive end of 0xc0000000.
    return {
        "code": code, "ring": ring, "peer": peer,
        "request": list(request), "pool": list(pool), "mailbox_page": list(page),
        "tx_counts": list(counts), "ranges": [list(r) for r in spans],
        "aliases": [[a - (1 << 30), b - (1 << 30)] if _contains(RAW, (a, b)) else None
                    for a, b in spans],
    }


@dataclass(frozen=True)
class Snapshot:
    active: int
    afault: int
    bfault: int
    closed: int
    request: int
    released: int
    armed: int
    bound: int | None  # externally determined, None = unavailable


def step(action, epoch, tag, mailbox, guard, saved, observed, confirmed):
    """Compare one supplied iteration; no polling, latching, READY, or stores."""
    if action not in ("other", "refresh", "run"):
        raise ValueError("unknown action")
    epoch, tag = _u32(epoch), _u32(tag)
    mailbox = _words(mailbox, 2)
    g = guard
    _words((g.active, g.afault, g.bfault, g.closed, g.request, g.released, g.armed), 7)
    if g.bound is not None and _u32(g.bound) not in (0, 1):
        raise ValueError("bound must be 0, 1, or unavailable")
    saved, observed, confirmed = (None if s is None else _words(s, 6)
                                  for s in (saved, observed, confirmed))
    if bool(tag) != (saved is not None):
        raise ValueError("nonzero tag requires saved raw words; zero tag has none")

    out = {"samples": 0, "geometry": None, "cached_epoch": tag,
           "saved": None if saved is None else list(saved), "events": []}

    def result(code):
        out["code"] = code
        return out

    if any((g.active, g.afault, g.bfault)):
        return result("window-busy-or-fault")
    if not g.closed and (not tag or (g.request, g.released, g.armed) != (tag,) * 3):
        return result("fault-open-state")
    if action == "other":
        return result("window-other")

    refresh = action == "refresh"
    if refresh and (not g.closed or g.bound == 0):
        return result("window-refresh-prerequisite")
    if not refresh and (tag != epoch or g.bound == 0):
        return result("fault-run-prerequisite")
    if g.bound is None:
        return result("unavailable-bound")
    if not epoch:
        return result("unsupported-zero-epoch")
    if observed is None or (refresh and confirmed is None):
        return result("unavailable-samples")

    if not refresh:
        out["samples"] = 1
        return result("run-match" if observed == saved else "fault-run-drift")

    out["samples"] = 2
    if tag == epoch and (observed, confirmed) != (saved, saved):
        return result("fault-refresh-drift")
    out["geometry"] = geometry(mailbox, observed)["code"]
    if out["geometry"] != "ok":
        return result("window-geometry")
    if observed != confirmed:
        return result("window-unstable")
    if tag == epoch:
        return result("refresh-reuse")

    out["saved"] = list(observed)
    values = tuple(a - (1 << 30) for a in observed[:4]) + observed[4:]
    out["events"] = [["save-raw"]]
    out["events"].extend(["write32", a, v] for a, v in zip(CACHE_CELLS, values))
    out["events"].extend([["fence", "iorw", "iorw"], ["write8", 0x3E90472C, 1]])
    out["cached_epoch"] = epoch
    out["events"].append(["cache-epoch", epoch])
    return result("refresh-publish")


def _number(text):
    radix = 16 if text.startswith(("0x", "0X")) else 10
    digits = text[2:] if radix == 16 else text
    if not re.fullmatch(r"[0-9a-fA-F]+" if radix == 16 else r"[0-9]+", digits):
        raise ValueError("expected unsigned decimal/hex")
    return _u32(int(digits.lstrip("0") or "0", radix))


def _sample(args):
    first = next(args)
    if first == "-":
        return None
    # List comprehension allows ordinary StopIteration on a short argv.
    return (_number(first), *[_number(next(args)) for _ in range(5)])


def main(argv):
    args = iter(argv)
    try:
        mode = next(args)
        if mode == "geom":
            data = _words(map(_number, args), 8)
            out = geometry(data[:2], data[2:])
        elif mode == "step":
            action = next(args)
            f = [_number(next(args)) for _ in range(11)]
            bound = next(args)
            g = Snapshot(*f[4:], bound=None if bound == "-" else _number(bound))
            saved, observed, confirmed = [_sample(args) for _ in range(3)]
            if next(args, None) is not None:
                raise ValueError("trailing arguments")
            out = step(action, f[0], f[1], f[2:4], g, saved, observed, confirmed)
        else:
            raise ValueError("unknown mode")
    except (ValueError, StopIteration):
        print("usage: ring_oracle.py geom MB_BASE MB_BYTES B0 B1 B2 B3 TX0 TX1\n"
              "       ring_oracle.py step ACTION EPOCH TAG MB_BASE MB_BYTES ACTIVE AFAULT BFAULT CLOSED"
              " REQUEST RELEASED ARMED BOUND SAVED OBS CONF\n"
              "       ACTION=refresh|run|other; BOUND=0|1|-; SAVED/OBS/CONF: six words each or -",
              file=sys.stderr)
        return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
