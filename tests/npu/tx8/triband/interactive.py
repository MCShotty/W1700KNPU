"""Replay TXQ selections, not RF latency. Each row is one scheduling burst.
Both arms use the same arrivals and background demand. Single-stream
profiles supply fixed backlogs. Mixed trials feed each decision into the
next observation by adding queued frames to the selected band.
"""

from itertools import pairwise
from statistics import mean

HZ = 250
MASK = 0xF9
CLASSES = (2, 3, 3, 2, 1, 1, 0, 0)


def workloads():
    # Four phases alternate the congested high band every 800 ms. A
    # repeatable disturbance adds small counter variation between frames.
    for name, tid, hz, size in (
        ("game_be", 0, 60, 128),
        ("game_vi", 4, 90, 144),
        ("game_128", 0, 128, 144),
        ("game_240", 0, 240, 128),
        ("call_audio", 6, 50, 218),
        ("call_video", 5, 30, 1200),
        ("background", 1, 60, 1400),
        ("continuous_be", 0, 1000, 1500),
    ):
        events = []
        for i in range(hz * 32 // 10):
            tick = i * HZ // hz
            busy = 80 + (i * 7) % 15
            clear = 2 + i % 3
            loads = (12, busy, clear) if (tick // 200) % 2 else (12, clear, busy)
            events.append((1000 + tick, tid, loads))
        yield name, size, hz, events


def replay(init, choose):
    report = {}
    for name, size, hz, events in workloads():
        result = {"frame_bytes": size, "tid": events[0][1], "rate_hz": hz, "bursts": len(events)}
        for mode, mask in (("static", 0), ("adaptive", MASK)):
            init(1, 2, mask)
            selected = []
            observed = []
            for at, tid, loads in events:
                band = choose(at, tid, *loads)
                assert band in (1, 2)
                if not mask:
                    assert band == 1 + (tid & 1)
                selected.append(band)
                observed.append(loads[band])
            result[mode] = {
                "mean_selected_outstanding": round(mean(observed), 3),
                "changes": sum(a != b for a, b in pairwise(selected)),
                "busy_selections": sum(n >= 80 for n in observed),
                "band_5": selected.count(1),
                "band_6": selected.count(2),
            }
        report[name] = result
    return report


def mixed(init, choose, seed=7581, game_hz=60):
    """Concurrent burst arrivals with variable background load and service.

    Background demand and service grants repeat exactly in the two runs.
    Selected interactive bursts join the chosen backlog for subsequent
    decisions. Counts are abstract frames, not RF time or application RTT.
    """
    import random

    rng = random.Random(seed)
    duration = HZ * 8
    events = []
    for tid, hz, width in ((0, game_hz, 1), (6, 50, 1), (5, 30, 6)):
        for i in range(hz * 8):
            at = i * HZ // hz + rng.choice((0, 0, 0, 1))
            events.append((at, tid, width if width == 1 else rng.randint(3, 9)))
    arrivals = [[] for _ in range(duration)]
    for at, tid, width in sorted(events):
        arrivals[at].append((tid, width))
    background = []
    busy, next_change = 1, 0
    for tick in range(duration):
        if tick >= next_change:
            busy = 3 - busy
            next_change += rng.randint(19, 180)
        background.append(
            [
                (rng.randint(13, 24) if b == busy else rng.randint(3, 15), rng.randint(14, 22))
                for b in (1, 2)
            ]
        )

    result = {}
    for name, mask in (("static", 0), ("adaptive", MASK)):
        init(1, 2, mask)
        backlog = [0, 0, 0]
        counts = {t: [] for t in (0, 5, 6)}
        last, moves = {}, []
        for tick in range(duration):
            for b, (demand, grant) in enumerate(background[tick], 1):
                backlog[b] = max(0, backlog[b] + demand - grant)
            for tid, width in arrivals[tick]:
                band = choose(4096 + tick, tid, *backlog)
                assert band in (1, 2)
                if tid in last and last[tid][0] != band:
                    if last[tid][1] is not None:
                        assert tick - last[tid][1] >= 63
                    moves.append(tick)
                if tid not in last or last[tid][0] != band:
                    initial = tid not in last and band == 1 + (tid & 1)
                    last[tid] = band, None if initial else tick
                counts[tid].append(backlog[band])
                backlog[band] += width
        result[name] = {
            "changes": len(moves),
            "bursts": len(events),
            "frames": sum(width for _, _, width in events),
            "by_tid": {
                str(t): {"mean": round(mean(ns), 3), "p95": sorted(ns)[(95 * len(ns) - 1) // 100]}
                for t, ns in counts.items()
            },
        }
    return result


def sensitivity(init, choose):
    """Vary game cadence, jitter and background service on the native C extracts."""
    runs = [
        mixed(init, choose, seed, hz)
        for hz in (60, 128, 144, 240)
        for seed in (17, 353, 3991, 8463, 42132, 200703, 711990, 1418922)
    ]
    stats = {}
    for tid in ("0", "5", "6"):
        rows = [tuple(r[k]["by_tid"][tid] for k in ("static", "adaptive")) for r in runs]
        stats[tid] = {
            "mean_improved": sum(a["mean"] > b["mean"] for a, b in rows),
            "p95_improved": sum(a["p95"] > b["p95"] for a, b in rows),
            "p95_equal": sum(a["p95"] == b["p95"] for a, b in rows),
            "p95_worse": sum(a["p95"] < b["p95"] for a, b in rows),
            "mean_of_p95": [round(mean(r[k]["p95"] for r in rows), 2) for k in (0, 1)],
        }
    return {
        "runs": len(runs),
        "game_hz": [60, 128, 144, 240],
        "bursts_per_mode": sum(r["static"]["bursts"] for r in runs),
        "frames_per_mode": sum(r["static"]["frames"] for r in runs),
        "by_tid": stats,
    }


def verify(init, choose):
    profiles = replay(init, choose)
    for name, data in profiles.items():
        if name in ("background", "continuous_be"):
            assert data["adaptive"] == data["static"]
        else:
            assert data["adaptive"]["changes"] == 3
            assert data["adaptive"]["busy_selections"] < data["static"]["busy_selections"]
    together = mixed(init, choose)
    for tid, row in together["adaptive"]["by_tid"].items():
        assert row["mean"] < together["static"]["by_tid"][tid]["mean"]
    return {
        "profiles": profiles,
        "mixed": together,
        "scope": "Modeled host backlog at TXQ selection. No RF or latency measurement.",
    }
