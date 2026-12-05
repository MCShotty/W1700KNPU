"""Bind the W30 loader captures and shared repeat using read-only evidence."""

import loader


CODE_BASE = 0x84000000
ISLAND = (0x8405C800, 0x8405D000)
SITES = {
    "band": (0x8400DCC2, "band_line"),
    "store": (0x8400DAD4, "flag_store"),
    "first": (0x8400DAE0, "flag_read"),
    "second": (0x8400DB0A, "flag_read"),
    "third": (0x8400DB0E, "flag_read"),
}
SECTIONS = {
    ".sc_band0": (0x8400DCC0, 26),
    ".sc_force": (0x8400DACE, 100),
    ".sc_routes": (0x8405C800, 216),
    ".sc_text": (0x8405C8D8, 28),
}


def _check_loader_report(report, obs):
    # obs has already been checked against the individual captures and PAIR.
    links = {"device_io", "observer", "pair", "physical", "previous",
             "raw_data_descriptor_offset", "source"}
    loader._fields(report, links | {"cases"}, "LOADER.json")
    for key in sorted(links):
        loader._same(report[key], obs[key], f"LOADER.json.{key}")
    loader._fields(report["cases"], loader.CASES, "LOADER.json.cases")
    fields = ("copied", "input_code", "input_data", "measurements", "published_data")
    for number, case in enumerate(loader.CASES, 1):
        row = obs["cases"][case]
        loader._same(row["run_id"], f"w30-loader-{number:02d}-{case}", f"{case} run ID")
        loader._same(report["cases"][case], {key: row[key] for key in fields},
                     f"LOADER.json.cases.{case}")


def _check_data_roles(obs):
    cases = obs["cases"]
    uninitialized = {row[key] for row in cases.values() for key in ("input_data", "before_data")}
    initialized = {cases[case]["published_data"] for case in ("candidate", "previous")}
    loader._need(len(initialized) == 2 and not (initialized & uninitialized),
                 "W30/W29 initialized DATA must be distinct from raw and before DATA")


def _different(left, right):
    loader._need(len(left) == len(right), "CODE comparison length mismatch")
    return sum(a != b for a, b in zip(left, right))


def _check_code_delta(build, child, parent):
    loader._same(build["replacement_sites"],
                 {name: dict(pc=pc, resume=pc + 4, leaf=leaf)
                  for name, (pc, leaf) in SITES.items()}, "PAIR.build.replacement_sites")
    loader._fields(build["sections"], SECTIONS, "PAIR.build.sections")
    for name, (pc, size) in SECTIONS.items():
        start = pc - CODE_BASE
        loader._same(build["sections"][name],
                     dict(pc=pc, bytes=size, sha256=loader._sha(child[start:start + size])),
                     f"W30 CODE section {name}")

    island_start, island_end = (pc - CODE_BASE for pc in ISLAND)
    loader._need(not any(parent[island_start:island_end]), "W29 CODE island is not zero")
    allowed = []
    for name, (pc, _) in SITES.items():
        start, end = pc - CODE_BASE, pc - CODE_BASE + 4
        loader._same(_different(child[start:end], parent[start:end]), 4,
                     f"{name} stationary CODE drift")
        allowed.append((start, end))
    for name in (".sc_routes", ".sc_text"):
        pc, size = SECTIONS[name]
        start = pc - CODE_BASE
        allowed.append((start, start + size))

    # Check every gap, including the rest of the reserved island and file tail.
    cursor = 0
    for start, end in sorted(allowed):
        loader._need(child[cursor:start] == parent[cursor:start], "unexpected W30 CODE drift")
        cursor = end
    loader._need(child[cursor:] == parent[cursor:], "unexpected W30 CODE drift at tail")
    measured = _different(child, parent)
    loader._same(measured, 225, "W30 vs W29 CODE drift count")
    loader._same(build["different_code_bytes"], measured, "PAIR.build.different_code_bytes")
    return measured


def _check_shared_repeat(child, repeated_row):
    filename, size = loader.FILES["copied"]
    captured = loader._read(loader._env("W30_CAPTURE") / "repeated" / filename, size, exact=True)
    shared = loader._read(loader._env("W30_REPEAT_CODE"), size, exact=True)
    loader._need(shared == captured == child, "shared repeated CODE differs from capture or W30 CODE")
    loader._same(loader._sha(shared), repeated_row["copied"], "shared repeat capture digest")


def check():
    """Require the measured artifacts; return only JSON-safe audit counts and flags."""
    # Reuse the original per-file audit with its W29 pin and refusal checks.
    result = loader.check()
    try:
        # These are the same assigned read-only files; use their reported links
        # to reconcile the second summary and bind the full-file drift checks.
        here = loader._env("W30_HERE")
        pair, pair_sha = loader._json(here / "PAIR.json")
        obs, _ = loader._json(here / "LOADER_OBS.json")
        report, _ = loader._json(here / "LOADER.json")
        loader._same(obs["pair"], pair_sha, "LOADER_OBS pair link")
        _check_loader_report(report, obs)
        _check_data_roles(obs)

        build = pair["build"]
        identities = dict(child=build["code"], parent=build["parent_code"],
                          shipping=pair["loader"]["rows"]["parent"]["code"])
        code = {}
        for role, name in loader.CODE_ENVS.items():
            code[role] = loader._read(loader._env(name), loader.CODE_LEN, exact=True)
            loader._same(loader._sha(code[role]), identities[role], f"{name} SHA-256")
        child, parent, shipping = (code[role] for role in ("child", "parent", "shipping"))
        _check_shared_repeat(child, obs["cases"]["repeated"])
        drift = dict(w30_vs_w29=_check_code_delta(build, child, parent),
                     w30_vs_shipping=_different(child, shipping),
                     w29_vs_shipping=_different(parent, shipping))
    except (KeyError, TypeError, RecursionError) as exc:
        raise loader.EvidenceError("invalid or incomplete W30 loader audit metadata") from exc
    return dict(result, code_drift=drift, shared_repeat_equal=True,
                raw_and_initialized_data_distinct=True)
