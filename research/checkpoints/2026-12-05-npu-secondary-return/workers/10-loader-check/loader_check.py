#!/usr/bin/env python3
"""Read-only verifier for the public checked-loader receipts and local bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

BASE, NC, ND, DESC = 0x84000000, 1099244, 25728, 25600
RX = (2214936622, 2214936626, 2214936628)
BODY = "5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"
COHORTS = ("child", "parent", "selected")
KINDS = ("code", "raw_data", "runtime_data")
CASES = ("candidate", "corrupt-data-payload", "mixed-code", "mixed-data",
         "new-code-parent-data", "parent-code-new-data", "previous", "repeated")
SUCCESS = {"candidate": "child", "previous": "parent", "repeated": "child"}
META = ("observer", "pair", "previous", "source")
LENGTHS = dict(before_code=NC, copied=NC, input_code=NC,
               before_data=ND, published_data=ND, input_data=ND)
OK = dict(checked_pair=True, copies=2, exposed=True, io_reads=19, io_writes=14,
          module_pins=1, published=True, random_calls=1, requests=2, result=0)
DENIED = dict(checked_pair=False, copies=0, exposed=False, io_reads=0, io_writes=0,
              module_pins=0, published=False, random_calls=0, requests=2, result=-22)


def cohort(code, raw_data, runtime_data):
    return dict(code=code, raw_data=raw_data, runtime_data=runtime_data)


# s2/s3 plus the selected CODE/runtime DATA identities in s4.
W26 = dict(
    schema="w26-loader-v1",
    pair="f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550",
    previous="489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d",
    observer="eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878",
    source="44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66",
    before_code="f24e24803551a1a495ea0bb275f65ec3e816228309294920b00025d98e0a6279",
    before_data="ca9861ac7e74993aa383813f229e545c71bfb289d7a21ed317d57fba59add033",
    child=cohort("633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
                 "3de0d8cfec590bbf80f9b7bb53000721283389e132aa39954a7c1465c7524157",
                 "041661a3c89871200062ccc108a4bd7e05e33215f81e113bb78101d7e6c2378d"),
    parent=cohort("f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1",
                  "0eaeedba6c7039e4a7159d637b131645d576fcf0530165eee61dca47425dd149",
                  "191d83a05f5ce7172ff3102571d9e951b30e101fe536c14c866dfb31acfbac79"),
    selected=cohort("3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
                    "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
                    "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"),
    damaged_data="3eb2c09df350f77e741938879be10d37715586162e234326a67b87d91ffcc874",
    run_ids={c: f"w26-loader-{i:02d}-{c}" for i, c in enumerate(CASES, 1)},
)
ORDERING = dict(
    pair=W26["pair"], physical=False,
    previous="591e242991a604b50f5417a53474a9199a86f0fd176569e0d9e8d5bfbc7d9cb6",
    first_fence=RX[0], owner_store=RX[1], second_fence=RX[2],
    cohorts={k: dict(code=W26[k]["code"], runtime_data=W26[k]["runtime_data"],
                     fence_body=BODY) for k in COHORTS},
)


def require(ok, where):
    if not ok:
        raise ValueError(where)


def obj(value, where, keys=None):
    require(type(value) is dict, f"{where}: expected object")
    if keys is not None:
        require(value.keys() == set(keys), f"{where}: wrong fields")
    return value


def exact(got, want, where):
    if type(want) is dict:
        obj(got, where, want)
        for k, v in want.items():
            exact(got[k], v, f"{where}.{k}")
    else:
        require(type(got) is type(want) and got == want, f"{where}: expected {want!r}")


def image_specs(p):
    specs = {f"{c}.{k}": (p[c][k], NC if k == "code" else ND)
             for c in COHORTS for k in KINDS}
    return dict(specs, damaged_data=(p["damaged_data"], ND))


def check_pins(p):
    for c in COHORTS:
        obj(p[c], c + " pins", KINDS)
    for k, h in [(k, p[k]) for k in META + ("before_code", "before_data")] + [
            (k, spec[0]) for k, spec in image_specs(p).items()]:
        require(type(h) is str and re.fullmatch(r"[0-9a-f]{64}", h), f"{k}: bad SHA-256 pin")
    ids = obj(p["run_ids"], "run IDs", CASES).values()
    require(all(type(s) is str and s.strip() for s in (*ids, p["schema"])) and
            len(set(ids)) == len(CASES), "empty/duplicate run IDs or invalid schema")
    require(len({p[c]["code"] for c in COHORTS}) == 3 and
            len({p[c]["raw_data"] for c in COHORTS} | {p["damaged_data"]}) == 4,
            "aliased cohort CODE or raw DATA pins")
    for c in COHORTS:
        require(p[c]["raw_data"] != p[c]["runtime_data"], f"{c}: raw/runtime DATA alias")
    for c in ("child", "parent"):
        require(p[c]["code"] != p["before_code"] and p[c]["runtime_data"] != p["before_data"],
                f"{c}: purported success leaves a destination unchanged")


def w27_profile(pins):
    fields = "pair observer source schema run_ids child damaged_data before_code before_data".split()
    p = dict(W26, **obj(pins, "W27 pins", fields))
    p.update(previous=W26["pair"], parent=W26["child"])
    check_pins(p)
    require(p["schema"] != W26["schema"] and p["pair"] not in (W26["pair"], W26["previous"])
            and set(p["run_ids"].values()).isdisjoint(W26["run_ids"].values())
            and p["child"]["code"] not in {W26[c]["code"] for c in COHORTS},
            "W27 reuses historical generation identity")
    return p


def cases(doc, where):
    return obj(obj(doc, where).get("cases"), where + ".cases", CASES)


def verify_geometry(obs, public):
    for doc, label in ((obs, "LOADER_OBS"), (public, "LOADER")):
        exact(obj(doc, label).get("raw_data_descriptor_offset"), DESC, label + ".descriptor_offset")
    for name, row in cases(obs, "LOADER_OBS").items():
        exact(obj(row, name).get("lengths"), LENGTHS, name + ".lengths")


def omit(d, *skip):
    return {k: v for k, v in d.items() if k not in skip}


def verify_outcomes(obs, public, p):
    check_pins(p)
    ob, pub = cases(obs, "LOADER_OBS"), cases(public, "LOADER")
    header = dict({k: p[k] for k in META}, physical=False,
                  device_io="mocked by checked Linux C harness")
    exact(omit(public, "cases", "raw_data_descriptor_offset"), header, "LOADER")
    exact(omit(obs, "cases", "raw_data_descriptor_offset"),
          dict(header, schema=p["schema"], production_selected=False,
               fixture="healthy-initialized-cpu-owned"), "LOADER_OBS")
    cross = {"corrupt-data-payload": ("child", None), "mixed-code": ("child", "selected"),
             "mixed-data": ("selected", "child"), "new-code-parent-data": ("child", "parent"),
             "parent-code-new-data": ("parent", "child")}
    for name in CASES:
        good = name in SUCCESS
        c, d = (SUCCESS[name], SUCCESS[name]) if good else cross[name]
        expected = dict(input_code=p[c]["code"], input_data=p[d]["raw_data"] if d else p["damaged_data"],
                        copied=p[c]["code"] if good else p["before_code"],
                        published_data=p[d]["runtime_data"] if good else p["before_data"],
                        measurements=OK if good else DENIED)
        exact(pub[name], expected, "LOADER." + name)
        exact(omit(obj(ob[name], name), "lengths"),
              dict(expected, before_code=p["before_code"], before_data=p["before_data"],
                   run_id=p["run_ids"][name]), "LOADER_OBS." + name)


def verify_ordering(receipt):
    exact(receipt, ORDERING, "original W26 ORDERING")


def verify_rx_bytes(images, span=None):
    # s4 specifies sites, not the full hashed body interval. A RISC-V fence is 4 bytes.
    lo, hi = span if span is not None else (RX[0], RX[2] + 4)
    require(BASE <= lo <= RX[0] and RX[2] + 4 <= hi <= BASE + NC, "RX span outside CODE or misses sites")
    start, end = lo - BASE, hi - BASE
    reference = images["parent.code"][start:end]
    require(len(reference) == end - start, "truncated RX span")
    for k, data in images.items():
        if k.endswith(".code"):
            require(data[start:end] == reference, f"{k}: RX span differs from exact parent")
    if span is not None:
        pinned(reference, BODY, "original RX body span")
    return dict(original_receipt="W26 ORDERING", sites=[hex(a) for a in RX],
                compared_span=[hex(lo), hex(hi)], body_sha_recomputed=span is not None)


def regular(path):
    require(path.is_file(), f"{path}: not a regular local file")
    return path


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, f"duplicate JSON key: {k}")
        out[k] = v
    return out


def read_json(path):
    with regular(path).open(encoding="utf-8") as f:
        return json.load(f, object_pairs_hook=unique)


def blob(root, entry, size):
    require(type(entry) is str and entry, "expected local file path")
    path = regular(root / entry)
    with path.open("rb") as f:
        data = f.read(size + 1)
    require(len(data) == size, f"{path}: expected exactly {size} bytes")
    return path, data


def pinned(data, sha, where):
    require(hashlib.sha256(data).hexdigest() == sha, f"{where}: SHA-256 mismatch")
    return data


def verify_images(p, paths, root):
    specs = image_specs(p)
    required = {f"{c}.{k}" for c in ("child", "parent") for k in KINDS}
    require(required <= obj(paths, "image paths").keys() <= specs.keys(), "missing/unknown image roles")
    return {k: pinned(blob(root, entry, specs[k][1])[1], specs[k][0], k) for k, entry in paths.items()}


def verify_snapshots(manifest, root, obs, images):
    obj(manifest, "snapshot manifest", ("guards", "runs"))
    guards = obj(manifest["guards"], "guards", ("code", "data"))
    for k, pair in guards.items():
        require(type(pair) is list and len(pair) == 2 and all(
            type(s) is str and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", s) for s in pair), f"{k}: need two nonempty hex guards")
    guards = {k: tuple(bytes.fromhex(s) for s in pair) for k, pair in guards.items()}
    rows = cases(obs, "LOADER_OBS")  # must have passed geometry and outcome validation
    names = {v["run_id"]: k for k, v in rows.items()}
    runs = obj(manifest["runs"], "snapshot runs")
    require(runs and runs.keys() <= names.keys(), "empty/unknown snapshot runs")
    pairs = (("before_code", "copied"), ("before_data", "published_data"))
    for rid, entries in runs.items():
        obj(entries, rid, [field for pair in pairs for field in pair])
        name = names[rid]
        for (before, after), kind in zip(pairs, ("code", "data")):
            left, right = guards[kind]
            whole, paths, payloads = [], [], []
            for field in (before, after):
                tag = f"{rid}.{field}"
                path, data = blob(root, entries[field], LENGTHS[field] + len(left) + len(right))
                require(data.startswith(left) and data.endswith(right), f"{tag}: guard mismatch")
                payloads.append(pinned(data[len(left):-len(right)], rows[name][field], tag))
                whole.append(data)
                paths.append(path)
            require(not paths[0].samefile(paths[1]), f"{rid}.{kind}: reused capture file")
            if name in SUCCESS:
                target = SUCCESS[name] + (".code" if kind == "code" else ".runtime_data")
                require(payloads[0] != payloads[1] == images[target], f"{rid}.{kind}: wrong success transition")
            else:
                require(whole[0] == whole[1], f"{rid}.{kind}: denial changed whole buffer")
    return sorted(runs)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--generation", choices=("26", "27"), required=True)
    cli.add_argument("--here", type=Path, help="directory containing LOADER_OBS.json and LOADER.json")
    cli.add_argument("--ordering", type=Path, help="original W26 ORDERING.json (required for W27)")
    cli.add_argument("--w27-pins", type=Path, help="independently trusted W27 pins; required for W27")
    cli.add_argument("--images", type=Path, required=True, help="JSON map of image roles to local files")
    cli.add_argument("--snapshots", type=Path, help="optional guarded snapshot manifest")
    cli.add_argument("--rx-span", nargs=2, type=lambda s: int(s, 0), metavar=("START", "END"),
                     help="independently known absolute half-open interval of original fence_body")
    a = cli.parse_args()
    w27 = a.generation == "27"
    try:
        require(bool(a.w27_pins) == w27, "--w27-pins required for W27 only")
        here = a.here or (os.environ.get("W27_HERE") if w27 else None)
        require(here and (not w27 or a.ordering), "need receipt directory and original W26 ordering")
        here = Path(here)
        p = w27_profile(read_json(a.w27_pins)) if w27 else W26
        obs, public = (read_json(here / f) for f in ("LOADER_OBS.json", "LOADER.json"))
        verify_geometry(obs, public)
        verify_outcomes(obs, public, p)
        verify_ordering(read_json(a.ordering or here / "ORDERING.json"))
        paths = obj(read_json(a.images), "image paths")
        if w27:
            for role, env in (("parent.code", "W27_PARENT_CODE"), ("child.code", "W27_CHILD_CODE")):
                if role not in paths and os.environ.get(env):
                    paths[role] = str(Path(os.environ[env]).absolute())
        images = verify_images(p, paths, a.images.parent)
        rx = verify_rx_bytes(images, a.rx_span)
        snapshots = (verify_snapshots(read_json(a.snapshots), a.snapshots.parent, obs, images)
                     if a.snapshots else [])
        print(json.dumps(dict(generation="W" + a.generation,
                              receipt_outcomes=dict(candidate=2, exact_parent=1, denied=5),
                              geometry=dict(code_base=hex(BASE), code_bytes=NC, data_bytes=ND,
                                            raw_data_descriptor_offset=DESC),
                              rx_ordering=rx, images_checked=sorted(images), snapshots_checked=snapshots),
                         sort_keys=True))
    except (OSError, ValueError) as e:
        cli.exit(1, f"verification failed: {e}\n")


if __name__ == "__main__":
    main()
