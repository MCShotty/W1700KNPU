"""Verify the assigned W30 RX/section inheritance evidence, offline.

Only the CODE captures are measured here. DATA and the production test counts
are checked as recorded provenance, not remeasured or rerun. No CODE, DATA,
register values, or artifact paths are returned.
"""

import inherit
from inherit import _assigned, _fields, _json, _object, _require

# s3:2-14,152-166; s7:34,73,80; s8:2-7; s5:4-6.
W30_SHA = "6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
W30_RAW_DATA = "8aff5c059d351f84f00898ae1a91ca369d396850f03b94aa5edd68929d8153c5"
W30_RUNTIME_DATA = "49314946058f552f4a1f8683004e0d0826a390b0ee676fb26659cc93b0816530"
W29_RAW_DATA = "5e006c31bc77b2bafb29290d33c12d14fefc4444de2a290b989bc23e121781ee"
W29_RUNTIME_DATA = "1d2f7dd3803826cd61724e5b2a20309b68f3fd0a25ee7020d1d7295dc31f606e"
SHIPPING_RUNTIME_DATA = "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"
W29_PAIR_ID = "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8"
PROD_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
PROD_PREVIOUS = "4c47d6c8326f4a470bf43e3d685ffe0242e5f6fb95431c22d58a80f0750c50b3"


def _load():
    inputs = inherit.load_inputs(repeat_code=_assigned("W30_REPEAT_CODE"))
    w29 = _assigned("W29_HERE")
    return inputs, _json(w29 / "ORDERING.json"), _json(w29 / "PAIR.json")


def _cohorts(ordering, label):
    where = f"{label} ORDERING.cohorts"
    cohorts = _object(ordering.get("cohorts"), where)
    _require(set(cohorts) == set(inherit.ROLES), f"{where}: incorrect inventory")
    return {role: _object(cohorts[role], f"{where}.{role}") for role in inherit.ROLES}


def _publication(pair, label, case, *, code, raw_data, runtime_data):
    where = f"{label} PAIR.loader"
    loader = _object(pair.get("loader"), where)
    _fields(loader, {"production_selected": False}, where)
    rows = _object(loader.get("rows"), f"{where}.rows")
    row_label = f"{where}.rows.{case}"
    _fields(_object(rows.get(case), row_label),
            dict(code=code, copied=code, data=raw_data, runtime_data=runtime_data,
                 checked_pair=True, published=True, exposed=True, result=0, copies=2),
            row_label)


def _check_reports(inputs, ordering29, pair29):
    _fields(inputs.production, dict(lock=PROD_LOCK, previous=PROD_PREVIOUS), "W30 PRODUCTION")
    shared_build = dict(manifest=inherit.STOCK_RAW["manifest.json"], source_lock=PROD_LOCK)
    _fields(pair29, dict(physical=False, production_selected=False), "W29 PAIR")
    build29 = _object(pair29.get("build"), "W29 PAIR.build")
    sections29 = {name: dict(pc=pc, bytes=size, sha256=digest)
                  for name, (pc, size, digest) in inherit.W29_SECTIONS.items()}
    _fields(build29, dict(shared_build, code=inherit.W29_SHA, data=W29_RAW_DATA,
                          sections=sections29), "W29 PAIR.build")
    _fields(ordering29, dict(inherit.RX, physical=False, pair=W29_PAIR_ID), "W29 ORDERING")
    old = _cohorts(ordering29, "W29")
    for role, cohort in old.items():
        _fields(cohort, dict(ordered_body=inherit.BODY_SHA, ordered_slice=inherit.SLICE_SHA,
                             prior_sections={} if role == "selected" else inherit.EARLIER),
                f"W29 ORDERING.cohorts.{role}")
    stock_code = inherit.STOCK_RAW["CODE.bin"]
    _fields(old["selected"], dict(code=stock_code, runtime_data=SHIPPING_RUNTIME_DATA),
            "W29 ORDERING.cohorts.selected")
    _fields(old["child"], dict(code=inherit.W29_SHA, runtime_data=W29_RUNTIME_DATA),
            "W29 ORDERING.cohorts.child")

    # W30's direct build/cohort parent is W29's child, not the loader's
    # successful case named 'parent'. The latter used the shipping raw pair.
    build30 = _object(inputs.pair.get("build"), "W30 PAIR.build")
    _fields(build30, dict(shared_build, code=W30_SHA, data=W30_RAW_DATA,
                          different_code_bytes=225, parent=ordering29["pair"],
                          parent_code=build29["code"], parent_data=build29["data"]),
            "W30 PAIR.build")
    current = _cohorts(inputs.ordering, "W30")
    _fields(current["parent"], dict(code=old["child"]["code"],
                                    runtime_data=old["child"]["runtime_data"]),
            "W30 ORDERING.cohorts.parent")
    _fields(current["selected"], old["selected"], "W30 ORDERING.cohorts.selected")
    _fields(current["child"], dict(runtime_data=W30_RUNTIME_DATA), "W30 ORDERING.cohorts.child")
    _publication(pair29, "W29", "candidate", code=build29["code"],
                 raw_data=build29["data"], runtime_data=old["child"]["runtime_data"])
    for label, pair in (("W29", pair29), ("W30", inputs.pair)):
        _publication(pair, label, "parent", code=stock_code,
                     raw_data=inherit.STOCK_RAW["DATA.bin"], runtime_data=SHIPPING_RUNTIME_DATA)


def check() -> dict:
    """Read the assigned captures and receipts; fail if any proof is missing."""
    inputs, ordering29, pair29 = _load()
    _check_reports(inputs, ordering29, pair29)
    # load_inputs() read the checked W25-W28 sibling PAIR section maps.
    result = inherit.verify(inputs)
    result["rx"]["images_checked"] = list(inherit.ROLES)
    result["production"] = {key: inputs.production[key] for key in (
        "components", "linked_tests", "physical", "production_selected", "raw", "lock", "previous"
    )}
    return result
