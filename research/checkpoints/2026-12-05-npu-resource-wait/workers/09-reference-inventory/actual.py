"""Offline W31 role-09 adapter joining INVENTORY.json with observed four-cell accesses."""
from hashlib import sha256
import json
import os
from pathlib import Path

import inventory as inv

PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
EXPECTED_COUNTS = {"ba": 6, "pkt": 13, "txcheck": 3, "txpkt": 5}
RESET_PC = 0x84000096
W31_READER_PC = 0x8405D030
W19_RX_ENTRY = 0x84055B46
W19_RX_END = 0x84055B46 + 416


def _need(ok: bool, msg: str):
    if not ok:
        raise inv.EvidenceError(msg)


def _env(name: str, *, expect_dir: bool = False) -> Path:
    val = os.environ.get(name)
    _need(bool(val), f"missing {name}")
    p = Path(val)
    _need(p.is_dir() if expect_dir else p.is_file(), f"invalid path for {name}")
    return p


def _load_json(path: Path) -> tuple[dict, bytes]:
    _need(path.is_file(), f"missing {path.name}")
    raw = path.read_bytes()
    _need(bool(raw), f"empty {path.name}")
    def unique(pairs):
        out = {}
        for k, v in pairs:
            _need(k not in out, f"duplicate key in {path.name}: {k}")
            out[k] = v
        return out
    doc = json.loads(raw, object_pairs_hook=unique)
    _need(isinstance(doc, dict), f"non-object JSON: {path.name}")
    return doc, raw


def _build_static(inv_doc: dict):
    _need(inv_doc.get("physical") is False, "INVENTORY physical must be False")
    _need(inv_doc.get("reference_counts") == EXPECTED_COUNTS, "INVENTORY reference_counts mismatch")
    refs = inv_doc.get("references")
    _need(isinstance(refs, dict) and set(refs) == set(inv.FIELDS), "INVENTORY fields mismatch")

    func_spans = {}
    catalogues = {}
    for field in inv.FIELDS:
        rows = refs[field]
        _need(len(rows) == EXPECTED_COUNTS[field], f"INVENTORY {field} count mismatch")
        cat_refs = []
        for row in rows:
            pc, end = row["pc"], row["end"]
            _need(row.get("statically_referenced") is True and end > pc, f"bad INVENTORY row {field}")
            if pc in func_spans:
                _need(func_spans[pc] == end, f"conflicting function span for {hex(pc)}")
            else:
                func_spans[pc] = end
            sites = [s["pc"] for s in row.get("selected", ())]
            if sites:
                for site in sites:
                    cat_refs.append(inv.Reference(pc, site))
            else:
                cat_refs.append(inv.Reference(pc, None))
        catalogues[field] = inv.Catalogue(tuple(cat_refs), complete=False)

    functions = tuple(
        inv.Function(entry, f"FUN_{entry:08x}", (inv.Span(entry, end),), body_complete=True)
        for entry, end in sorted(func_spans.items())
    )
    _need(len(functions) == 26, f"expected 26 distinct functions, got {len(functions)}")
    return functions, catalogues


def check() -> dict:
    w31 = _env("W31_HERE", expect_dir=True)
    pair, pair_raw = _load_json(w31 / "PAIR.json")
    pair_sha = sha256(pair_raw).hexdigest()
    inv_doc, _ = _load_json(w31 / "INVENTORY.json")
    _need(inv_doc.get("pair") == pair_sha, "INVENTORY pair digest mismatch")

    functions, catalogues = _build_static(inv_doc)
    orig_code = inv.Code(inv_doc["listing"], "rv32-stock-flat")

    plans = {}
    for plan in PLANS:
        obs_path = _env(f"W31_{plan.upper()}_OBSERVATIONS")
        obs, obs_raw = _load_json(obs_path)
        obs_sha = sha256(obs_raw).hexdigest()
        doc, _ = _load_json(w31 / f"{plan.upper()}.json")
        _need(doc.get("schema") == "w31-joined-session/v1" and doc.get("plan") == plan
              and doc.get("physical") is False and doc.get("observation_capture") == obs_sha,
              f"{plan}: header/capture mismatch")

        side_out = {}
        for side in COHORTS:
            c = doc["cohorts"][side]
            image_sha = c["pre"]["code"]["sha256"]
            rt_code = inv.Code(image_sha, "rv32-stock-flat")
            scope = inv.Scope(rt_code, f"{plan}-{side}", "public-return-bounded", True)
            # Identity alignment for stock functions (unchanged base addresses)
            slices = tuple(
                inv.Slice(fn.entry, fn.spans[0], fn.spans[0].lo)
                for fn in functions
            )
            alignment = inv.Alignment(orig_code, rt_code, slices)

            by_kind = {}
            for field in inv.FIELDS:
                ev = obs[side]["cells"][field]
                by_kind[(field, "read")] = inv.PCSet(tuple(e["pc"] for e in ev if e["kind"] == "read"), complete=True)
                by_kind[(field, "write")] = inv.PCSet(tuple(e["pc"] for e in ev if e["kind"] == "write"), complete=True)

            report = inv.check_inventory(
                original=orig_code,
                functions=functions,
                catalogues=catalogues,
                accesses=inv.Accesses(scope, by_kind),
                alignment=alignment,
            )

            # Verify child txcheck read moved out of original 0x84004e76 to compiled W31_READER_PC
            tx_read_actual = report["fields"]["txcheck"]["actual"]["read"]
            if side == "parent":
                _need(tx_read_actual["unmapped_pcs"] == []
                      and report["fields"]["txcheck"]["sets"]["read"]["entries"] == [0x84004E76],
                      f"{plan}.parent: expected original builder read inside 0x84004e76")
            else:
                _need(tx_read_actual["unmapped_pcs"] == [W31_READER_PC]
                      and report["fields"]["txcheck"]["sets"]["read"]["entries"] == [],
                      f"{plan}.child: expected compiled reader PC outside stock functions")

            # Verify txpkt reads come from source-compiled W19 RX routine (unmapped in stock functions)
            txpkt_unmapped = report["fields"]["txpkt"]["actual"]["read"]["unmapped_pcs"]
            _need(all(W19_RX_ENTRY <= pc < W19_RX_END for pc in txpkt_unmapped) and len(txpkt_unmapped) == 2,
                  f"{plan}.{side}: unexpected txpkt read PCs")

            # Verify pkt and ba have zero reads in this bounded window (scoped observation)
            _need(report["fields"]["pkt"]["actual"]["read"]["distinct_pc_count"] == 0
                  and report["fields"]["ba"]["actual"]["read"]["distinct_pc_count"] == 0,
                  f"{plan}.{side}: unexpected pkt/ba reads in bounded window")

            # Verify reset write PC is unmapped (0x84000096 in rv32_reset) and setter write PCs map to stock setters
            for field, setter_entry in (("txcheck", 0x8400E30E), ("pkt", 0x8400DBBE),
                                        ("txpkt", 0x8400E2BC), ("ba", 0x8400DC0E)):
                wr = report["fields"][field]["actual"]["write"]
                _need(RESET_PC in wr["unmapped_pcs"]
                      and report["fields"][field]["sets"]["write"]["entries"] == [setter_entry],
                      f"{plan}.{side}.{field}: write provenance mismatch")

            side_out[side] = {
                "totals": report["totals"],
                "txcheck_read_unmapped_pcs": tx_read_actual["unmapped_pcs"],
                "txcheck_read_mapped_entries": report["fields"]["txcheck"]["sets"]["read"]["entries"],
                "txpkt_read_unmapped_pcs": txpkt_unmapped,
                "pkt_bounded_reads": 0,
                "ba_bounded_reads": 0,
            }
        plans[plan] = side_out

    return {
        "scope": "offline-w31-reference-inventory",
        "physical": False,
        "reference_counts": EXPECTED_COUNTS,
        "distinct_original_functions": len(functions),
        "plans": plans,
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
