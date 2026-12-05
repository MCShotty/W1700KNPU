"""Check W25 loader evidence in memory; never run a loader or open files."""

import hashlib
import json
import re


class CheckError(ValueError):
    """Inconsistent or insufficient evidence under the receipt contract."""


# Source names, not receipt-provided labels. 'comparison' is W24 loader.rows.parent.
CASES = {
    "candidate": ("w25", "w25"),
    "repeated": ("w25", "w25"),
    "previous": ("w24", "w24"),
    "mixed-code": ("w25", "comparison"),
    "mixed-data": ("comparison", "w25"),
    "parent-code-new-data": ("w24", "w25"),
    "new-code-parent-data": ("w25", "w24"),
    "corrupt-data-payload": ("w25", "damaged"),
}
PAIR_FIELDS = dict(code="input_code", data="input_data", copied="copied",
                   runtime_data="published_data")
OUTPUTS = (("input_code", "copied"), ("input_data", "published_data"))
ACCEPTED = dict(result=0, requests=2, checked_pair=True, copies=2, io_reads=19,
                io_writes=14, module_pins=1, exposed=True, published=True, random_calls=1)
PRE_COPY = dict(result=-22, requests=2, checked_pair=False, copies=0)
PRE_IO = dict(io_reads=0, io_writes=0)
NO_EFFECTS = dict(module_pins=0, exposed=False, published=False, random_calls=0)
FLIP_AT = 0x124
MAX_BYTES = 64 * 1024 * 1024  # Checker resource limit, not an image-format limit.


def _need(ok, at):
    if not ok:
        raise CheckError(at)


def _same(got, want, at):
    _need(type(got) is type(want) and got == want, f"{at}: expected {want!r}")


def _fields(got, want, at, partial=False):
    for k, v in want.items():
        if not partial or k in got:
            _same(got.get(k), v, f"{at}.{k}")


def _obj(value, at):
    _need(type(value) is dict, f"{at}: expected object")
    return value


def _document(raw, at):
    _need(type(raw) is bytes, f"{at}: expected UTF-8 JSON bytes")

    def unique(pairs):
        out = {}
        for k, v in pairs:
            _need(k not in out, f"{at}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def bad_constant(token):
        raise CheckError(f"{at}: non-JSON constant {token}")

    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                         parse_constant=bad_constant)
    except CheckError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CheckError(f"{at}: invalid JSON") from exc
    return _obj(doc, at)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _hex(value, at):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value),
          f"{at}: expected lowercase SHA-256")
    return value


def _size(sizes, digest, n, at):
    _need(type(n) is int and 0 < n <= MAX_BYTES, f"{at}: invalid byte length")
    _same(n, sizes.setdefault(digest, n), f"{at}: byte length conflict")


def _refs(row, names, sizes, at, required=()):
    for k in required:
        _need(k in row, f"{at}.{k}: missing digest")
    refs = {k: _hex(row[k], f"{at}.{k}") for k in names if k in row}
    for k, n in _obj(row.get("lengths", {}), f"{at}.lengths").items():
        _need(k in refs, f"{at}.lengths.{k}: no corresponding digest")
        _size(sizes, refs[k], n, f"{at}.lengths.{k}")
    return refs


def _measures(row, accepted, at):
    m = _obj(row.get("measurements"), f"{at}.measurements")
    _need(set(m) == set(ACCEPTED), f"{at}: wrong measurement fields")
    if accepted:
        _fields(m, ACCEPTED, f"{at} accepted")
    else:
        _fields(m, PRE_COPY, f"{at} pre-copy refusal")
        _fields(m, PRE_IO, f"{at} pre-I/O refusal")
        _fields(m, NO_EFFECTS, f"{at} refusal side effects")
    return m


def _flipped_sha(raw, at):
    _need(len(raw) > FLIP_AT, f"{at}: one-bit corruption offset outside DATA")
    view = memoryview(raw)
    h = hashlib.sha256(view[:FLIP_AT])
    h.update(bytes([raw[FLIP_AT] ^ 1]))
    h.update(view[FLIP_AT + 1:])
    return h.hexdigest()


def _prefill_sha(n):
    block = b"\xa5" * 65536
    h = hashlib.sha256()
    q, r = divmod(n, len(block))
    for _ in range(q):
        h.update(block)
    h.update(block[:r])
    return h.hexdigest()


def verify(w24_pair, w25_pair, loader, *, w24_sha256, w25_sha256,
           descriptor_offset, snapshots=None):
    """Return a coverage report or raise CheckError. See README for the evidence schema."""
    w24, w25, receipt = (_document(raw, at) for raw, at in
                         ((w24_pair, "W24 PAIR"), (w25_pair, "W25 PAIR"), (loader, "LOADER")))
    for raw, pin, at in ((w24_pair, w24_sha256, "W24 PAIR"), (w25_pair, w25_sha256, "W25 PAIR")):
        _same(_sha(raw), _hex(pin, f"{at} trusted pin"), f"{at} document hash")
    _need(type(descriptor_offset) is int and 0 <= descriptor_offset < MAX_BYTES,
          "invalid trusted descriptor offset")
    loaders, builds = [], []
    for pair, at in ((w24, "W24"), (w25, "W25")):
        ld = _obj(pair.get("loader"), f"{at}.loader")
        _fields(pair, dict(physical=False, production_selected=False), at)
        _same(ld.get("production_selected"), False, f"{at}.loader.production_selected")
        _fields(ld, dict(raw_data_descriptor_offset=descriptor_offset), f"{at}.loader", partial=True)
        loaders.append(ld)
        builds.append(_obj(pair.get("build"), f"{at}.build"))
    old, new = loaders
    observer = _hex(old.get("binary"), "W24 loader.binary")
    source = _hex(old.get("kernel_source"), "W24 loader.kernel_source")
    _fields(new, dict(binary=observer, kernel_source=source), "W25 loader")
    _fields(receipt, dict(pair=w25_sha256, previous=w24_sha256, observer=observer,
                          source=source, raw_data_descriptor_offset=descriptor_offset,
                          device_io="mocked by checked Linux C harness", physical=False), "LOADER")
    _fields(receipt, dict(production_selected=False), "LOADER", partial=True)

    sizes = {}
    old_rows = _obj(old.get("rows"), "W24 loader.rows")
    previous = _obj(old_rows.get("candidate"), "W24 candidate")
    old_pin = _refs(previous, PAIR_FIELDS, sizes, "W24 candidate", ("code", "data", "runtime_data"))
    comparison = _refs(_obj(old_rows.get("parent"), "W24 parent"), PAIR_FIELDS,
                       sizes, "W24 parent", ("code", "data"))
    new_rows = _obj(new.get("rows"), "W25 loader.rows")
    rows, pins = {}, {}
    for label in CASES:
        at = f"W25 loader.rows.{label}"
        rows[label] = _obj(new_rows.get(label, {}), at)
        required = {"candidate": ("code", "data", "runtime_data"),
                    "corrupt-data-payload": ("data",)}.get(label, ())
        pins[label] = _refs(rows[label], PAIR_FIELDS, sizes, at, required)
    new_pin = pins["candidate"]
    _fields(builds[0], {k: old_pin[k] for k in ("code", "data")}, "W24 build")
    _fields(builds[1], dict(code=new_pin["code"], data=new_pin["data"], parent=w24_sha256,
                            parent_code=old_pin["code"], parent_data=old_pin["data"]), "W25 build")
    anchors = dict(w25=new_pin, w24=old_pin, comparison=comparison)
    code = {g: a["code"] for g, a in anchors.items()}
    data = {g: a["data"] for g, a in anchors.items()}
    data["damaged"] = pins["corrupt-data-payload"]["data"]
    _need(len(set(code.values())) == len(code), "generation CODE pins must be distinct")
    _need(len(set(data.values())) == len(data), "generation and damaged DATA pins must be distinct")
    for g in ("w24", "w25"):
        _need(anchors[g]["runtime_data"] != data[g], f"{g}: runtime DATA pin equals raw DATA")

    cases = _obj(receipt.get("cases"), "LOADER.cases")
    _need(set(cases) == set(CASES), "LOADER: expected exactly the eight case labels")
    samples = {} if snapshots is None else _obj(snapshots, "snapshots")
    _need(samples.keys() <= cases.keys(), "snapshots: unknown case label")
    mixed = _obj(w25.get("mixed", {}), "W25 mixed")
    links = [(data["w25"], data["damaged"], "corruption preserves byte length")]
    prefill, bytes_checked, rows_checked = [], [], []
    flip_checked = False
    for label, (cs, ds) in CASES.items():
        at = f"LOADER.cases.{label}"
        row = _obj(cases[label], at)
        refs = _refs(row, PAIR_FIELDS.values(), sizes, at, PAIR_FIELDS.values())
        accepted = cs == ds
        m = _measures(row, accepted, at)
        _fields(refs, dict(input_code=code[cs], input_data=data[ds]), f"{at} provenance")
        if accepted:
            _fields(refs, dict(copied=code[cs], published_data=anchors[cs]["runtime_data"]),
                    f"{at} accepted outputs")
        else:
            for inp, out in OUTPUTS:
                links.append((refs[inp], refs[out], f"{at} pre-copy {out}"))
                prefill.append((label, out, refs[inp], refs[out]))

        # Independent checks above don't depend on accepting the PAIR summaries as observations.
        summaries = [(rows[label], pins[label], f"W25 loader.rows.{label}")]
        if label == "previous":
            summaries.append((previous, old_pin, "W24 candidate"))
        for summary, refs_pin, where in summaries:
            _fields(refs, {PAIR_FIELDS[k]: v for k, v in refs_pin.items()}, where)
            _fields(summary, m, where, partial=True)
        if label in mixed:
            where = f"W25 mixed.{label}"
            _fields(_obj(mixed[label], where), m, where, partial=True)

        blobs = _obj(samples.get(label, {}), f"snapshots.{label}")
        for k, raw in blobs.items():
            loc = f"snapshots.{label}.{k}"
            if k == "row_json":
                sidecar = _document(raw, loc)
                _need(set(sidecar) == set(m), f"{loc}: wrong measurement fields")
                _fields(sidecar, m, loc)
                rows_checked.append(label)
                continue
            _need(k in refs and type(raw) is bytes, f"{loc}: expected a named byte snapshot")
            _size(sizes, refs[k], len(raw), loc)
            _same(_sha(raw), refs[k], f"{loc} digest")
            bytes_checked.append((label, k))
            if not accepted and k in ("copied", "published_data"):
                _need(raw.count(b"\xa5") == len(raw), f"{loc}: pre-copy output not all 0xa5")
            if k == "input_data" and refs[k] in (data["w25"], data["damaged"]):
                other = data["damaged"] if ds == "w25" else data["w25"]
                _same(_flipped_sha(raw, loc), other, f"{loc}: one-bit corruption relation")
                flip_checked = True
        if accepted and "input_code" in blobs and "copied" in blobs:
            _need(blobs["input_code"] == blobs["copied"], f"{at}: copied CODE bytes differ")

    # Propagate capacity equalities independent of case/length declaration order.
    for _ in links:
        for a, b, at in links:
            if a in sizes:
                _size(sizes, b, sizes[a], at)
            elif b in sizes:
                sizes[a] = sizes[b]
    for g, digest in data.items():
        if digest in sizes:
            _need(descriptor_offset < sizes[digest], f"{g}: descriptor offset outside raw DATA")
    if data["w25"] in sizes:
        _need(FLIP_AT < sizes[data["w25"]], "one-bit corruption offset outside raw DATA")

    prefill_for_input, fill_hashes = {}, {}
    pin_only, length_checks = [], []
    for label, out, inp_sha, out_sha in prefill:
        at = f"{label} pre-copy {out}"
        # Damaged DATA has the same capacity as intact W25 DATA.
        key = data["w25"] if inp_sha == data["damaged"] else inp_sha
        _same(out_sha, prefill_for_input.setdefault(key, out_sha), f"{at} prefill consistency")
        if inp_sha in sizes:
            n = sizes[inp_sha]
            if n not in fill_hashes:
                fill_hashes[n] = _prefill_sha(n)
            _same(out_sha, fill_hashes[n], f"{at} 0xa5 prefill digest")
            length_checks.append((label, out))
        else:
            field = "copied" if out == "copied" else "runtime_data"
            _need(field in pins[label], f"{at}: need a length or trusted prefill digest")
            pin_only.append((label, out))
    for g in ("w24", "w25"):
        digest = anchors[g]["runtime_data"]
        _need(digest not in prefill_for_input.values()
              and (digest not in sizes or digest != _prefill_sha(sizes[digest])),
              f"{g}: runtime DATA is still prefill")

    return dict(accepted=tuple(k for k, (c, d) in CASES.items() if c == d),
                refused=tuple(k for k, (c, d) in CASES.items() if c != d),
                snapshots_checked=tuple(sorted(bytes_checked)),
                row_json_checked=tuple(sorted(rows_checked)),
                prefill_from_length=tuple(length_checks), prefill_pin_only=tuple(pin_only),
                one_bit_corruption_checked=flip_checked)
