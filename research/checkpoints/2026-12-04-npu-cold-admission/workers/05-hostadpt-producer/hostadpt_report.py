"""Address contract and chronological joins for the offline host-adapter tap.

The contract (not a set of register initializers) is s3:30-38,56-94.
Numeric values in the trace are integers, including addresses and offsets.
"""

SOC = 0x1e900000
# (name, bank offset from the NPU regmap, descriptor count, descriptor bytes)
RINGS = (("TX0", 0x30d0a0, 1024, 208), ("TX1", 0x30d0b0, 512, 208),
         ("RX0", 0x30d180, 512, 24), ("RX1", 0x30d190, 512, 24))
POOL_SIZE = 16 << 20
POOL_MASK = 0xff000000
ALIAS_MASK, ALIAS_TAG = 0x3fffffff, 0x40000000
# In the order of one selected RV sample(), not the stock f832 poll order.
GATE = (0x1ec0d0a0, 0x1ec0d0b0, 0x1ec0d180, 0x1ec0d190, 0x1ec0d0a4, 0x1ec0d0b4)
CACHE = dict(zip(GATE, (0x3e904718, 0x3e904714, 0x3e904710, 0x3e90470c,
                         0x3e904728, 0x3e904724)))
IRQ = {SOC + 0x30d030: "irq-status/W1C", SOC + 0x30d034: "RX0-irq-mask",
       SOC + 0x30d038: "RX1-irq-mask"}
REGS = {a: dict(address=a, offset=a - SOC, field=f) for a, f in IRQ.items()}
for _ring, _off, _, _ in RINGS:
    for _d in range(0, 16, 4):
        _addr = SOC + _off + _d
        # Only label fields established by the gate; record the other bank words verbatim.
        _field = ("base" if _d == 0 else "count" if _d == 4 and _ring.startswith("TX")
                  else f"word+{_d:#x}")
        REGS[_addr] = dict(address=_addr, offset=_off + _d, ring=_ring, field=_field)


def valid_geometry(values, request):
    """s3 valid(), not bound(), the barrier, stability, or an admission decision.

    request is the *observed boot request region*, not an address inferred from TX0.
    A missing request gives an unavailable result once the independently checkable
    constraints have passed.
    """
    if any(values.get(a) is None for a in GATE):
        return None
    if tuple(values[a] for a in GATE[4:]) != (1024, 512):
        return False
    ranges = [(values[a], n * stride) for a, (_, _, n, stride) in zip(GATE, RINGS)]
    for i, (a, size) in enumerate(ranges):
        if a & 4095 or not 0x80000000 <= a <= 0xc0000000 - size:
            return False
        if any(a < b + length and b < a + size for b, length in ranges[:i]):
            return False
    if request is None:
        return None
    m, length = request["base"], request["bytes"]
    pool, mailbox = m & POOL_MASK, m & ~4095
    if (length != 256 or not 0x80000000 <= m <= 0xc0000000 - 256 or m & 3
            or m - mailbox > 4096 - length):
        return False
    return all(pool <= a <= pool + POOL_SIZE - size and
               not (a < mailbox + 4096 and mailbox < a + size) for a, size in ranges)


def analyze(events, request=None):
    """Compare a natural RV load with *prior* native accesses in the same run.

    A host store or successful regmap completion isn't proof of a physical write.
    An unlinked backing write after one breaks that provenance even for equal data.
    """
    host, model, samples, group = {}, {}, [], []
    partial = 0

    def writer(a):
        h, m = host.get(a), model.get(a)
        if h is None:
            status = "no_prior_host_write"
        elif m is not None and m["seq"] > h["seq"]:
            status = "later_unjoined_model_write"
        elif h["value"] is None:
            status = "host_write_value_unavailable"
        else:
            status = "comparable"
        return h, m, status

    for e in events:
        kind, a, rw = e["kind"], e.get("address"), e.get("direction")
        if a not in GATE:
            continue
        if kind == "backing" and rw == "W":
            model[a] = e
        elif ((kind == "arm-access" and rw == "W") or
              (kind == "regmap-result" and e["ok"] and rw in ("W", "RMW") and
               not e.get("observed_no_change"))):
            host[a] = e
        elif kind == "rv-load":
            if a == GATE[0] and group:
                partial += 1
                group = []
            if a != GATE[len(group)]:
                if group:
                    partial += 1
                    group = []
                continue
            h, m, status = writer(a)
            if status == "comparable":
                status = "equal" if e["value"] == h["value"] else "different"
            group.append(dict(**REGS[a], read_seq=e["seq"], pc=e["pc"], rv=e["value"],
                              host_seq=h["seq"] if h else None, host=h["value"] if h else None,
                              backing_seq=m["seq"] if m else None, comparison=status))
            if len(group) == len(GATE):
                samples.append(dict(reads=group, all_equal=all(r["comparison"] == "equal" for r in group),
                                    gate_geometry=valid_geometry({r["address"]: r["rv"] for r in group}, request)))
                group = []
    if group:
        partial += 1

    fields, values = [], {}
    for a in GATE:
        h, m, status = writer(a)
        values[a] = h["value"] if status == "comparable" else None
        fields.append(dict(**REGS[a], cache_word=CACHE[a], last_host=h, last_model_write=m,
                           comparison_basis=status))

    results = {e["service"]: e for e in events if e["kind"] == "dma-result"}
    allocations = [e for e in events if e["kind"] == "coherent"]
    geometry = [e for e in events if e["kind"] == "provider-geometry"]
    rings = []
    for ring, off, n, stride in RINGS:
        a = SOC + off
        size, candidates = n * stride, []
        base = values[a]
        if base is not None:
            for r in allocations:
                delta = base - r["dma"]
                if delta < 0 or delta + size > r["bytes"] or r["seq"] >= host[a]["seq"]:
                    continue
                result = results.get(r.get("service"))
                linked = bool(result and result["ok"] and result["cpu"] == r["cpu"] and
                              result["seq"] < host[a]["seq"])
                provider = [g["seq"] for g in geometry if r.get("queue") is not None and
                            r["queue"] == g.get("queue") and g["seq"] < r["seq"]]
                candidates.append(dict(allocation_seq=r["seq"], dma=r["dma"], cpu=r["cpu"],
                                       bytes=r["bytes"], offset_in_allocation=delta,
                                       ring_cpu_candidate=r["cpu"] + delta, exact_dma_base=delta == 0,
                                       linked_dma_service_result=linked,
                                       prior_provider_calls_same_queue=provider))
        rings.append(dict(ring=ring, register_bank_offset=off, bank_stride_bytes=16,
                          descriptor_stride_contract_bytes=stride, entries_contract=n, extent_bytes=size,
                          programmed_base_candidate=base,
                          alias_if_published=(base & ALIAS_MASK) | ALIAS_TAG if base is not None else None,
                          prior_coherent_allocation_candidates=candidates))
    marks = [e for e in events if e["kind"] == "milestone"]
    frontier = (any(e["name"] == "start-enter" and e["wire"] == 301 for e in marks) and
                any(e["name"] == "hardware-return" and e["wire"] == 339 and e.get("rc") == 0 for e in marks))
    return dict(six_words=fields, rings=rings, milestones=marks, reached_301_then_339=frontier,
                all_six_host_values=all(v is not None for v in values.values()),
                host_gate_geometry=valid_geometry(values, request),
                boot_request=request, boot_pool_base=None if request is None else request["base"] & POOL_MASK,
                boot_pool_alignment_mask=POOL_MASK, boot_pool_bytes=POOL_SIZE,
                rv_alias_mask=ALIAS_MASK, rv_alias_or=ALIAS_TAG,
                rv_samples=samples, partial_samples=partial,
                any_complete_rv_agreement=any(s["all_equal"] for s in samples),
                device_origin_irq_observed=False,
                irq_configuration_only=[e["seq"] for e in events if e.get("address") in IRQ or
                                        e["kind"] == "irq-api"])
