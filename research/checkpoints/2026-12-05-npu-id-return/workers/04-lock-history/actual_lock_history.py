"""Project checked, offline return_run observations into the W25 certificate.

Importing this module does not import the emulator or read project inputs.
"""

from collections import defaultdict

from w25_lock import certify

_DESC = "id-lock"
# Native instruction sites from s2–s5, not offsets inferred from a receipt.
_ACQ_ID, _REL_ID = 0x840064bc, 0x84006524
_REQUEST, _STATUS, _STATUS_NEXT = 0x840064f2, 0x840064f4, 0x840064f6
_ACQ_RET = 0x84006516
_REL_STORE, _REL_NEXT, _REL_RET = 0x84006554, 0x84006556, 0x8400655a


def _need(ok, reason):
    if not ok:
        raise ValueError(f"lock history: {reason}")


def _check_native(r, code):
    """Check the instructions used to interpret PC transitions in either image."""
    p = r.p

    def word(pc, n):
        i = pc - r.BASE
        return int.from_bytes(code[i:i + n], "little")

    for pc, dst, rd in ((p.SITE - 4, p.ACQUIRE, 1), (_ACQ_ID, p.HARTID, 1),
                        (p.POP - 4, p.RELEASE, 0), (_REL_ID, p.HARTID, 1)):
        insn = word(pc, 4)
        imm = (((insn >> 31) << 20) | (((insn >> 21) & 0x3ff) << 1)
               | (((insn >> 20) & 1) << 11) | (insn & 0xff000))
        offset = (imm ^ 0x100000) - 0x100000
        _need(insn & 0xfff == (rd << 7) | 0x6f and pc + offset == dst,
              f"different linked call or no-link tail at {pc:#x}")
    for pc in (p.HARTID + 4, _ACQ_RET, _REL_RET):
        _need(word(pc, 2) == 0x8082 or word(pc, 4) == 0x00008067,
              f"expected a return via ra at {pc:#x}")
    for pc, n, expected in ((p.HARTID, 4, 0xf1402573),  # csrr a0,mhartid
                            (_REQUEST, 2, 0xc190),       # c.sw a2,0(a1)
                            (_STATUS, 2, 0x431c),        # c.lw a5,0(a4)
                            (_REL_STORE, 2, 0xc388)):    # c.sw a0,0(a5)
        _need(word(pc, n) == expected, f"different native instruction at {pc:#x}")


def _project(r, obs, s, *, child, body_size):
    """Join execution order, control marks and attributed memory accesses.

    Only the two endpoints provided by this adapter are supported. This consumes
    return_run's checked observations; it is not a validator for arbitrary raw
    packets. w25_lock independently validates the resulting symbolic history.
    """
    p = r.p
    pcs = tuple(obs["pcs"])
    end = len(pcs)
    pending = obs["halt"] == _STATUS
    _need(pending or obs["halt"] is None, "not a status-entry stop or normal return")
    _need((obs["ret"] is None) == pending, "missing or contradictory completion")
    _need(pcs and pcs[0] == r.CALLER, "missing ordinary caller entry")
    hits = defaultdict(list)
    for i, pc in enumerate(pcs):
        hits[pc].append(i)

    def at(pc):
        offsets = hits.get(pc, ())
        _need(len(offsets) == 1, f"expected a single entry at {pc:#x}")
        return offsets[0]

    def seq(*wanted):
        i = at(wanted[0])
        _need(pcs[i:i + len(wanted)] == wanted, f"wrong PC sequence at {wanted[0]:#x}")
        return i

    caller_pc = r.CALLER + 8
    phase_pcs = {"public": p.PUBLIC, "acquire": p.ACQUIRE}
    if not pending:
        phase_pcs["acquire-return"] = p.SITE
        if child:
            phase_pcs.update(select=p.SELECT, source=p.BODY, **{"source-return": p.SELECT + 12})
        phase_pcs.update(epilogue=p.EPILOGUE, release=p.RELEASE, caller=caller_pc)
    _need([m[0] for m in obs["marks"]] == list(phase_pcs), "missing, extra or misordered marks")
    _need(caller_pc not in hits, "the final caller continuation is an entry observation only")
    marks = {}
    prev = -1
    for name, pc, ra, sp, a0 in obs["marks"]:
        _need(pc == phase_pcs[name], f"wrong PC for {name}")
        pos = end if name == "caller" else at(pc)
        _need(pos > prev, f"wrong instruction order at {name}")
        prev = pos
        marks[name] = (pos, ra, sp, a0)

    timeline = defaultdict(list)
    links = {}

    def emit(pos, kind, **fields):
        timeline[pos].append(dict(kind=kind, hart=s.put_hart, **fields))

    def link(pc):
        return links.setdefault(pc, f"k{len(links)}")

    public, original, caller_sp, _ = marks["public"]
    _need(public > 0 and r.CALLER <= pcs[public - 1] < caller_pc
          and original == caller_pc and caller_sp == r.SP, "wrong public call/link")
    emit(public, "call", src="caller", dst="put", continuation=link(original))
    acquire, put_link, put_sp, arg = marks["acquire"]
    seq(p.SITE - 4, p.ACQUIRE)
    _need(put_link == p.SITE and arg == r.PUTLOCK, "wrong acquire link or descriptor argument")
    emit(acquire, "call", src="put", dst="acquire", continuation=link(put_link), descriptor=_DESC)

    if pending:
        _need(pcs[-1] == _REQUEST and not any(
            pc in hits for pc in (_STATUS, _STATUS_NEXT, p.SITE, p.RELEASE)),
            "status stop did not precede the load and its continuation")
        attempt = end  # halt is observed but not present in pcs
    else:
        attempt = seq(_REQUEST, _STATUS, _STATUS_NEXT) + 1
        back, ra, sp, a0 = marks["acquire-return"]
        seq(_ACQ_RET, p.SITE)
        _need((ra, sp) == (put_link, put_sp), "acquire did not restore its caller frame")
        emit(back, "return", src="acquire", dst="put", continuation=link(pcs[back]), a0=a0)
        release, ra, sp, arg = marks["release"]
        seq(p.POP - 4, p.RELEASE)
        _need((ra, sp, arg) == (original, caller_sp, r.PUTLOCK), "tail changed link, stack or descriptor")
        emit(release, "tail", src="put", dst="release", continuation=link(ra), descriptor=_DESC)
        caller, ra, sp, a0 = marks["caller"]
        _need(pcs[-1] == _REL_RET and (ra, sp, a0) == (original, caller_sp, obs["ret"]),
              "release did not return to the original caller")
        emit(caller, "return", src="release", dst="caller", continuation=link(obs["marks"][-1][1]), a0=a0)
    emit(attempt, "status_attempt", role="acquire", width=4, descriptor=_DESC)
    if pending:
        emit(attempt, "pending_stop", role="acquire", descriptor=_DESC)

    sites = [(_ACQ_ID, "acquire")] + ([] if pending else [(_REL_ID, "release")])
    leaf_ret = p.HARTID + 4
    _need(len(sites) == obs["identities"] == len(hits.get(p.HARTID, ())) == len(hits.get(leaf_ret, ())),
          "missing or extra hart-ID visit")
    for site, role in sites:
        call = seq(site, p.HARTID, leaf_ret, site + 4)
        k = link(pcs[call + 3])
        emit(call + 1, "call", src=role, dst="hart_id", continuation=k)
        # s9:189–200 checks a0 at leaf ret entry. The observed ret preserves a0;
        # the result does not export a separate leaf register snapshot.
        emit(call + 3, "return", src="hart_id", dst=role, continuation=k, a0=s.put_hart)

    request, status, release = r.ports(s.put_hart, s.put_slot, True)
    lock_sites = {
        _REQUEST: ("request_store", "acquire", "w", request),
        _STATUS: ("status_retired", "acquire", "r", status),
        _REL_STORE: ("release_store", "release", "w", release),
    }
    targets = {
        r.TABLE_AT + 2 * s.producer: ("table_slot", 0x84004be8),
        r.COUNT: ("put_total", 0x84004bf4),
        r.PROD: ("producer_cursor", 0x84004bf8),
        r.STATS + 0x4c: ("stat_counter", 0x84004c02),
    }
    lo, hi = (p.BODY, p.BODY + body_size) if child else (p.SITE, p.EPILOGUE)
    begin, finish = ("source", "source-return") if child else ("acquire-return", "epilogue")
    detail = obs["detail"]
    _need([tuple(d[1:]) for d in detail] == list(map(tuple, obs["events"])), "memory views disagree")
    seen = set()
    prev = -1
    for pc, how, addr, width, word in detail:
        i = at(pc)
        _need(i > prev, "duplicated or misordered attributed memory access")
        prev = i
        seen.add(pc)
        if pc in lock_sites:
            kind, role, mode, target = lock_sites[pc]
            _need((how, addr) == (mode, target), f"wrong fixture access at {kind}")
            if pc == _STATUS:
                # Callback supplies the word; the observed immediate successor
                # supplies load completion in ordinary emulator RAM. Either alone
                # is insufficient. This is not a physical-bus observation.
                i = at(_STATUS_NEXT)
            elif pc == _REL_STORE:
                seq(_REL_STORE, _REL_NEXT)
            emit(i, kind, role=role, descriptor=_DESC, width=width, word=word)
        elif pc in (_ACQ_ID + 4, _REL_ID + 4):
            _need((how, addr, width, word) == ("r", r.PUTLOCK, 4, s.put_slot), "wrong descriptor load")
        else:
            _need(not pending and lo <= pc < hi and marks[begin][0] <= i < marks[finish][0]
                  and addr not in (request, status, release, r.PUTLOCK), "unclassified fixture access")
            if how == "w":
                _need(addr in targets, "unexpected bookkeeping destination")
                target, native_pc = targets[addr]
                _need(child or pc == native_pc, "wrong native bookkeeping PC")
                emit(i, "bookkeeping", role="put", target=target, width=width)
            else:
                _need(how == "r", "unknown memory access direction")
    required = {_ACQ_ID + 4, _REQUEST}
    if not pending:
        required.update((_STATUS, _REL_ID + 4, _REL_STORE))
    _need(required <= seen, "missing an attributed descriptor or port access")
    return [event for pos in sorted(timeline) for event in timeline[pos]]


def _report(events, s):
    c = certify(events, hart=s.put_hart, descriptor=_DESC, stats_enabled=s.stats)
    return dict(outcome=c.outcome, hart=c.hart, stats=s.stats, events_checked=c.events_checked,
                calls=[[e["src"], e["dst"]] for e in events if e["kind"] == "call"],
                hart_id_returns=[[e["dst"], e["a0"]] for e in events
                                 if e["kind"] == "return" and e["src"] == "hart_id"],
                request_stores=int(c.request_store_seen), status_attempts=int(c.status_read_attempted),
                status_reads=int(c.retired_status_word is not None), retired_status_word=c.retired_status_word,
                acquire_returned=c.acquire_returned, bookkeeping=list(c.bookkeeping),
                tail_to_release=any(e["kind"] == "tail" for e in events),
                cpu_release_stores=int(c.cpu_release_store_seen), caller_returned=c.outcome == "returned",
                open_frames=[f.callee for f in c.open_frames])


def actual_inputs():
    """Return a compact JSON-serializable report from the local checked pair."""
    import return_run as r

    p = r.p
    imgs = p.views()
    section = p.get(p.HERE / "PAIR.json")["build"]["sections"][".return_text"]
    size = section["bytes"]
    _need(section["pc"] == p.BODY and type(size) is int and 0 < size <= p.END - p.BODY,
          "invalid source-body extent")
    names = ("parent", "child")
    for name in names:
        _check_native(r, imgs[name][0])
    start = p.BODY - r.BASE
    _need(p.digest(imgs["child"][0][start:start + size]) == section["sha256"], "wrong source-body bytes")

    fixtures = r.single_cases()
    rows = {}
    for key in ("h0:empty", "h0:middle", "h7:empty", "h7:middle"):
        s = fixtures[key]
        # Exactly the ordinary CPU-held ID and argument selection in s9:255–256.
        raw = s.tokens()[1][0] | (0xa5c30000 if s.decorated else 0)
        full = r.compare(imgs, s, raw, size)
        stopped = r.compare(imgs, s, raw, size, stop="status")
        row = rows[key] = {}
        for name, complete, partial in zip(names, full, stopped, strict=True):
            kwargs = dict(child=name == "child", body_size=size)
            normal = _project(r, complete, s, **kwargs)
            pending = _project(r, partial, s, **kwargs)
            pair = row[name] = dict(normal=_report(normal, s), pending=_report(pending, s))
            _need((pair["normal"]["outcome"], pair["pending"]["outcome"]) == ("returned", "pending"),
                  "wrong endpoints for the normal and stopped runs")
            _need(normal[:len(pending) - 1] == pending[:-1], "status cut differs before stop")
    reports = [record for row in rows.values() for pair in row.values() for record in pair.values()]
    return dict(cases=rows, normal_histories=sum(row["outcome"] == "returned" for row in reports),
                pending_histories=sum(row["outcome"] == "pending" for row in reports),
                physical=False, engine_retirement_observed=False,
                scope="One ordinary public CPU put per offline run. Only mhartid is modeled for hart 7.",
                limits=["Load completion inferred from the attributed read and next instruction in fixture RAM",
                        "No physical grant, arbitration, mutual exclusion, DMA retirement or buffer reuse measured"])
