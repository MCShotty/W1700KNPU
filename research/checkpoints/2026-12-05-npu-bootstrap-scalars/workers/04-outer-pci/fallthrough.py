"""Read-only verification of W30's success prefix and stop before the next BL.

The receipts supply observations; the relocated ELF supplies instructions and
symbol addresses. Nothing here dispatches or models the exchange at the stop.
"""
from hashlib import sha256

from actual import _ELF, _SESSION, _SIDES, _digest, _eq_int, _need, _object, _rows


_PROVIDER_FILE = "airoha_npu.elf"
_PROVIDER_SHA = "c685325d9ea1eb74803b14f479c36c3176e7553c3361077842f6a87af80a367a"  # HOST and PROVIDER
_CONTROL = "npu_linux_control_exchange"
_SCOPE = "normal-real-PCI/success-fallthrough/stop-before-next-control-call"
_BIND = 1  # W1 selector at this pinned BIND site, not a request payload


def _no_execution(outer, stop):
    """Check observation flags only; ELF bytes alone cannot prove non-entry."""
    _need(outer.get("physical") is False and outer.get("primary_returned") is False,
          "outer boundary must be nonphysical with no primary return")
    _need(_eq_int(outer.get("additional_requests"), 0), "expected no additional requests")
    _need(stop.get("entered") is False and stop.get("returned") is False,
          "expected stop before next call entry, with no return")


def _signed(field, bits):
    sign = 1 << (bits - 1)
    return (field ^ sign) - sign


def _mov_register(word, width, rd, rm):
    # MOV (register) is ORR with ZR as Rn and LSL #0.
    opcode = 0xaa0003e0 if width == 64 else 0x2a0003e0
    return word & 0xffe0ffe0 == opcode and word & 31 == rd and (word >> 16) & 31 == rm


def _decode(session, control, resume, result):
    copy, condition, receiver, operation, call = (session.word(resume + 4*i) for i in range(5))
    _need(_mov_register(copy, 32, 22, 0), "expected MOV W22, W0 at inner resume")
    _need(condition & 0xff00001f == 0x35000000, "expected CBNZ W0 on the error edge")
    branch_pc = resume + 4
    error_pc = branch_pc + 4 * _signed((condition >> 5) & 0x7ffff, 19)
    session.word(error_pc)  # bounded destination, not an observation of that path
    _need(error_pc != branch_pc + 4, "error edge aliases the fallthrough")
    # The preceding MOV only copies the returned W0; CBNZ tests W0 directly.
    _need(_eq_int(result, 0), "CBNZ W0 would not be untaken without the recorded zero result")
    _need(_mov_register(receiver, 64, 0, 23), "expected MOV X0, X23 on the success path")
    _need(operation & 0xffe0001f == 0x52800001, "expected MOVZ W1 with LSL #0")
    w1 = (operation >> 5) & 0xffff
    _need(w1 == _BIND, "prepared W1 is not the BIND selector")
    call_pc = resume + 16
    _need(call & 0xfc000000 == 0x94000000, "next instruction is not BL imm26")
    target = call_pc + 4 * _signed(call & 0x03ffffff, 26)
    _need(target == control.pc, "next BL does not target the pinned ELF control symbol")
    prefix = [[resume + 4*i, word] for i, word in enumerate((copy, condition, receiver, operation))]
    return prefix, {"pc": branch_pc, "target": error_pc, "taken": False}, {
        "pc": call_pc, "word": call, "target": target, "symbol": _CONTROL,
        "operation": "BIND", "prepared_w1": w1,
    }


def _slot(outer_run, pci_run, mt76, session):
    # The validated PCI route has exactly one indirect call. BLR identifies
    # its register, not the runtime destination or the receiver identity.
    call, = (row for row in pci_run["calls"] if row["kind"] == "BLR")
    pc = call["call_pc"]
    word = mt76.word(pc)
    rn = (word >> 5) & 31
    _need(word & 0xfffffc1f == 0xd63f0000 and rn == 1, "expected BLR X1 in mt76_npu_init")
    observed, = _rows(outer_run["indirect"], 1, "expected one observed indirect call")
    _object(observed, "invalid indirect call observation", ("pc", "word", "link", "target", "register", "receiver"))
    _need(all(_eq_int(observed[key], value) for key, value in (
        ("pc", pc), ("word", word), ("link", call["link"]), ("target", session.pc), ("register", rn),
    )) and observed["receiver"] == pci_run["lookup_return"]["object"],
          "outer indirect call disagrees with PCI route or ELF")

    read, = _rows(outer_run["slot_reads"], 1, "expected one observed session slot read")
    _object(read, "invalid session slot observation", ("pc", "width", "object"))
    # Identity, width and absence of writes are observed metadata, not a
    # reconstruction of the slot contents from the BLR encoding.
    _need(_eq_int(read["pc"], pc - 8) and _eq_int(read["width"], 8) and
          read["object"] == outer_run["slot_initial"] == "provider-session" and outer_run["slot_writes"] == [],
          "session slot observation disagrees with the measured indirect call")
    mt76.word(read["pc"])


def verify(outer, *, host, pci, pci_bytes, effects_bytes, provider_image, mt76):
    """Extend an already checked PCI route with the separately recorded stop.

    ``pci`` was parsed from ``pci_bytes`` and validated by actual.check, which
    also checked EFFECTS from ``effects_bytes`` and the mt76 body. Use those
    same byte buffers for the receipt links; never reserialize the reports.
    """
    _object(outer, "invalid OUTER_BOUNDARY receipt", (
        "additional_requests", "cohorts", "effects", "pci", "physical", "primary_returned",
        "producer", "schema", "scope",
    ))
    _need(outer["schema"] == "w30-outer-boundary/v1" and outer["scope"] == _SCOPE,
          "wrong outer boundary schema or scope")
    _need(outer["pci"] == sha256(pci_bytes).hexdigest() and outer["effects"] == sha256(effects_bytes).hexdigest(),
          "outer boundary does not link the raw PCI and EFFECTS receipts")
    _need(_digest(outer["producer"]) and outer["producer"] == host.get("source_lock"),
          "outer boundary producer disagrees with HOST source lock")
    _need(sha256(provider_image).hexdigest() == _PROVIDER_SHA == host["elf"][_PROVIDER_FILE],
          "outer boundary requires the exact relocated provider ELF")
    functions = _ELF(provider_image).functions({_SESSION, _CONTROL})
    session, control = functions[_SESSION], functions[_CONTROL]

    cohorts = _object(outer["cohorts"], "missing outer boundary cohorts", _SIDES)
    checked = {}
    for side in _SIDES:
        run = _object(cohorts[side], "invalid outer boundary cohort", (
            "indirect", "next_call", "slot_initial", "slot_reads", "slot_writes", "success_prefix",
        ))
        stop = _object(run["next_call"], "invalid next call observation", (
            "entered", "operation", "pc", "returned", "symbol", "target", "word",
        ))
        _no_execution(outer, stop)
        pci_run = pci["cohorts"][side]
        _slot(run, pci_run, mt76, session)
        ret = pci_run["inner_return"]
        prefix, error_branch, next_call = _decode(session, control, ret["link"], ret["result"])
        rows = run["success_prefix"]
        _need(type(rows) is list and len(rows) == len(prefix) and all(
            type(row) is list and len(row) == 2 and _eq_int(row[0], pc) and _eq_int(row[1], word)
            for row, (pc, word) in zip(rows, prefix)
        ), "observed success prefix disagrees with the four ELF instructions at inner resume")
        _need(all(_eq_int(stop[key], next_call[key]) for key in ("pc", "word", "target")) and
              stop["symbol"] == next_call["symbol"] and stop["operation"] == next_call["operation"],
              "observed next call disagrees with the ELF stop PC, BL, symbol or BIND selector")
        checked[side] = {
            "success_prefix": prefix, "error_branch": error_branch,
            "next_call": dict(next_call, entered=stop["entered"], returned=stop["returned"]),
        }
    return {"cohorts": checked, "additional_requests": outer["additional_requests"],
            "physical": outer["physical"], "primary_returned": outer["primary_returned"]}
