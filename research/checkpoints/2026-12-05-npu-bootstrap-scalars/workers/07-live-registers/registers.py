"""Offline W30 register evidence checker, scoped to the stock and candidate
normal band notice and zero force-setter invocations. No firmware execution,
input generation, hardware access, or authentication of the trace producer.

The types below are a normalized interface, NOT the W30_REGISTERS wire schema.
An adapter must select the two independently measured images and the matching
normal invocations, and preserve measured PCs, x0..x31 words, flag accesses
and actual control transfers. In particular a resume PC is an observed return
destination for that invocation, not a copy of an x1 value or a symbol lookup.
Accesses are actual flag events attributed to their dynamic entry/rejoin span;
ordinals preserve measured per-image order/identity across the spans. Route
stack traffic is out of scope. Missing measurements must fail, not be inferred
from instruction semantics. No measured values are returned in the report.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


class EvidenceError(ValueError):
    """Failure with a fixed, receipt-value-free diagnostic."""


@dataclass(frozen=True, repr=False)
class Cut:
    pc: int
    gpr: tuple[int, ...]  # Exactly 32 unsigned RV32 words in architectural order.


@dataclass(frozen=True, repr=False)
class FlagAccess:
    ordinal: int
    write: bool
    address: int  # CPU-local model location, not a physical resource address.
    width_bytes: int
    value: int  # Observed write payload or read result; do not mask in the adapter.


@dataclass(frozen=True, repr=False)
class Window:
    entry: Cut
    rejoin: Cut
    accesses: tuple[FlagAccess, ...] = ()


@dataclass(frozen=True, repr=False)
class LoggerRun:
    transfer_pc: int  # Source of the observed transfer into the logger.
    entry_pc: int
    entry_ra: int
    resume_pc: int  # Actual destination of the return from this logger invocation.
    entry_a2: int | None = None  # Required for the terminal band logger only.


@dataclass(frozen=True, repr=False)
class ReturnEdge:
    source_pc: int
    target_pc: int


@dataclass(frozen=True, repr=False)
class Image:
    windows: dict[str, Window]
    band_logger: LoggerRun
    force_logger: LoggerRun
    setter_return: ReturnEdge


# s1 replacement geometry, independently corroborated by s3/s4 native code.
_SITES = {
    "band": (0x8400DCC2, 0x8400DCC6),
    "store": (0x8400DAD4, 0x8400DAD8),
    "first": (0x8400DAE0, 0x8400DAE4),
    "second": (0x8400DB0A, 0x8400DB0E),
    "third": (0x8400DB0E, 0x8400DB12),
}
# s2 band0/force implementation_ra in both cohorts; not the outer dispatch link.
_BAND_LINK = 2214657940
_SETTER_LINK = 2214657816
# s3 tail jump; s4 logger JAL, its next PC, and the nominal setter RET.
_LOGGER = 0x840048F4
_BAND_TAIL = 0x8400DCD6
_FORCE_CALL = 0x8400DB06
_FORCE_LOG_LINK = 0x8400DB0A
_SETTER_RET = 0x8400DB1E
_U32 = (1 << 32) - 1
_NGPR = 32
_RA, _S0, _A0, _A2, _A5 = 1, 8, 10, 12, 15
_BAND_LUI, _BAND_ADDI = 0x2000, 0x32B
_LINE = _BAND_LUI + _BAND_ADDI
_FLAG = (0x8400DAD0 + (0xBA8F5 << 12) - 0x58) & _U32  # s4 AUIPC + SB.
_FLAG_OPERANDS = {"store": (_A5, -0x58), "first": (_A5, -0x64),
                  "second": (_S0, 0), "third": (_S0, 0)}


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise EvidenceError(message)


def _word(v: object) -> bool:
    return type(v) is int and 0 <= v <= _U32


def _exact(value: object, expected: int, message: str) -> None:
    _need(_word(value) and value == expected, message)


def _cut(cut: Cut, pc: int, where: str) -> None:
    _need(type(cut) is Cut, f"{where}: missing cut")
    _exact(cut.pc, pc, f"{where}: wrong cut PC")
    _need(type(cut.gpr) is tuple and len(cut.gpr) == _NGPR,
          f"{where}: expected exactly 32 GPR words")
    for i, value in enumerate(cut.gpr):
        _need(_word(value), f"{where}: invalid RV32 word x{i}")
    _exact(cut.gpr[0], 0, f"{where}: x0 is not zero")


def _equal_gpr(left: tuple[int, ...], right: tuple[int, ...], where: str) -> int:
    for i in range(_NGPR):
        _need(left[i] == right[i], f"{where}: x{i} mismatch")
    return _NGPR


def _logger(run: LoggerRun, from_pc: int, link: int, where: str, *, band: bool) -> None:
    _need(type(run) is LoggerRun, f"{where}: missing logger observation")
    _exact(run.transfer_pc, from_pc, f"{where}: wrong observed transfer source")
    _exact(run.entry_pc, _LOGGER, f"{where}: wrong logger entry PC")
    _exact(run.entry_ra, link, f"{where}: wrong entry ra provenance")
    _exact(run.resume_pc, link, f"{where}: wrong observed resume PC")
    if band:
        _exact(run.entry_a2, _LINE, f"{where}: wrong diagnostic line")


def _effects(image: Image, cohort: str) -> None:
    previous_event = -1
    stored_byte = None
    for site in _SITES:
        window = image.windows[site]
        where = f"{cohort} {site}"
        entry, rejoin = window.entry.gpr, window.rejoin.gpr
        link = (_BAND_LINK if site == "band" else
                _SETTER_LINK if site in ("store", "first") else _FORCE_LOG_LINK)
        _exact(entry[_RA], link, f"{where} entry: wrong ra provenance")
        _exact(rejoin[_RA], link, f"{where} rejoin: wrong ra provenance")
        expected = list(entry)
        _need(type(window.accesses) is tuple, f"{where}: missing flag observations")
        if site == "band":
            _need(not window.accesses, f"{where}: unexpected flag access")
            _exact(entry[_A2], _BAND_LUI, f"{where}: wrong native line input")
            expected[_A2] = entry[_A2] + _BAND_ADDI
        else:
            _need(len(window.accesses) == 1 and type(window.accesses[0]) is FlagAccess,
                  f"{where}: expected one observed flag access")
            access = window.accesses[0]
            _need(type(access.ordinal) is int and access.ordinal > previous_event,
                  f"{where}: flag access is not a distinct ordered observation")
            previous_event = access.ordinal
            write = site == "store"
            _need(access.write is write, f"{where}: wrong flag access direction")
            _exact(access.width_bytes, 1, f"{where}: wrong flag width")
            base, offset = _FLAG_OPERANDS[site]
            _exact(access.address, _FLAG, f"{where}: wrong fixed flag location")
            _exact((entry[base] + offset) & _U32, _FLAG,
                   f"{where}: wrong native effective flag location")
            if write:
                low_byte = entry[_A0] & 0xFF
                _need(low_byte == 0, f"{where}: not the nominal zero invocation")
                _exact(access.value, low_byte, f"{where}: wrong store byte")
                stored_byte = access.value
            else:
                _need(stored_byte is not None, f"{where}: missing preceding store")
                _exact(access.value, stored_byte, f"{where}: wrong returned flag byte")
                expected[_A5] = access.value  # LBU: compare the full zero-extended word.
        _equal_gpr(rejoin, tuple(expected), f"{where} instruction effect")

    _logger(image.band_logger, _BAND_TAIL, _BAND_LINK,
            f"{cohort} band terminal logger", band=True)
    _logger(image.force_logger, _FORCE_CALL, _FORCE_LOG_LINK,
            f"{cohort} force nested logger", band=False)
    edge = image.setter_return
    _need(type(edge) is ReturnEdge, f"{cohort}: missing setter return observation")
    _exact(edge.source_pc, _SETTER_RET, f"{cohort} setter return: wrong RET source")
    _exact(edge.target_pc, _SETTER_LINK, f"{cohort} setter return: wrong observed target")


def verify(reference: Image, candidate: Image) -> dict[str, int | bool]:
    """Compare two independently normalized observations, never report their words."""
    cohorts = (("reference", reference), ("candidate", candidate))
    _need(reference is not candidate, "expected two independent image observations")
    for cohort, image in cohorts:
        _need(type(image) is Image, f"{cohort}: missing image observation")
        _need(type(image.windows) is dict and set(image.windows) == set(_SITES),
              f"{cohort}: expected all five replacement windows")
        for site, (entry_pc, rejoin_pc) in _SITES.items():
            where = f"{cohort} {site}"
            window = image.windows[site]
            _need(type(window) is Window, f"{where}: missing window")
            _cut(window.entry, entry_pc, f"{where} entry")
            _cut(window.rejoin, rejoin_pc, f"{where} rejoin")

    cut_pairs = register_pairs = adjacent_pairs = 0
    for site in _SITES:
        ref, cand = reference.windows[site], candidate.windows[site]
        for phase in ("entry", "rejoin"):
            register_pairs += _equal_gpr(getattr(ref, phase).gpr, getattr(cand, phase).gpr,
                                         f"{site} {phase}")
            cut_pairs += 1
    for cohort, image in cohorts:
        # Both are anchored at the same native PC above. No instruction lies
        # between the second rejoin and third entry in this invocation.
        _equal_gpr(image.windows["second"].rejoin.gpr, image.windows["third"].entry.gpr,
                   f"{cohort} second rejoin / third entry")
        adjacent_pairs += 1
        _effects(image, cohort)

    return {"replacement_sites": len(_SITES), "cut_pairs": cut_pairs,
            "register_pairs": register_pairs, "adjacent_cut_pairs": adjacent_pairs,
            "absolute_return_provenance_checked": True, "byte_and_line_effects_checked": True}


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def _non_json_constant(_: str) -> None:
    raise EvidenceError("non-JSON numeric constant")


def check(adapter: Callable[[object], tuple[Image, Image]] | None = None) -> dict[str, int | bool]:
    """Read the file named by W30_REGISTERS; require a trusted local measured adapter.

    The adapter takes the parsed JSON and returns (reference, candidate). There
    is no guessed wire mapping, aggregate-pass shortcut, or fixture fallback.
    """
    path = os.environ.get("W30_REGISTERS")
    _need(bool(path), "W30_REGISTERS must name a private JSON file")
    _need(callable(adapter), "a measured W30_REGISTERS adapter is required")
    try:
        receipt = Path(path)
        _need(receipt.is_file(), "receipt is not a regular file")
        with receipt.open(encoding="utf-8") as stream:
            document = json.load(stream, object_pairs_hook=_unique_keys,
                                 parse_constant=_non_json_constant)
    except (OSError, ValueError, RecursionError):
        raise EvidenceError("cannot read valid W30_REGISTERS private JSON") from None
    try:
        normalized = adapter(document)
    except Exception:
        # Third-party parse errors can include receipt values; do not forward them.
        raise EvidenceError("measured W30_REGISTERS adapter rejected the receipt") from None
    _need(type(normalized) is tuple and len(normalized) == 2,
          "adapter must supply a reference and a candidate observation")
    return verify(*normalized)
