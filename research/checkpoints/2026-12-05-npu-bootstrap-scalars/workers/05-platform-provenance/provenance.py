"""Check a premeasured, offline Linux prefix; never run a driver or a provider.

`Capture` is a normalized witness contract, NOT the W30 receipt schema. The
current adapter must derive checkpoints from executed instructions/transfers
and observed object dataflow, not from the reference symbol table. Project the
observed call stacks onto the relevant *invocations* (omit unrelated wrappers).
Use opaque object lifetime IDs, including for observed aliases of a radio.
`Loaded` describes the stable executable map for this capture, with hashes of
the exact module objects used to link it. The adapter must establish that the
PCs belong to that map, not to a substitute hook. `Pins` come independently
from the approved source-matched build, including its endpoint entry guards.
Neither the trace producer nor the approval of the build is authenticated here.

The allocator and DT node result are modeled. Native lookup must be observed
using a platform object associated with that node and returning the provider
reference derived from that object. A modeled helper may supply the platform
object; its execution does not count as native lookup. Endpoint watches are
independent of the selected milestones: normalize their actual arm/disarm,
entry counts and loss accounting, not the absence of a filtered event.

Scope ends at the recorded stop, not at probe completion. Provider *entry*
is checked, not successful firmware replies, guest callbacks, the nested inner
return, endpoint binding, or any physical behavior. To claim the larger W30
path, join the separate callback/return proof to the same capture and window.
The W29 host-completion reader is a separate predecessor check, not a source
of W30 milestones, module pins or coverage.
"""
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path
import re


class EvidenceError(ValueError):
    """Missing, inconsistent, or out-of-scope evidence."""


class Step(Enum):
    PCI_ENTRY = "pci-entry"
    RADIO_STORAGE = "radio-storage"
    RADIO_CONSTRUCTED = "radio-constructed"
    MT76_ENTRY = "mt76-entry"
    LOOKUP_ENTRY = "lookup-entry"
    NODE_RESULT = "node-result"
    PLATFORM_USE = "platform-object-use"
    LOOKUP_RETURN = "lookup-return"
    PROVIDER_ENTRY = "provider-entry"


class Service(Enum):
    ALLOCATION = "kernel-allocation"
    DT_NODE = "kernel-dt-node"


MODELED = {Step.RADIO_STORAGE: Service.ALLOCATION, Step.NODE_RESULT: Service.DT_NODE}
NATIVE = frozenset(Step) - MODELED.keys()
# Semantic roles, not artifact filenames. The last role is the corrected provider.
MODULES = frozenset(("mt7996e", "mt76", "mt76-connac-lib", "airoha-provider"))
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Site:
    """Module-relative executable section and byte offset, not a runtime pointer."""
    module: str
    section: str
    offset: int


@dataclass(frozen=True)
class Image:
    module: str
    sha256: str


@dataclass(frozen=True)
class Pins:
    images: tuple[Image, ...]
    sites: Mapping[Step, Site]
    endpoint_sites: tuple[Site, ...]


@dataclass(frozen=True)
class Loaded:
    run: str
    images: tuple[Image, ...]


@dataclass(frozen=True)
class Event:
    """Selected dynamic milestone on a single run-local ordered timeline.

    Object roles in Step order: (), fresh (radio,), constructed (radio,),
    (radio,), (radio,), (radio, node), (node, platform), (platform, provider),
    (provider,). PLATFORM_USE witnesses the native consumer of the platform
    object. LOOKUP_RETURN witnesses the executed return with the derived value;
    its stack is from immediately before the transfer. For a modeled service
    result use the live requesting stack. The model allocator supplies fresh
    storage, not a constructed radio. Frame IDs are not function IDs.
    """
    run: str
    seq: int
    step: Step
    frames: tuple[str, ...]
    origin: Site | Service
    objects: tuple[str, ...] = ()


@dataclass(frozen=True)
class Watch:
    """Inclusive, loss-accounted entry monitor interval on the same timeline."""
    run: str
    site: Site
    first: int
    last: int
    entries: int
    lost: int


@dataclass(frozen=True)
class Capture:
    """Recording fences bracket the milestones; they are not inferred from them."""
    run: str
    first: int
    last: int
    loaded: Loaded
    events: tuple[Event, ...]
    watches: tuple[Watch, ...]


def _require(condition, message):
    if not condition:
        raise EvidenceError(message)


def _uint(value):
    return type(value) is int and value >= 0


def _token(value):
    return type(value) is str and bool(value) and not any(c.isspace() for c in value)


def _sha(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _site(value):
    return (type(value) is Site and type(value.module) is str and value.module in MODULES
            and _token(value.section) and _uint(value.offset))


def _image_hashes(images):
    _require(type(images) is tuple and len(images) == len(MODULES), "require four module images")
    result = {}
    for image in images:
        _require(type(image) is Image and type(image.module) is str and image.module in MODULES
                 and image.module not in result and _sha(image.sha256), "invalid or duplicate module image")
        result[image.module] = image.sha256
    _require(len(set(result.values())) == len(MODULES), "module images must be distinct")
    return result


def _lineage(events):
    pci, storage, made, mt, lookup, node, platform, returned, provider = events
    _require(len(pci.frames) == 1 and storage.frames == made.frames == pci.frames
             and mt.frames[:-1] == pci.frames, "no single PCI construction/mt76 lineage")
    _require(lookup.frames[:-1] == mt.frames and provider.frames[:-1] == mt.frames
             and provider.frames[-1] not in lookup.frames
             and node.frames == platform.frames == returned.frames == lookup.frames,
             "no single live mt76 activation with a completed lookup followed by provider entry")
    _require(len(storage.objects) == 1 and len(node.objects) == len(platform.objects) == len(returned.objects) == 2,
             "missing radio/node/platform/provider dataflow")
    radio = storage.objects[0]
    node_id, device, handle = node.objects[1], platform.objects[1], returned.objects[1]
    _require(not pci.objects and made.objects == mt.objects == lookup.objects == (radio,)
             and node.objects[0] == radio and platform.objects[0] == node_id
             and returned.objects[0] == device and provider.objects == (handle,)
             and len({radio, node_id, device, handle}) == 4, "object lineage mismatch")


def _nonentry(capture, guards):
    _require(type(capture.watches) is tuple, "missing endpoint watch coverage")
    seen = set()
    for watch in capture.watches:
        _require(type(watch) is Watch and watch.run == capture.run and _site(watch.site)
                 and watch.site in guards and watch.site not in seen, "wrong or duplicate endpoint watch")
        _require(all(_uint(n) for n in (watch.first, watch.last, watch.entries, watch.lost))
                 and watch.first <= capture.first < capture.last <= watch.last,
                 "endpoint watch does not cover the recording window")
        _require(watch.lost == 0 and watch.entries == 0, "endpoint watch recorded loss or entry")
        seen.add(watch.site)
    _require(seen == guards, "missing endpoint watch coverage")


def check(capture: Capture, pins: Pins) -> dict:
    """Validate current normalized evidence or raise EvidenceError; no fallback."""
    _require(type(capture) is Capture and type(pins) is Pins, "need current capture and independent pins")
    _require(_token(capture.run) and _uint(capture.first) and _uint(capture.last)
             and capture.first < capture.last, "invalid capture window")
    _require(type(capture.loaded) is Loaded and capture.loaded.run == capture.run, "foreign module observation")
    observed = _image_hashes(capture.loaded.images)
    _require(observed == _image_hashes(pins.images), "loaded module set differs from source-matched pins")
    _require(isinstance(pins.sites, Mapping) and set(pins.sites) == NATIVE
             and all(_site(site) for site in pins.sites.values()), "incomplete or invalid native pins")
    _require(pins.sites[Step.PCI_ENTRY].module == "mt7996e" and pins.sites[Step.MT76_ENTRY].module == "mt76"
             and pins.sites[Step.PROVIDER_ENTRY].module == "airoha-provider"
             and pins.sites[Step.LOOKUP_ENTRY].module == pins.sites[Step.LOOKUP_RETURN].module,
             "wrong owner module for native milestone")
    _require(type(pins.endpoint_sites) is tuple and pins.endpoint_sites and all(map(_site, pins.endpoint_sites)),
             "need independently pinned endpoint guards")
    guards = set(pins.endpoint_sites)
    _require(len(guards) == len(pins.endpoint_sites), "duplicate endpoint pin")

    events = capture.events
    _require(type(events) is tuple and all(type(e) is Event for e in events)
             and tuple(e.step for e in events) == tuple(Step), "missing or misordered milestones")
    previous = capture.first
    for e in events:
        _require(e.run == capture.run and _uint(e.seq) and previous < e.seq < capture.last,
                 "milestones must be strictly ordered inside the same run")
        _require(type(e.frames) is tuple and e.frames and all(map(_token, e.frames))
                 and len(set(e.frames)) == len(e.frames) and type(e.objects) is tuple
                 and all(map(_token, e.objects)), "invalid invocation or object IDs")
        previous = e.seq
        if e.step in MODELED:
            _require(e.origin is MODELED[e.step], f"wrong modeled origin for {e.step.value}")
        else:
            _require(_site(e.origin) and e.origin == pins.sites[e.step], f"no native hit for {e.step.value}")
            _require(e.origin not in guards, "observed endpoint entry among milestones")
    _lineage(events)
    _nonentry(capture, guards)
    return {"scope": "offline-native-pci-mt76-provider-entry-prefix", "window": [capture.first, capture.last],
            "source_matched_modules": sorted(observed), "native_milestones": len(events) - len(MODELED),
            "modeled_services": [service.value for service in MODELED.values()],
            "endpoint_sites_watched": len(guards), "endpoint_entries_in_window": sum(w.entries for w in capture.watches)}


# s2: the observed W29 schema and nominal sequence. No W30 receipt schema here.
_W29_APIS = (18, 32, 8, 23, 7, 12)
_W29_EVENTS = ["bus-return", "regmap-status", "command-ret", "caller-resume"]


def _keys(value, names, message):
    _require(type(value) is dict and value.keys() == set(names.split()), message)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate W29 JSON key")
        result[key] = value
    return result


def check_host_completion(path: str | Path) -> dict:
    """Check the available offline W29 HOST_COMPLETION.json without exporting PCs."""
    with Path(path).open(encoding="utf-8") as stream:
        try:
            data = json.load(stream, object_pairs_hook=_unique_object)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise EvidenceError("invalid W29 JSON") from None
    return verify_host_completion(data)


def verify_host_completion(data: object) -> dict:
    """Check s2 metadata relations, not an independent re-execution of W29."""
    _keys(data, "buffer_read_scope cohorts delivery includes_modeled_kernel_memcpy new_messages physical "
                "provider schema scope", "unexpected W29 host-completion fields")
    _require(data["schema"] == "w29-host-completion/v1"
             and data["scope"] == "six-successful-provider-calls/host-side-receipt-observation"
             and data["buffer_read_scope"] == "CPU instructions in the 12-byte shared source after bus return until command caller resumes"
             and all(data[name] is False for name in ("includes_modeled_kernel_memcpy", "new_messages", "physical"))
             and _sha(data["delivery"]) and _sha(data["provider"]), "wrong W29 scope or provenance")
    cohorts = data["cohorts"]
    _keys(cohorts, "child parent", "missing W29 cohorts")
    for rows in cohorts.values():
        _require(type(rows) is list and len(rows) == len(_W29_APIS), "incomplete W29 cohort")
        for api, row in zip(_W29_APIS, rows):
            _keys(row, "api bus_reply delay_entries entry events link phase post_reply_flag_reads "
                       "post_reply_source_reads real_return resume sp", "unexpected W29 call fields")
            flags = row["post_reply_flag_reads"]
            _require(_uint(row["api"]) and row["api"] == api and _sha(row["bus_reply"])
                     and _uint(row["delay_entries"]) and row["delay_entries"] == 10
                     and row["phase"] == "replied" and row["events"] == _W29_EVENTS
                     and type(flags) is list and len(flags) == 1 and _uint(flags[0]) and flags[0] == 7
                     and row["post_reply_source_reads"] == [], "wrong W29 nominal call or event order")
            ret = row["real_return"]
            _require(all(_uint(row[k]) and row[k] > 0 for k in ("entry", "link", "resume", "sp"))
                     and type(ret) is list and len(ret) == 4 and all(map(_uint, ret))
                     and ret[0] > 0 and ret[0] not in (row["entry"], row["resume"])
                     and ret[1:] == [row["link"], row["sp"], 0] and row["resume"] == row["link"],
                     "W29 return does not match caller continuation/state")
    _require(cohorts["child"] == cohorts["parent"], "W29 cohort observations diverge")
    return {"scope": "w29-host-completion-only", "api_order": [r["api"] for r in cohorts["child"]],
            "calls_by_cohort": {name: len(rows) for name, rows in cohorts.items()}}
