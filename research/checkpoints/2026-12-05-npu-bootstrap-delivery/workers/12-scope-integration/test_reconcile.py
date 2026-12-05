"""Offline tests and in-memory attribution controls; never deliver any messages."""
import argparse
import copy
import json
import struct
import sys
import unittest

import reconcile as r


def h(label):
    return r.sha(label.encode("ascii"))


def bind_capture(inputs, raw, **other):
    # TEST ONLY: issue a new test anchor so that relational checks, not merely
    # the outer digest, have to reject the altered data. Never write these bytes.
    receipt = json.loads(inputs["receipt"])
    receipt["capture_sha256"] = r.sha(raw)
    encoded = r.canonical(receipt)
    return dict(inputs, capture=raw, receipt=encoded, receipt_sha256=r.sha(encoded), **other)


def altered(inputs, mutator):
    doc = json.loads(inputs["capture"])
    mutator(doc)
    return bind_capture(inputs, r.canonical(doc))


def fixture(exported=True):
    """Invented observations in the producer's shape; no wire bytes are built."""
    module_pins = {k: h(k) for k in ("synthetic-mt76.ko", "synthetic-provider.ko")}
    functions = {}
    for name, pc in zip(r.FUNCTIONS, (0x112000, 0x110000, 0x10f000, 0x111000)):
        module = "synthetic-mt76.ko" if name == r.MT else "synthetic-provider.ko"
        functions[name] = dict(pc=pc, bytes=0x100, elf=h(module + ".relocated"),
                               module=module_pins[module], sha256=h(name))
    session, mem, retry = (functions[k]["pc"] for k in (r.SESSION, r.MEM, r.RETRY))
    call, link, sp = session + 0x18, session + 0x1c, 0x12345000
    bl = 0x94000000 | (((mem - call) // 4) & 0x3ffffff)
    host = dict(functions=functions, module_pins=module_pins,
                entries=[[r.SESSION, session, 0x100000, sp + 32], [r.MEM, mem, link, sp]] +
                        [[r.RETRY, retry, mem + 8, sp - 16] for _ in range(6)],
                provider_call=dict(link=link, sp=sp, call_pc=call, call_word=bl),
                provider_ret=[r.RETRY, retry + 0x78, link, sp, 0], caller_resume=[link, link, sp, 0],
                software_delays=60, discovery=[dict(serial=1, request=h("discover"), reply=h("discovered"))],
                frames=[], outer_probe_returned=False, endpoint_entered=False,
                simulated_kernel_services=True, host_entry=r.SESSION, mt76_probe_executed=False)
    island = [f"w29_{s[1]}_route" for s in r.SPEC] + ["w29_read_byte", "w29_read_word"]
    sy = {k: dict(pc=0x8405c000 + i * 32) for i, k in enumerate(island)}
    pair = r.canonical({"build": {"symbols": sy}})
    nominal, values = [], []
    for api, _, _, _, width, _, _ in r.SPEC:
        value = 0xb0 + api if width == 1 else 0xa0b0c000 + api
        values.append(value)
        pin = dict(api=api, header=0x1010, request=h(f"nominal-{api}"),
                   value_sha256=r.sha(value.to_bytes(width, "little")))
        nominal.append(pin)
        host["frames"].append(dict(serial=len(nominal) + 1, api=api, header=pin["header"], bytes=12,
                                   request=pin["request"], reply=pin["request"], flags=7,
                                   host_service_link=retry + 16))
    ptr = h("synthetic nonzero pointer token")
    samples, cohorts = {}, {}
    for side in ("parent", "child"):
        samples[side], rows = {}, []
        timeline = [["store", r.ZERO_STORE, "zero"], ["builder-read", r.FIRST_READ, "zero"]]
        for serial, (spec, value, pin) in enumerate(zip(r.SPEC, values, nominal), 2):
            api, name, entry, span, width, call, inner = spec
            txcheck = api == 32
            dpc, dsp = 0x84051008 + 8 * serial, 0x80200000
            dlink = dpc + 4
            events = [["public-irq", 0x840030b2, 0x84001000], ["binding", 0x84051000, 0x84001004],
                      ["dispatch", dpc, dlink], ["wrapper", entry, dlink]]
            if txcheck:
                events += [["pre-diagnostic-call", 0x8400fba0, 0x8400fba4],
                           ["pre-diagnostic-link", 0x8400fba4, 0x8400fba4]]
            pc = 0x8400fba4 if txcheck else entry
            if side == "child":
                pc = sy["w29_read_byte" if width == 1 else "w29_read_word"]["pc"]
                events.append(["C-reader", pc, sy[f"w29_{name}_route"]["pc"] + 12])
            events += [["value-read", pc, width], ["implementation", inner, call + 4]]
            if txcheck:
                events.append(["resident-store", r.STORE, ptr])
            events += [["implementation-link", call + 4, call + 4],
                       ["wrapper-ret", entry + span - 2, dlink], ["binding-link", dlink, dlink, 1]]
            samples[side][name], cuts = {}, {}
            for cut in r.CUTS:
                native = cut in ("implementation", "implementation-link")
                g = [0] * 32
                g[1], g[2] = (call + 4, dsp - 16) if native else (dlink, dsp)
                g[10] = {"wrapper": 0x81110100, "implementation": value,
                         "implementation-link": value, "wrapper-ret": 1, "binding-link": 1}[cut]
                samples[side][name][cut] = g
                cuts[cut] = dict(gpr=r.sha(struct.pack("<32I", *g)), ra=g[1], sp=g[2])
            request = pin["request"]
            rows.append(dict(api=api, name=name, serial=serial, bytes=12, request=request,
                             reply=request, snapshot=request, flags=7, events=events, cuts=cuts,
                             dispatch=dict(pc=dpc, word=0x280e7, size=4, target=entry, link=dlink, sp=dsp),
                             ret_target=dlink, loads=[dict(pc=pc, offset=8, width=width,
                                                          value_sha256=pin["value_sha256"])]))
            timeline.append(["submit", api, serial])
            if txcheck:
                timeline.append(["store", r.STORE, ptr])
            timeline.append(["reply", api, serial])
            if txcheck:
                timeline += [["wait", r.DELAY, 100], ["builder-read", r.RE_READ, ptr]]
        cohorts[side] = dict(pre={"synthetic_role": side}, host=copy.deepcopy(host), requests=rows,
                             timeline=timeline, clear_halfwords=0x7000, reset_stop=r.DELAY)
    doc = dict(schema=r.SCHEMA, scope=r.SCOPE, pair=r.sha(pair), source_lock=h("synthetic lock"),
               cohorts=cohorts, physical=False, observer_writes=False, fixture_sequence_sent=False,
               notes="synthetic metadata; not a measurement")
    registers = None
    if exported:
        registers = r.canonical(samples)
        doc["register_capture"] = r.sha(registers)
    else:
        doc["samples"] = samples
    receipt = dict(schema=r.RECEIPT, pair=doc["pair"], source_lock=doc["source_lock"],
                   module_pins=module_pins, functions=functions, nominal=nominal)
    return bind_capture(dict(receipt=r.canonical(receipt), pair=pair, registers=registers), r.canonical(doc))


def attribution_cases(inputs):
    """Yield controls made from the supplied evidence, not alternate send paths."""
    yield "changed receipt bytes", "receipt", dict(inputs, receipt=inputs["receipt"] + b"\n")
    yield "changed capture bytes", "receipt", dict(inputs, capture=inputs["capture"] + b"\n")
    yield "substituted PAIR bytes", "rv32_results", dict(inputs, pair=inputs["pair"] + b"\n")
    if inputs["registers"] is not None:
        yield "changed export bytes", "register_samples", dict(inputs, registers=inputs["registers"] + b"\n")

    def wrong_elf(c):
        f = c["cohorts"]["child"]["host"]["functions"][r.MEM]
        f["elf"] = r.sha(f["elf"].encode("ascii"))

    def different_request(c):
        a, b, *_ = c["cohorts"]["parent"]["host"]["frames"]
        a["request"] = b["request"]

    def different_snapshot(c):
        a, b, *_ = c["cohorts"]["child"]["requests"]
        a["snapshot"] = b["snapshot"]

    def different_reply(c):
        a, b, *_ = c["cohorts"]["parent"]["host"]["frames"]
        a["reply"] = b["request"]

    def substitute_parent(c):
        c["cohorts"]["child"] = copy.deepcopy(c["cohorts"]["parent"])

    for name, check, change in (
        ("foreign relocated ELF", "module_provenance", wrong_elf),
        ("request attributed to the wrong serial", "linux_requests", different_request),
        ("different validated snapshot", "rv32_results", different_snapshot),
        ("cross-transaction reply", "continuous_delivery", different_reply),
        ("parent data in child role", "rv32_results", substitute_parent),
        ("fixture sends attributed to compiled host", "linux_requests",
         lambda c: c.update(fixture_sequence_sent=True)),
    ):
        yield name, check, altered(inputs, change)

    doc = json.loads(inputs["capture"])
    samples = doc["samples"] if "samples" in doc else json.loads(inputs["registers"])
    samples["child"]["band0"]["wrapper"][5] ^= 1
    if "samples" in doc:
        changed = bind_capture(inputs, r.canonical(doc))
    else:
        raw = r.canonical(samples)
        doc["register_capture"] = r.sha(raw)
        changed = bind_capture(inputs, r.canonical(doc), registers=raw)
    yield "register data with a valid export pin but the wrong cut digest", "register_samples", changed


class TestReconcile(unittest.TestCase):
    def setUp(self):
        self.inputs = fixture()

    def check_result(self, inputs, section, status):
        out = r.verify(**inputs)
        self.assertFalse(out["ok"], out)
        self.assertEqual(out["checks"][section]["status"], status, out)
        return out["checks"]

    def test_both_producer_forms(self):
        for inputs in (self.inputs, fixture(exported=False)):
            with self.subTest(external=inputs["registers"] is not None):
                out = r.verify(**inputs)
                self.assertTrue(out["ok"], out)
                self.assertEqual(out["checks"]["linux_requests"]["detail"]["apis"], [18, 32, 8, 23, 7, 12])
                self.assertEqual(out["device_ownership"]["status"], "not_observed")

    def test_real_validator_rejects_attribution_controls(self):
        for inputs in (self.inputs, fixture(exported=False)):
            for name, section, changed in attribution_cases(inputs):
                with self.subTest(control=name, exported=inputs["registers"] is not None):
                    self.check_result(changed, section, "invalid")

    def test_missing_export_is_not_full_comparison(self):
        q = self.check_result(dict(self.inputs, registers=None), "register_samples", "missing")
        self.assertEqual(q["a_b_observations"]["status"], "verified")
        self.check_result(dict(self.inputs, receipt_sha256=None), "receipt", "missing")

    def test_bad_discovery_or_native_call_cannot_be_continuous(self):
        def bad_bl(c):
            c["cohorts"]["parent"]["host"]["provider_call"]["call_word"] = 0x94000000

        def no_discovery(c):
            c["cohorts"]["child"]["host"]["discovery"].clear()

        q = self.check_result(altered(self.inputs, bad_bl), "linux_requests", "invalid")
        self.assertEqual(q["continuous_delivery"]["status"], "blocked")
        self.check_result(altered(self.inputs, no_discovery), "linux_requests", "missing")

    def test_extra_nominal_row_and_gap_are_not_accepted(self):
        def repeat(c):
            frames = c["cohorts"]["parent"]["host"]["frames"]
            frames.append(copy.deepcopy(frames[-1]))

        def lose_boundary(c):
            c["cohorts"]["child"]["timeline"].remove(["reply", 18, 2])

        self.check_result(altered(self.inputs, repeat), "linux_requests", "invalid")
        self.check_result(altered(self.inputs, lose_boundary), "continuous_delivery", "missing")

    def test_delay_needs_observed_store_and_reread(self):
        def early(c):
            t = c["cohorts"]["parent"]["timeline"]
            store = next(i for i, e in enumerate(t) if e[:2] == ["store", r.STORE])
            wait = t.index(["wait", r.DELAY, 100])
            t[store], t[wait] = t[wait], t[store]

        def missing_wait(c):
            for cohort in c["cohorts"].values():
                cohort["timeline"].remove(["wait", r.DELAY, 100])

        def foreign_read(c):
            t = c["cohorts"]["parent"]["timeline"]
            next(e for e in t if e[:2] == ["builder-read", r.RE_READ])[2] = h("not observed at store")

        self.check_result(altered(self.inputs, early), "effect_before_delay", "invalid")
        self.check_result(altered(self.inputs, foreign_read), "effect_before_delay", "invalid")
        q = self.check_result(altered(self.inputs, missing_wait), "effect_before_delay", "missing")
        self.assertEqual(q["continuous_delivery"]["status"], "verified")
        self.assertEqual(q["a_b_observations"]["status"], "verified")

    def test_nominal_delivery_does_not_imply_equal_host_observations(self):
        def different_lr(c):
            c["cohorts"]["child"]["host"]["frames"][0]["host_service_link"] += 4

        q = self.check_result(altered(self.inputs, different_lr), "a_b_observations", "invalid")
        self.assertEqual(q["continuous_delivery"]["status"], "verified")

    def test_duplicate_key_and_boolean_count_fail_closed(self):
        raw = self.inputs["capture"][:-1] + b',"schema":"w29-provider/v1"}'
        self.check_result(bind_capture(self.inputs, raw), "receipt", "invalid")
        self.check_result(altered(self.inputs, lambda c: c.update(observer_writes=0)), "receipt", "invalid")


def local_controls(argv):
    parser = argparse.ArgumentParser(description="Run rejected-attribution controls on copies of a pinned local capture")
    for k in ("capture", "receipt", "receipt-sha256", "pair"):
        parser.add_argument("--" + k, required=True)
    parser.add_argument("--registers")
    inputs = vars(parser.parse_args(argv))
    try:
        for k in ("capture", "receipt", "pair", "registers"):
            inputs[k] = r.read(inputs[k])
    except (r.Invalid, r.Missing) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    base = r.verify(**inputs)
    if not base["ok"]:
        print(json.dumps(base, indent=2))
        return 1
    results = []
    for name, section, changed in attribution_cases(inputs):
        out = r.verify(**changed)
        record = out["checks"][section]
        results.append(dict(control=name, check=section, rejected=not out["ok"] and record["status"] == "invalid",
                            observation=record))
    print(json.dumps(results, indent=2))
    return 0 if all(q["rejected"] for q in results) else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--on-local"]:
        raise SystemExit(local_controls(sys.argv[2:]))
    unittest.main()
