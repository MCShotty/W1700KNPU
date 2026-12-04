"""Runnable, offline regressions for the TXFREE evidence gate."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from txfree_provenance import analyze, unique_keys

HERE = Path(__file__).resolve().parent
FIXTURE_PATH = HERE / "txfree_fixtures.json"
FIXTURES = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
COLD = "cold-init-projection"
RX = "firmware-rx-delivery-projection"
WRONG_DOMAIN = "rx-id-misattributed-as-txfree"
PENDING = "selected-tx1-pending-projection"
ABA = "aba-old-allocation-projection"


def fixture(name):
    return deepcopy(FIXTURES[name])


def current_link():
    case = fixture(ABA)
    case["origin"]["alloc_seq"] = 22
    return case


class ProvenanceTests(unittest.TestCase):
    def check(self, case, **expected):
        result = analyze(case)
        for scope, classification in expected.items():
            self.assertEqual(result[scope]["classification"], classification, result[scope])
        return result

    def test_concrete_fixtures(self):
        self.check(fixture(COLD), setup="observed", cold_slot="observed", txfree="insufficient")
        self.check(fixture(RX), rx_return="observed", txfree="insufficient")
        self.check(fixture(WRONG_DOMAIN), rx_return="observed", native_completion="conflicting",
                   txfree="conflicting")
        self.check(fixture(PENDING), pending="observed", binding="insufficient",
                   native_completion="insufficient", txfree="insufficient")
        self.check(fixture(ABA), pending="observed", binding="stale",
                   native_completion="insufficient", txfree="stale")

    def test_setup_delivery_not_host_errno(self):
        case = fixture(COLD)  # -110 but native setup executed in the projection.
        r = case["setup"]
        r["delivered_calls"][0]["value"] = "0x57000000"  # same SET22 store
        self.check(case, setup="observed", txfree="insufficient")
        r["host_messages"] = r["delivered_calls"]
        r["delivered_calls"] = []
        self.check(case, setup="insufficient", txfree="insufficient")

    def test_setup_order_readback_and_extent(self):
        for field, value in (("firmware_ring_pointer", "0x97000000"), ("backing_bytes", 511 * 16),
                             ("ready", True), ("stopped", {"attempted": "out of bounds"})):
            with self.subTest(field=field):
                case = fixture(COLD)
                case["setup"][field] = value
                self.check(case, setup="conflicting", txfree="insufficient")
        case = fixture(COLD)
        case["setup"]["delivered_calls"].reverse()
        self.check(case, setup="conflicting")

    def test_set0_is_not_a_set22_alias(self):
        case = fixture(COLD)
        r = case["setup"]
        r["pcie_pointer"] = "0x97000000"
        call = dict(api=0, selector=10, value="0x97000000", stored="0x97000000", exact_write_bytes=4)
        r["delivered_calls"].append(call)
        self.check(case, setup="observed")
        call["stored"] = "0x57000000"
        self.check(case, setup="conflicting")

    def test_cold_descriptor_sidecar_is_two_bytes_separate_from_four_words(self):
        case = fixture(COLD)
        result = self.check(case, cold_slot="observed")
        self.assertEqual(result["cold_slot"]["packet_id"], 42)
        for field, value in (("id_le", "002a"), ("id_address", "0x3e8adcbc"),
                             ("slot_le", case["cold_slot"]["slot_le"] + "00" * 8)):
            with self.subTest(field=field):
                case = fixture(COLD)
                case["cold_slot"][field] = value
                self.check(case, cold_slot="conflicting")

    def test_producer_write_alone_is_not_rx_source_return(self):
        case = fixture(RX)
        case["rx_return"]["stages"] = ["producer"]
        self.check(case, rx_return="conflicting", txfree="insufficient")
        case = fixture(WRONG_DOMAIN)
        case["rx_return"]["lane"] = "RX0"
        self.check(case, rx_return="conflicting")

    def test_pending_lookup_address_and_counters(self):
        for field, value in (("idr_find", 0), ("token_count", 2), ("txwi_addr_word", "0x97002000"),
                             ("consumer", 1), ("rv_descriptor_sha256", "f" * 64)):
            with self.subTest(field=field):
                case = fixture(PENDING)
                case["pending"][field] = value
                self.check(case, pending="conflicting", txfree="conflicting")
        case = fixture(PENDING)
        del case["pending"]["idr_find"]
        self.check(case, pending="insufficient", txfree="insufficient")

    def test_pre_doorbell_owner_is_pending_not_published(self):
        case = current_link()
        case["pending"]["producer"] = 0
        case["history"]["rows"][1]["post_seq"] = None
        result = self.check(case, pending="observed", binding="insufficient", txfree="insufficient")
        self.assertIs(result["pending"]["provider_published"], False)

    def test_queue_and_exact_address_roles_are_required(self):
        changes = {"run": "other-schedule", "idr": "0x100900", "token": 42, "lane": "TX0",
                   "queue": "0x103000", "txwi": "0x104000", "desc_dma": "0x97001000",
                   "payload_dma": "0x357002000", "addr_word": "0x57002001"}
        for key, altered in changes.items():
            with self.subTest(key=key):
                case = current_link()
                case["origin"]["owner"][key] = altered
                self.check(case, pending="observed", binding="conflicting", txfree="conflicting")

    def test_missing_fields_are_not_inferred_from_live_owner_or_status_generation(self):
        case = current_link()
        del case["origin"]["alloc_seq"]
        case["status_generation"] = 1
        case["origin"]["hardware_generation"] = 22
        self.check(case, pending="observed", binding="insufficient", txfree="insufficient")
        case = current_link()
        del case["pending"]["owner"]["payload_dma"]
        self.check(case, pending="observed", binding="insufficient")
        case = current_link()
        case["origin"]["alloc_seq"] = 21  # earlier than live, but never witnessed
        self.check(case, binding="insufficient", txfree="insufficient")
        case = current_link()
        case["history"]["through"] = 29  # does not cover sample at 30
        self.check(case, binding="insufficient")

    def test_history_must_cover_a_unique_ordered_lifetime(self):
        case = current_link()
        case["history"]["rows"][0]["end_seq"] = 23  # overlaps insertion at 22
        self.check(case, binding="conflicting")
        case = current_link()
        case["history"]["rows"].reverse()
        self.check(case, binding="conflicting")
        case = current_link()
        case["origin"]["alloc_seq"] = 31
        self.check(case, binding="conflicting")

    def test_aba_needs_a_proven_old_binding_to_be_stale(self):
        case = fixture(ABA)
        old, live = case["history"]["rows"]
        self.assertEqual(old["owner"], live["owner"])
        self.check(case, binding="stale")
        case["origin"]["owner"]["payload_dma"] = "0x157002000"
        self.check(case, binding="conflicting", txfree="conflicting")

    def test_observed_software_binding_cannot_fill_native_completion_gate(self):
        case = current_link()
        result = self.check(case, binding="observed", native_completion="insufficient", txfree="insufficient")
        self.assertEqual(result["binding"]["alloc_seq"], 22)
        # An offered claim, not encoded packet data or an injected device event.
        case["completion"] = dict(kind="native-txfree", token=8192, hardware_generation=22, native=True)
        self.check(case, binding="observed", native_completion="insufficient", txfree="insufficient")

    def test_other_events_do_not_become_txfree(self):
        for kind in ("txdone-setup", "cold-slot", "firmware-rx-source-return", "doorbell",
                     "irq", "napi-complete", "status", "scheduler-return"):
            with self.subTest(kind=kind):
                case = fixture(ABA)
                case["completion"] = {"kind": kind}
                self.check(case, binding="stale", native_completion="conflicting", txfree="conflicting")

    def test_verifier_does_not_mutate_evidence(self):
        case = current_link()
        original = deepcopy(case)
        analyze(case)
        self.assertEqual(case, original)
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            json.loads('{"alloc_seq":10,"alloc_seq":22}', object_pairs_hook=unique_keys)

    def test_cli(self):
        run = subprocess.run([sys.executable, "-B", str(HERE / "txfree_provenance.py"), str(FIXTURE_PATH)],
                             capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(run.stdout), {name: analyze(case) for name, case in FIXTURES.items()})


if __name__ == "__main__":
    unittest.main()
