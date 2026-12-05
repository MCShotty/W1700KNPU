"""Check distinct CODE and link roles against the supplied W28 inputs."""

from copy import deepcopy
from dataclasses import replace
import unittest

import actual as a
import cohorts as c


class ArtifactRoles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = a.read_inputs()
        cls.images, _, _ = a.check_code(cls.inputs)

    def check_workers(self, boot):
        return a.workers(boot, self.inputs.boot27.obj, self.images)

    def test_selected_code_is_the_shipping_comparator(self):
        pair = self.inputs.pair.obj
        hashes = {role: c.sha(self.inputs.code[role]) for role in ("selected", *c.SIDES)}
        self.assertEqual(hashes, {
            "selected": pair["loader"]["rows"]["parent"]["copied"],
            "parent": pair["build"]["parent_code"],
            "child": pair["build"]["code"],
        })
        self.assertEqual(len(set(hashes.values())), 3)
        for role in c.SIDES:
            with self.subTest(aliased_to=role):
                code = {**self.inputs.code, "selected": self.inputs.code[role]}
                with self.assertRaisesRegex(c.Invalid, "selected shipping CODE SHA"):
                    a.check_code(replace(self.inputs, code=code))

    def test_inner_link_visit_is_not_public_resumption(self):
        boot = self.inputs.boot28.obj
        workers = self.check_workers(boot)
        for side in c.SIDES:
            for hart in ("3", "5"):
                with self.subTest(side=side, hart=hart):
                    obs, report = boot["workers"][side][hart], workers[side][hart]
                    inner = report["inner_park"]
                    self.assertEqual((inner["call_observations"], inner["arrival_observations"],
                                      inner["link_resumptions"]), (2, 2, 1))
                    self.assertEqual(report["original_caller_link_visits"], 0)
                    self.assertEqual(report["tail_fallthrough_visits"], 0)
                    calls = obs["park_call"]
                    self.assertEqual(obs["park_entry"], [[*call[2:], i] for i, call in enumerate(calls)])
                    link, sp = calls[0][3:]
                    self.assertEqual(obs["park_link_visits"], [[link, link, sp]])
                    self.assertEqual(inner["observed_link_pc"], link)
                    self.assertNotIn(link, (report["original_caller_link"], obs["outgoing"][0]["link"]))

    def test_public_link_cannot_stand_in_for_inner_link(self):
        boot = deepcopy(self.inputs.boot28.obj)
        obs = boot["workers"]["child"]["3"]
        public_link = obs["entry"][0][1]
        obs["park_link_visits"][0][:2] = [public_link, public_link]
        with self.assertRaisesRegex(c.Invalid, "inner park link visit PC/RA/SP"):
            self.check_workers(boot)

    def test_arrivals_must_cover_both_zero_based_issues(self):
        for indices in ((0, 0), (1, 2)):
            with self.subTest(indices=indices):
                boot = deepcopy(self.inputs.boot28.obj)
                for entry, index in zip(boot["workers"]["child"]["3"]["park_entry"], indices):
                    entry[-1] = index
                with self.assertRaisesRegex(c.Invalid, "park arrival-to-issue binding"):
                    self.check_workers(boot)

    def test_matching_claims_do_not_replace_decoded_park_target(self):
        boot = deepcopy(self.inputs.boot28.obj)
        obs = boot["workers"]["child"]["5"]
        other_target = obs["park_call"][1][2] + 2
        obs["park_call"][1][2] = obs["park_entry"][1][0] = other_target
        with self.assertRaisesRegex(c.Invalid, "park call AUIPC/JALR target"):
            self.check_workers(boot)


if __name__ == "__main__":
    unittest.main()
