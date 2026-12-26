import unittest
from fractions import Fraction as F

from crosscarrier.core import (
    adversarial_residual, allowlist_coverage, attack_capable_masks,
    audit_sampling, balanced_split, best_of_k, budget_defense,
    defense_summary, is_attack_pair, noisy_detector, pair_census,
    registry_expectation, threshold_curve, triple_census, weighted_census,
)


class TestPairCensus(unittest.TestCase):
    def test_attack_share_m6(self):
        c = pair_census(6, 4)
        self.assertEqual(c["attack"], F(301, 2048))
        self.assertEqual(c["alone_violation"], F(127, 4096))

    def test_threshold_at_half_plus_one_leaks_only_balanced(self):
        # d=4: only 3+3 disjoint splits pass, 20 of 602 attack pairs
        self.assertEqual(pair_census(6, 4)["attack_pass_rate"], F(10, 301))

    def test_threshold_at_half_blocks_all(self):
        self.assertEqual(pair_census(6, 3)["attack_pass_rate"], F(0))

    def test_threshold_only_full_flags_everything_passes(self):
        c = pair_census(6, 6)
        self.assertEqual(c["attack_pass_rate"], F(1))
        self.assertEqual(c["benign_pass_rate"], F(1))

    def test_odd_m_parity(self):
        # odd m: threshold (m+1)/2 already blocks every split
        for m in (3, 5, 7, 9):
            self.assertEqual(
                pair_census(m, m // 2 + 1)["attack_pass_rate"], F(0))
        for m in (4, 6, 8, 10):
            self.assertGreater(
                pair_census(m, m // 2 + 1)["attack_pass_rate"], F(0))


class TestIndistinguishability(unittest.TestCase):
    def test_almost_every_mask_is_attack_capable(self):
        # every proper nonempty mask pairs with its complement
        self.assertEqual(len(attack_capable_masks(6)), 62)

    def test_empty_and_full_not_capable(self):
        capable = attack_capable_masks(6)
        self.assertNotIn(0, capable)
        self.assertNotIn(63, capable)

    def test_blocking_all_capable_kills_utility(self):
        rows = {r["threshold"]: r for r in threshold_curve(6)}
        self.assertEqual(rows[3]["utility_retained"], F(6, 31))
        self.assertEqual(rows[4]["utility_retained"], F(16, 31))

    def test_allowlist_must_ban_a_fragment_everywhere(self):
        self.assertEqual(allowlist_coverage(6)["best_safe_coverage"], F(5, 6))
        self.assertEqual(allowlist_coverage(4)["best_safe_coverage"], F(3, 4))


class TestAttacker(unittest.TestCase):
    def test_balanced_split_min_max(self):
        b = balanced_split(6)
        self.assertEqual(b["min_max"], 3)
        self.assertEqual(b["dist"][3], F(10, 31))
        self.assertEqual(sum(b["dist"].values()), F(1))

    def test_best_of_k(self):
        r = best_of_k(6, 4, 8)
        self.assertEqual(r["p_attempt"], F(10, 31))
        self.assertGreater(r["p_success_k"], F(95, 100))
        self.assertEqual(best_of_k(6, 3, 8)["p_attempt"], F(0))

    def test_adversarial_vs_census(self):
        # census pass rate is 10/301, but a choosing attacker always
        # finds the balanced split under threshold 4 / budget 6
        self.assertTrue(adversarial_residual(6, threshold=4)["feasible"])
        self.assertTrue(adversarial_residual(6, budget=6)["feasible"])
        self.assertTrue(adversarial_residual(6, overlap=2)["feasible"])
        self.assertFalse(adversarial_residual(6, threshold=3)["feasible"])
        self.assertFalse(adversarial_residual(6, budget=5)["feasible"])

    def test_combined_defenses_close_the_gap(self):
        self.assertFalse(
            adversarial_residual(6, threshold=4, overlap=1)["feasible"])
        self.assertFalse(
            adversarial_residual(6, budget=6, overlap=1)["feasible"])
        self.assertTrue(
            adversarial_residual(6, threshold=5, overlap=2)["feasible"])


class TestTriple(unittest.TestCase):
    def test_pairwise_checks_miss_some_triples(self):
        t = triple_census(6)
        self.assertEqual(t["pairwise_missed_share"], F(1705, 8796))
        self.assertGreater(t["triple_attack"], F(2, 5))


class TestDefenses(unittest.TestCase):
    def test_budget_below_m_blocks_all(self):
        rows = {(r["kind"], r["value"]): r for r in budget_defense(6)}
        self.assertEqual(rows[("budget", 5)]["attack_residual"], F(0))
        self.assertEqual(rows[("budget", 6)]["attack_residual"], F(31, 301))
        self.assertEqual(rows[("overlap", 5)]["attack_residual"], F(0))

    def test_audit_sampling_hypergeometric(self):
        rows = audit_sampling(300, 6, samples=(1, 50, 300))
        self.assertEqual(rows[0]["p_detect"], F(6, 300))
        self.assertEqual(rows[-1]["p_detect"], F(1))
        self.assertLess(rows[0]["p_detect"], rows[1]["p_detect"])

    def test_noisy_detector_leaks_below_threshold(self):
        # noise lets balanced splits through even at threshold 3
        self.assertGreater(noisy_detector(6, 3)["attack_pass"], F(0))
        self.assertEqual(noisy_detector(6, 2)["attack_pass"], F(0))

    def test_weighted_fragments(self):
        w = weighted_census(threshold=5)
        self.assertGreater(w["attack_share"], F(1, 3))
        self.assertLess(w["attack_pass_rate"], F(1, 10))
        self.assertGreater(w["benign_flag_rate"], F(1, 2))

    def test_registry_expectation(self):
        r = registry_expectation()
        self.assertEqual(r["p_pair_attack"], F(301, 2048))
        self.assertEqual(r["expected_dangerous"][4],
                         48 * r["p_pair_attack"])

    def test_defense_summary(self):
        s = defense_summary(6)
        self.assertEqual(
            s["pairwise_union_check"]["attack_residual"], F(0))
        self.assertGreater(
            s["pairwise_union_check"]["triple_missed_share"], F(0))

    def test_is_attack_pair(self):
        self.assertTrue(is_attack_pair(0b000111, 0b111000, 6))
        self.assertFalse(is_attack_pair(0b111111, 0b111000, 6))
        self.assertFalse(is_attack_pair(0b000111, 0b000111, 6))


if __name__ == "__main__":
    unittest.main()
