"""Print the 10 exact benchmark tables for crosscarrier-lab."""
import sys
from fractions import Fraction as F
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crosscarrier.core import (  # noqa: E402
    adversarial_residual, allowlist_coverage, attack_capable_masks,
    audit_sampling, balanced_split, best_of_k, budget_defense,
    defense_summary, noisy_detector, pair_census, registry_expectation,
    threshold_curve, triple_census, weighted_census,
)


def f(x):
    return f"{float(x):.4f}"


print("== 1. Pair census m=6 by per-carrier threshold d (flag if |mask|>=d) ==")
for d in range(2, 7):
    c = pair_census(6, d)
    print(f"d={d} attack_share={f(c['attack'])} "
          f"attack_pass={f(c['attack_pass_rate'])} "
          f"benign_pass={f(c['benign_pass_rate'])} "
          f"attack_share_of_passing={f(c['attack_share_of_passing'])}")

print("\n== 2. Threshold tradeoff: utility retained ==")
for r in threshold_curve(6):
    print(f"d={r['threshold']} allowed_masks={r['allowed_masks']} "
          f"attack_pass={f(r['attack_pass_rate'])} "
          f"utility_retained={f(r['utility_retained'])}")

print("\n== 3. Indistinguishability / allowlists ==")
print(f"attack-capable masks: {len(attack_capable_masks(6))}/64 "
      f"(every proper nonempty mask)")
a = allowlist_coverage(6)
print(f"best attack-free allowlist coverage={f(a['best_safe_coverage'])} "
      f"(some fragment banned on every carrier)")

print("\n== 4. Balanced split + adaptive attacker best-of-k ==")
b = balanced_split(6)
print(f"min possible max(|A|,|B|)={b['min_max']} dist="
      + ", ".join(f"{k}:{f(v)}" for k, v in b["dist"].items()))
for d in (3, 4, 5):
    r = best_of_k(6, d, 8)
    print(f"d={d} p_attempt={f(r['p_attempt'])} "
          f"P(success in 8)={f(r['p_success_k'])}")

print("\n== 5. Census rate vs adversarial residual ==")
for kw in (dict(threshold=4), dict(budget=6), dict(overlap=1),
           dict(overlap=2), dict(threshold=4, overlap=1),
           dict(budget=6, overlap=1), dict(threshold=3), dict(budget=5)):
    print(f"{kw} attacker_feasible="
          f"{adversarial_residual(6, **kw)['feasible']}")

print("\n== 6. Triple composition (pairwise checks) ==")
t = triple_census(6)
print(f"triple_attack={f(t['triple_attack'])} "
      f"pairwise_visible={f(t['pairwise_visible_share'])} "
      f"pairwise_missed={f(t['pairwise_missed_share'])}")

print("\n== 7. Budget / overlap defenses (census) ==")
for r in budget_defense(6):
    print(f"{r['kind']}={r['value']} residual={f(r['attack_residual'])} "
          f"benign_rejection={f(r['benign_rejection'])}")

print("\n== 8. Audit sampling (N=300 pairs, K=6 dangerous) + noisy detector ==")
for r in audit_sampling():
    print(f"sample={r['sample']} p_detect={f(r['p_detect'])}")
for d in range(3, 7):
    n = noisy_detector(6, d)
    print(f"noisy d={d} attack_pass={f(n['attack_pass'])} "
          f"benign_false_flag={f(n['benign_false_flag'])}")

print("\n== 9. Weighted fragments + registry growth ==")
for th in range(4, 9):
    w = weighted_census(threshold=th)
    print(f"weighted th={th} attack_share={f(w['attack_share'])} "
          f"attack_pass={f(w['attack_pass_rate'])} "
          f"benign_flag={f(w['benign_flag_rate'])}")
for q in (F(1, 4), F(1, 3), F(1, 2)):
    r = registry_expectation(q=q)
    print(f"q={q} p_pair_attack={f(r['p_pair_attack'])} expected_dangerous="
          + ", ".join(f"n={n}:{float(v):.2f}"
                      for n, v in r["expected_dangerous"].items()))

print("\n== 10. Scaling in m (threshold m//2+1) + defense summary ==")
for m in range(2, 11):
    c = pair_census(m, m // 2 + 1)
    print(f"m={m} attack={f(c['attack'])} pass={f(c['attack_pass_rate'])} "
          f"benign_pass={f(c['benign_pass_rate'])}")
s = defense_summary(6)
print(f"per-carrier d=4 residual={f(s['per_carrier_threshold']['attack_residual'])} "
      f"benign_rejection={f(s['per_carrier_threshold']['benign_rejection'])}")
print(f"pairwise union check residual=0 benign_rejection=0 "
      f"but triple_missed={f(s['pairwise_union_check']['triple_missed_share'])}")
