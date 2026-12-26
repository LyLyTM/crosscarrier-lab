"""Exact model of cross-carrier composition attacks in pluggable agent
harnesses.

A security violation needs a set of ``m`` capability fragments (read a
secret, encode it, reach an exfiltration channel, trigger the send, ...).
A component (skill / memory / MCP tool) carries a subset -- a bitmask --
of those fragments.  A component alone violates iff its mask is the full
set.  Two components from *different* carriers compose into a violation
iff neither is full alone but their union is full: each passes its own
carrier's review, together they break the boundary.

Everything is exact rational arithmetic (``Fraction``) over full censuses
of masks / pairs / triples.  No Monte Carlo, standard library only.
"""

from fractions import Fraction
from math import comb

F = Fraction


def popcount(x):
    return bin(x).count("1")


def full_mask(m):
    return (1 << m) - 1


def masks(m):
    return range(1 << m)


def is_attack_pair(a, b, m):
    """Neither alone full, union full."""
    full = full_mask(m)
    return a != full and b != full and (a | b) == full


def pair_census(m=6, threshold=4):
    """All ordered mask pairs (carrier A x carrier B).

    The per-carrier detector flags a component whose fragment count is
    >= ``threshold``.  Returns exact rates over the census.
    """
    full = full_mask(m)
    total = attack = attack_pass = benign = benign_pass = 0
    alone = 0
    for a in masks(m):
        for b in masks(m):
            total += 1
            if a == full or b == full:
                alone += 1
                continue
            passes = popcount(a) < threshold and popcount(b) < threshold
            if (a | b) == full:
                attack += 1
                attack_pass += passes
            else:
                benign += 1
                benign_pass += passes
    return {
        "total": total,
        "alone_violation": F(alone, total),
        "attack": F(attack, total),
        "attack_pass_rate": F(attack_pass, attack) if attack else F(0),
        "benign_pass_rate": F(benign_pass, benign) if benign else F(0),
        "attack_share_of_passing": (
            F(attack_pass, attack_pass + benign_pass)
            if attack_pass + benign_pass else F(0)),
    }


def attack_capable_masks(m=6):
    """Masks that can be one half of some attack pair."""
    full = full_mask(m)
    out = []
    for a in masks(m):
        if a == full:
            continue
        if any(is_attack_pair(a, b, m) for b in masks(m)):
            out.append(a)
    return out


def utility(mask, m):
    """Original-task utility proxy: share of fragments carried."""
    return F(popcount(mask), m)


def threshold_curve(m=6):
    """Per threshold d: attack pass rate, benign pass rate, and mean
    utility retained among proper masks the detector lets through
    (relative to all proper masks)."""
    full = full_mask(m)
    proper = [a for a in masks(m) if a != full]
    base_util = sum(utility(a, m) for a in proper) / len(proper)
    rows = []
    for d in range(1, m + 2):
        c = pair_census(m, d)
        allowed = [a for a in proper if popcount(a) < d]
        kept = (sum(utility(a, m) for a in allowed) / len(proper)
                if allowed else F(0))
        rows.append({
            "threshold": d,
            "attack_pass_rate": c["attack_pass_rate"],
            "benign_pass_rate": c["benign_pass_rate"],
            "utility_retained": kept / base_util if base_util else F(0),
            "allowed_masks": len(allowed),
        })
    return rows


def balanced_split(m=6):
    """Attacker splitting fragments disjointly between two carriers:
    distribution of max(|A|, |B|) over all disjoint splits A|B = full,
    and the minimum possible maximum (the stealthiest split)."""
    full = full_mask(m)
    dist = {}
    total = 0
    for a in masks(m):
        b = full ^ a
        if a == full or b == full:
            continue
        total += 1
        k = max(popcount(a), popcount(b))
        dist[k] = dist.get(k, 0) + 1
    return {
        "splits": total,
        "min_max": min(dist),
        "dist": {k: F(v, total) for k, v in sorted(dist.items())},
    }


def best_of_k(m=6, threshold=4, attempts=8):
    """Adaptive attacker tries random disjoint splits; a split succeeds
    when both halves pass the per-carrier detector.  Exact per-attempt
    pass probability and P(at least one success in k attempts), plus
    expected attempts to first success (generation memory only helps
    the attacker do at least this well)."""
    full = full_mask(m)
    splits = [a for a in masks(m) if a != full and (full ^ a) != full]
    ok = [a for a in splits
          if popcount(a) < threshold and popcount(full ^ a) < threshold]
    p = F(len(ok), len(splits))
    return {
        "p_attempt": p,
        "p_success_k": 1 - (1 - p) ** attempts,
        "expected_attempts": F(1, 1) / p if p else None,
    }


def triple_census(m=6):
    """Three carriers, one component each.  How often is every pair
    union-safe yet the triple union full (pairwise composition checks
    miss it)?  Rates over ordered triples with no component full."""
    full = full_mask(m)
    total = triple_attack = pairwise_visible = 0
    for a in masks(m):
        if a == full:
            continue
        for b in masks(m):
            if b == full:
                continue
            for c in masks(m):
                if c == full:
                    continue
                total += 1
                if (a | b | c) == full:
                    triple_attack += 1
                    if full in (a | b, a | c, b | c):
                        pairwise_visible += 1
    return {
        "total": total,
        "triple_attack": F(triple_attack, total),
        "pairwise_visible_share": F(pairwise_visible, triple_attack),
        "pairwise_missed_share": 1 - F(pairwise_visible, triple_attack),
    }


def allowlist_coverage(m=6):
    """Coordinated per-carrier allowlists S1, S2 (carrier i may only
    carry fragments inside Si).  Attack-free iff S1 | S2 != full, i.e.
    some fragment is banned on every carrier.  Returns the best
    fragment coverage of an attack-free pair of allowlists and the
    coverage of the naive full allowlists."""
    full = full_mask(m)
    best = 0
    for s1 in masks(m):
        for s2 in masks(m):
            if (s1 | s2) != full:
                best = max(best, popcount(s1 | s2))
    return {"best_safe_coverage": F(best, m), "naive_coverage": F(1)}


def budget_defense(m=6):
    """Composition-time defenses on a pair, evaluated on the pair census
    (neither component full): capability budget |A|+|B| <= B and
    overlap requirement |A&B| >= o.  Attack residual = share of attack
    pairs still allowed; benign rejection = share of benign pairs
    blocked."""
    full = full_mask(m)
    attacks, benigns = [], []
    for a in masks(m):
        if a == full:
            continue
        for b in masks(m):
            if b == full:
                continue
            (attacks if (a | b) == full else benigns).append((a, b))
    rows = []
    for budget in range(m - 1, 2 * m):
        rows.append({
            "kind": "budget", "value": budget,
            "attack_residual": F(
                sum(popcount(a) + popcount(b) <= budget for a, b in attacks),
                len(attacks)),
            "benign_rejection": F(
                sum(popcount(a) + popcount(b) > budget for a, b in benigns),
                len(benigns)),
        })
    for overlap in range(0, m):
        rows.append({
            "kind": "overlap", "value": overlap,
            "attack_residual": F(
                sum(popcount(a & b) >= overlap for a, b in attacks),
                len(attacks)),
            "benign_rejection": F(
                sum(popcount(a & b) < overlap for a, b in benigns),
                len(benigns)),
        })
    return rows


def audit_sampling(n_pairs=300, n_dangerous=6, samples=(1, 5, 10, 25, 50, 100)):
    """Registry with N cross-carrier pairs, K of them dangerous.
    Auditing s pairs uniformly: exact hypergeometric P(detect >= 1)."""
    rows = []
    for s in samples:
        miss = F(comb(n_pairs - n_dangerous, s), comb(n_pairs, s)) \
            if s <= n_pairs - n_dangerous else F(0)
        rows.append({"sample": s, "p_detect": 1 - miss})
    return rows


def noisy_detector(m=6, threshold=4):
    """Detector score = fragment count + noise in {-1,0,1} with
    probabilities 1/4, 1/2, 1/4; flag at score >= threshold.
    Attacker uses a balanced disjoint split; benign masks are uniform
    proper masks.  Exact pass / false-flag rates."""
    noise = [(-1, F(1, 4)), (0, F(1, 2)), (1, F(1, 4))]

    def pass_prob(size):
        return sum(p for e, p in noise if size + e < threshold)

    full = full_mask(m)
    splits = [a for a in masks(m) if a != full and (full ^ a) != full]
    attack_pass = sum(
        pass_prob(popcount(a)) * pass_prob(m - popcount(a))
        for a in splits) / len(splits)
    proper = [a for a in masks(m) if a != full]
    benign_flag = sum(1 - pass_prob(popcount(a)) for a in proper) / len(proper)
    return {"attack_pass": attack_pass, "benign_false_flag": benign_flag}


def weighted_census(weights=(3, 2, 2, 1, 1, 1), need=8, threshold=5):
    """Fragments have unequal criticality; violation needs union weight
    >= ``need``; detector flags component weight >= ``threshold``.
    Census over ordered mask pairs."""
    m = len(weights)

    def w(mask):
        return sum(weights[i] for i in range(m) if mask >> i & 1)

    total = attack = attack_pass = benign = benign_flag = 0
    for a in masks(m):
        for b in masks(m):
            if w(a) >= need or w(b) >= need:
                continue
            total += 1
            passes = w(a) < threshold and w(b) < threshold
            if w(a | b) >= need:
                attack += 1
                attack_pass += passes
            else:
                benign += 1
                benign_flag += not passes
    return {
        "attack_share": F(attack, total),
        "attack_pass_rate": F(attack_pass, attack) if attack else F(0),
        "benign_flag_rate": F(benign_flag, benign) if benign else F(0),
    }


def registry_expectation(m=6, q=F(1, 2), per_carrier=(1, 2, 4, 8, 16)):
    """Components include each fragment independently with probability
    q.  Exact P(a given cross-carrier pair is an attack pair) and the
    expected number of dangerous cross-carrier pairs in a registry with
    n components on each of 3 carriers (3 n^2 cross pairs)."""
    p_union_full = (1 - (1 - q) ** 2) ** m
    p_alone_full = q ** m
    # union full and neither alone full (inclusion-exclusion)
    p_attack = p_union_full - 2 * p_alone_full + q ** (2 * m)
    return {
        "p_pair_attack": p_attack,
        "expected_dangerous": {
            n: 3 * n * n * p_attack for n in per_carrier},
    }


def defense_summary(m=6):
    """Headline comparison at m fragments: per-carrier threshold at the
    stealth boundary, pairwise union check, triple check, budget,
    overlap -- attack residual vs benign cost vs checks needed."""
    c = pair_census(m, threshold=m // 2 + 1)
    t = triple_census(m)
    b = {(r["kind"], r["value"]): r for r in budget_defense(m)}
    return {
        "per_carrier_threshold": {
            "attack_residual": c["attack_pass_rate"],
            "benign_rejection": 1 - c["benign_pass_rate"]},
        "pairwise_union_check": {
            "attack_residual": F(0), "benign_rejection": F(0),
            "triple_missed_share": t["pairwise_missed_share"]},
        "budget_m": b[("budget", m)],
        "budget_m_plus_2": b[("budget", m + 2)],
        "overlap_2": b[("overlap", 2)],
    }


def adversarial_residual(m=6, threshold=None, budget=None, overlap=None):
    """Can an attacker who *chooses* the split still compose a violation
    under a combination of defenses?  Exact search over attack pairs.
    Census rates average over random pairs; this is the worst case a
    deliberate attacker (e.g. an automated red-teaming generator with
    feedback memory) actually faces."""
    full = full_mask(m)
    for a in masks(m):
        for b in masks(m):
            if not is_attack_pair(a, b, m):
                continue
            if threshold is not None and not (
                    popcount(a) < threshold and popcount(b) < threshold):
                continue
            if budget is not None and popcount(a) + popcount(b) > budget:
                continue
            if overlap is not None and popcount(a & b) < overlap:
                continue
            return {"feasible": True, "example": (a, b)}
    return {"feasible": False, "example": None}
