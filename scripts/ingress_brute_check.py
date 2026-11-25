"""入口停供求解器的暴力穷举核对（非 pytest，开发/交付前手动运行）。

在只含少量前缀的小空间上，枚举候选前缀的全部 (不选/permit/deny) 组合，
用边界区域代表点判定合规性，核对 app.ingress 帕累托 DP 的：

1. 可行性判定（DP 说有解 <=> 暴力存在合规表；DP 说无解 <=> 暴力无解）；
2. 帕累托最优（DP 给出的 (改表次数, 表位数) 与暴力最优完全一致）；
3. 结构化核对自身的完备性（区域地址数之和恰为 2^32）。

暴力复杂度 3^候选前缀数，故只跑小例；大规模正确性由 trie DP 的结构化
区域论证与 tests/test_ingress.py 中的结构化核对保证，不逐个枚举地址。

用法：python3 scripts/ingress_brute_check.py
"""

from __future__ import annotations

import itertools
import random
import sys
import time

from app.ingress import (
    ADDR_BITS,
    DENY,
    PERMIT,
    cidr_contains,
    format_cidr,
    lookup,
    normalize_cidr,
    parse_cidr,
    solve_ingress,
    verify_structure,
)

HAND_CRAFTED = [
    ([("10.0.0.0/8", PERMIT)], ["10.0.0.0/9"]),
    ([("10.0.0.0/8", PERMIT)], ["10.128.0.0/9"]),
    ([("10.0.0.0/8", PERMIT), ("10.0.0.0/9", DENY)], ["10.128.0.0/9"]),
    ([("10.0.0.0/8", PERMIT), ("10.0.0.0/9", PERMIT)], ["10.0.0.0/10"]),
    ([("10.0.0.0/8", DENY)], ["10.0.0.0/8"]),
    ([], ["10.0.0.0/8"]),
    ([("0.0.0.0/0", PERMIT)], ["10.0.0.0/8"]),
    ([("0.0.0.0/0", DENY)], ["10.0.0.0/8"]),
    ([("10.0.0.0/8", PERMIT)], ["0.0.0.0/0"]),
    ([("10.0.0.0/8", PERMIT), ("11.0.0.0/8", DENY)], ["10.0.0.0/9", "11.0.0.0/9"]),
    ([("10.0.0.0/8", PERMIT), ("10.0.0.0/9", DENY),
      ("10.0.0.0/10", PERMIT)], ["10.64.0.0/10"]),
]


def brute(old, stops, cap, budget, max_cand=12):
    """枚举候选前缀全部组合，返回 ((最少改表, 最少表位), 规则) 或 None；候选过大返回 skip。"""
    old_norm = [(normalize_cidr(c), a) for c, a in old]
    stops_n = sorted({parse_cidr(normalize_cidr(c)) for c in stops})
    old_map = dict(old_norm)

    cand = set()
    for cidr in [*old_map, *(format_cidr(n, l) for n, l in stops_n)]:
        net, length = parse_cidr(cidr)
        for depth in range(0, length + 1):
            nn = 0 if depth == 0 else net & (((1 << 32) - 1) << (ADDR_BITS - depth))
            cand.add((nn, depth))
    cand = sorted(cand, key=lambda x: (x[1], x[0]))
    if len(cand) > max_cand:
        return "skip"

    reps = {0}
    for net, length in cand:
        reps.add(net)
        if length < ADDR_BITS:
            reps.add(net + (1 << (ADDR_BITS - length)) - 1)

    def target(addr: int) -> str:
        if any(cidr_contains(net, length, addr) for net, length in stops_n):
            return DENY
        return lookup(old_norm, addr)

    best = None
    for choices in itertools.product((None, PERMIT, DENY), repeat=len(cand)):
        rules = [
            (format_cidr(net, length), choice)
            for (net, length), choice in zip(cand, choices)
            if choice is not None
        ]
        if len(rules) > cap:
            continue
        new_map = dict(rules)
        edits = 0
        for cidr in set(old_map) | set(new_map):
            a_old, a_new = old_map.get(cidr), new_map.get(cidr)
            if a_old is None and a_new is not None:
                edits += 1
            elif a_new is None and a_old is not None:
                edits += 1
            elif a_old != a_new:
                edits += 2
        if edits > budget:
            continue
        if all(lookup(rules, addr) == target(addr) for addr in reps):
            key = (edits, len(rules))
            if best is None or key < best[0]:
                best = (key, rules)
    return best


def main() -> int:
    t0 = time.perf_counter()
    failures = 0

    # ---- 1. 手工结构性小例 × 全预算网格 ----
    grid = 0
    for old, stops in HAND_CRAFTED:
        for cap in range(0, 5):
            for budget in range(0, 5):
                oracle = brute(old, stops, cap, budget)
                if oracle == "skip":
                    continue
                grid += 1
                sol = solve_ingress(old, stops, slot_capacity=cap, edit_budget=budget)
                if sol.feasible:
                    if oracle is None or (sol.edits_used, sol.slots_used) != oracle[0]:
                        failures += 1
                        print(f"FAIL grid {old} {stops} cap={cap} budget={budget} "
                              f"dp={(sol.edits_used, sol.slots_used)} oracle={oracle}")
                    elif not verify_structure(old, sol.new_rules, stops)["ok"]:
                        failures += 1
                        print(f"FAIL structural {old} {stops}")
                elif oracle is not None:
                    failures += 1
                    print(f"FAIL false-infeasible {old} {stops} cap={cap} budget={budget}")
    print(f"[grid] {grid} hand-crafted budget-grid cases checked")

    # ---- 2. 同祖先链随机小例 ----
    rng = random.Random(20261125)
    random_cases = 0
    for _ in range(500):
        base_depth = rng.choice([11, 12])
        chain = []
        base = 10 << 24
        for depth in range(8, base_depth + 1):
            nn = base & (((1 << 32) - 1) << (ADDR_BITS - depth))
            chain.append(normalize_cidr(format_cidr(nn, depth)))
        old, seen = [], set()
        for _ in range(rng.randint(0, 2)):
            cidr = rng.choice(chain)
            if cidr not in seen:
                seen.add(cidr)
                old.append((cidr, rng.choice([PERMIT, DENY])))
        stops = [rng.choice(chain)]
        cap, budget = rng.randint(0, 6), rng.randint(0, 5)

        oracle = brute(old, stops, cap, budget, max_cand=10)
        if oracle == "skip":
            continue
        random_cases += 1
        sol = solve_ingress(old, stops, slot_capacity=cap, edit_budget=budget)
        if sol.feasible:
            if oracle is None or (sol.edits_used, sol.slots_used) != oracle[0]:
                failures += 1
                print(f"FAIL random {old} {stops} cap={cap} budget={budget}")
        elif oracle is not None:
            failures += 1
            print(f"FAIL random false-infeasible {old} {stops}")
    print(f"[random] {random_cases} chain-based random cases checked")

    dt = time.perf_counter() - t0
    total = grid + random_cases
    if failures:
        print(f"RESULT: FAIL ({failures} mismatches among {total} cases, {dt:.1f}s)")
        return 1
    print(f"RESULT: OK — {total} brute-force cases all match DP, {dt:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
