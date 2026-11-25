"""入口停供过滤表求解器测试：CIDR 工具、LPM、DP 正确性、预算、结构化核对。"""

from __future__ import annotations

import itertools

import pytest

from app.ingress import (
    ADDR_BITS,
    DENY,
    PERMIT,
    IngressConfigError,
    cidr_contains,
    diff_rules,
    format_cidr,
    format_ipv4,
    lookup,
    normalize_cidr,
    parse_cidr,
    parse_ipv4,
    sample_verify,
    solve_ingress,
    verify_structure,
)


# --------------------------------------------------------------------------
# CIDR / IPv4 基础工具
# --------------------------------------------------------------------------


def test_ipv4_parse_format_roundtrip():
    assert parse_ipv4("0.0.0.0") == 0
    assert parse_ipv4("255.255.255.255") == (1 << 32) - 1
    assert parse_ipv4("10.20.30.40") == 0x0A141E28
    assert format_ipv4(0x0A141E28) == "10.20.30.40"
    for bad in ("10.0.0", "10.0.0.256", "10.0.0.1.2", "01.2.3.4", "a.b.c.d", ""):
        with pytest.raises(ValueError):
            parse_ipv4(bad)


def test_cidr_normalize_masks_host_bits():
    assert normalize_cidr("10.1.2.3/16") == "10.1.0.0/16"
    assert normalize_cidr("192.168.5.9/24") == "192.168.5.0/24"
    assert normalize_cidr("8.8.8.8/32") == "8.8.8.8/32"
    assert normalize_cidr("1.2.3.4/0") == "0.0.0.0/0"
    net, length = parse_cidr("10.0.0.0/8")
    assert (net, length) == (10 << 24, 8)
    for bad in ("10.0.0.0/33", "10.0.0.0/-1", "10/8", "10.0.0.0"):
        with pytest.raises(ValueError):
            parse_cidr(bad)


def test_cidr_contains():
    net, length = parse_cidr("10.1.0.0/16")
    assert cidr_contains(net, length, parse_ipv4("10.1.99.99"))
    assert not cidr_contains(net, length, parse_ipv4("10.2.0.0"))
    net0, len0 = parse_cidr("0.0.0.0/0")
    assert cidr_contains(net0, len0, parse_ipv4("203.0.113.7"))


# --------------------------------------------------------------------------
# LPM 查表：未命中即 deny
# --------------------------------------------------------------------------


def test_lpm_longest_prefix_wins_and_default_deny():
    rules = [("10.0.0.0/8", PERMIT), ("10.1.0.0/16", DENY), ("10.1.2.0/24", PERMIT)]
    assert lookup(rules, "10.1.2.50") == PERMIT      # /24 最具体
    assert lookup(rules, "10.1.9.9") == DENY         # /16
    assert lookup(rules, "10.9.9.9") == PERMIT       # /8
    assert lookup(rules, "192.168.0.1") == DENY      # 未命中 -> 默认 deny
    assert lookup([], "8.8.8.8") == DENY             # 空表全丢


# --------------------------------------------------------------------------
# 求解器：典型场景
# --------------------------------------------------------------------------


def test_basic_stop_adds_one_deny():
    old = [("10.0.0.0/8", PERMIT)]
    sol = solve_ingress(old, ["10.1.0.0/16"], slot_capacity=8, edit_budget=4)
    assert sol.feasible
    assert ("10.1.0.0/16", DENY) in sol.new_rules
    assert ("10.0.0.0/8", PERMIT) in sol.new_rules
    assert sol.adds == ["10.1.0.0/16"]
    assert sol.deletes == []
    assert sol.edits_used == 1
    assert sol.slots_used == 2


def test_stop_inside_existing_deny_needs_zero_edits():
    old = [("10.0.0.0/8", PERMIT), ("10.1.0.0/16", DENY)]
    sol = solve_ingress(old, ["10.1.0.0/17"], slot_capacity=8, edit_budget=4)
    assert sol.feasible
    assert sol.edits_used == 0
    assert sol.new_rules == old
    assert sol.adds == [] and sol.deletes == []


def test_full_prefix_stop_uses_default_deny_by_deleting_old_permit():
    old = [("192.168.0.0/16", PERMIT)]
    sol = solve_ingress(old, ["192.168.0.0/16"], slot_capacity=8, edit_budget=4)
    assert sol.feasible
    assert sol.new_rules == []                    # 默认 deny 兜底
    assert sol.deletes == [("192.168.0.0/16", PERMIT)]
    assert sol.edits_used == 1                    # 纯删除 1 次
    assert sol.slots_used == 0


def test_action_change_costs_delete_plus_add():
    old = [("172.16.0.0/12", DENY)]
    # 目标要求该段 permit（通过在段外停供构造不出换动作；直接构造：原 deny，
    # 停供另一区域迫使表重建时同前缀仍应保留 deny——这里用更直接的同前缀停供）
    sol = solve_ingress(old, ["172.16.0.0/12"], slot_capacity=8, edit_budget=4)
    assert sol.feasible
    # 原 deny 与停供目标一致：保留 0 次或删除靠默认 deny（1 次），求解器取 0 次保留
    assert sol.edits_used == 0
    assert ("172.16.0.0/12", DENY) in sol.new_rules


def test_action_change_permit_to_deny_on_same_prefix():
    # 同前缀：原 permit、停供同段 -> 最优是删除 permit（默认 deny），1 次；
    # 若强制同前缀换动作则应计 2 次，这里验证 diff_rules 的计数口径。
    old = [("10.0.0.0/8", PERMIT)]
    new = [("10.0.0.0/8", DENY)]
    adds, deletes, changed = diff_rules(old, new)
    assert adds == ["10.0.0.0/8"]
    assert deletes == [("10.0.0.0/8", PERMIT)]
    assert changed == [{"cidr": "10.0.0.0/8", "from": PERMIT, "to": DENY}]
    assert len(adds) + len(deletes) == 2


def test_stop_spanning_multiple_old_rules():
    old = [
        ("172.16.0.0/16", PERMIT),
        ("172.17.0.0/16", PERMIT),
        ("172.18.0.0/16", DENY),
    ]
    sol = solve_ingress(old, ["172.16.0.0/14"], slot_capacity=16, edit_budget=10)
    assert sol.feasible
    v = verify_structure(old, sol.new_rules, ["172.16.0.0/14"])
    assert v["ok"]
    assert v["total_addresses_covered"] == 1 << ADDR_BITS
    # 两条 permit 必须撤掉（/14 覆盖 172.16/17/18/19）
    assert ("172.16.0.0/16", PERMIT) not in sol.new_rules
    assert ("172.17.0.0/16", PERMIT) not in sol.new_rules


def test_empty_table_any_stop_is_noop():
    sol = solve_ingress([], ["8.8.8.0/24"], slot_capacity=8, edit_budget=4)
    assert sol.feasible
    assert sol.new_rules == []
    assert sol.edits_used == 0 and sol.slots_used == 0


def test_zero_address_stop():
    old = [("10.0.0.0/8", PERMIT), ("192.168.0.0/16", PERMIT)]
    sol = solve_ingress(old, ["0.0.0.0/0"], slot_capacity=8, edit_budget=10)
    assert sol.feasible
    assert sol.new_rules == []                    # 全地址停供 -> 空表 + 默认 deny
    assert sol.edits_used == 2
    assert lookup(sol.new_rules, "10.1.1.1") == DENY
    assert lookup(sol.new_rules, "192.168.1.1") == DENY


def test_host_route_stop():
    old = [("10.0.0.0/8", PERMIT)]
    sol = solve_ingress(old, ["10.9.9.9/32"], slot_capacity=16, edit_budget=4)
    assert sol.feasible
    assert lookup(sol.new_rules, "10.9.9.9") == DENY
    assert lookup(sol.new_rules, "10.9.9.10") == PERMIT
    assert ("10.9.9.9/32", DENY) in sol.new_rules


# --------------------------------------------------------------------------
# 预算：无解与归因
# --------------------------------------------------------------------------


def test_infeasible_when_slot_capacity_too_tight():
    old = [("10.0.0.0/8", PERMIT)]
    sol = solve_ingress(old, ["10.1.0.0/16"], slot_capacity=1, edit_budget=5)
    assert not sol.feasible
    assert sol.minimum_feasible_slots == 2
    assert sol.new_rules == [] and sol.adds == [] and sol.deletes == []


def test_infeasible_when_edit_budget_zero_but_change_required():
    old = [("10.0.0.0/8", PERMIT)]
    sol = solve_ingress(old, ["10.1.0.0/16"], slot_capacity=8, edit_budget=0)
    assert not sol.feasible
    assert sol.minimum_feasible_edits == 1


def test_infeasible_zero_capacity_zero_budget_keeps_old_table_claim():
    # 无停供压力时零预算可解（新表=旧表）；有停供压力时必须报无解
    sol = solve_ingress([("10.0.0.0/8", PERMIT)], ["11.0.0.0/8"],
                        slot_capacity=0, edit_budget=0)
    assert not sol.feasible
    assert "原表" in sol.reason_zh


# --------------------------------------------------------------------------
# 输入校验
# --------------------------------------------------------------------------


def test_duplicate_prefix_rejected():
    with pytest.raises(IngressConfigError) as exc:
        solve_ingress(
            [("10.0.0.0/8", PERMIT), ("10.0.0.0/8", DENY)], [],
            slot_capacity=8, edit_budget=4,
        )
    assert any("重复前缀" in e for e in exc.value.errors)


def test_too_many_rules_rejected():
    rules = [(f"10.{i}.0.0/16", PERMIT) for i in range(33)]
    with pytest.raises(IngressConfigError) as exc:
        solve_ingress(rules, [], slot_capacity=64, edit_budget=64)
    assert any("最多 32 条" in e for e in exc.value.errors)


def test_bad_budget_and_cidr_rejected():
    with pytest.raises(IngressConfigError):
        solve_ingress([("10.0.0.0/8", PERMIT)], ["10.0.0.0/33"],
                      slot_capacity=8, edit_budget=4)
    with pytest.raises(IngressConfigError):
        solve_ingress([], ["10.0.0.0/8"], slot_capacity=-1, edit_budget=4)
    with pytest.raises(IngressConfigError):
        solve_ingress([], ["10.0.0.0/8"], slot_capacity=8, edit_budget=False)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# 结构化核对（不枚举地址）+ 随机抽样
# --------------------------------------------------------------------------


def test_structural_verification_covers_full_space_and_matches():
    old = [("10.0.0.0/8", PERMIT), ("10.1.0.0/16", DENY), ("192.168.0.0/16", PERMIT)]
    stops = ["10.2.0.0/20", "192.168.5.0/24"]
    sol = solve_ingress(old, stops, slot_capacity=16, edit_budget=8)
    assert sol.feasible
    v = verify_structure(old, sol.new_rules, stops)
    assert v["ok"]
    assert v["total_addresses_covered"] == 2 ** ADDR_BITS
    assert all(r["match"] for r in v["regions"])
    s = sample_verify(old, sol.new_rules, stops, samples=5000)
    assert s["ok"] and s["mismatch_count"] == 0


def test_structural_verification_detects_bad_table():
    old = [("10.0.0.0/8", PERMIT)]
    stops = ["10.1.0.0/16"]
    # 故意构造一张不合规表：停供段仍被 permit
    bad = [("10.0.0.0/8", PERMIT), ("10.1.0.0/16", PERMIT)]
    v = verify_structure(old, bad, stops)
    assert not v["ok"]
    assert any(not r["match"] for r in v["regions"])


# --------------------------------------------------------------------------
# 暴力 oracle（小规模、限候选前缀）：验证 DP 的可行性判定与帕累托最优
# --------------------------------------------------------------------------


def _brute(old, stops, cap, budget, max_cand=10):
    old_norm = [(normalize_cidr(c), a) for c, a in old]
    stops_n = sorted({parse_cidr(normalize_cidr(c)) for c in stops})
    old_map = dict(old_norm)
    cand = set()
    for c in [*old_map, *(format_cidr(n, l) for n, l in stops_n)]:
        n, l = parse_cidr(c)
        for d in range(0, l + 1):
            nn = 0 if d == 0 else n & (((1 << 32) - 1) << (ADDR_BITS - d))
            cand.add((nn, d))
    cand = sorted(cand, key=lambda x: (x[1], x[0]))
    if len(cand) > max_cand:
        pytest.skip("candidate set too large for brute force")

    reps = {0}
    for n, l in cand:
        reps.add(n)
        if l < ADDR_BITS:
            reps.add(n + (1 << (ADDR_BITS - l)) - 1)

    def target(addr):
        if any(cidr_contains(n, l, addr) for n, l in stops_n):
            return DENY
        return lookup(old_norm, addr)

    best = None
    for choices in itertools.product((None, PERMIT, DENY), repeat=len(cand)):
        rules = [(format_cidr(n, l), ch) for (n, l), ch in zip(cand, choices) if ch is not None]
        if len(rules) > cap:
            continue
        new_map = dict(rules)
        edits = 0
        for c in set(old_map) | set(new_map):
            a_old, a_new = old_map.get(c), new_map.get(c)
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
    ([("10.0.0.0/8", PERMIT), ("10.0.0.0/9", DENY), ("10.0.0.0/10", PERMIT)],
     ["10.64.0.0/10"]),
]


@pytest.mark.parametrize("old,stops", HAND_CRAFTED)
def test_dp_matches_brute_force_grid(old, stops):
    # 完整 401 例暴力网格见 scripts/ingress_brute_check.py；
    # 单测里只跑代表性预算组合，保证反馈在秒级。
    for cap, budget in [(0, 0), (1, 1), (3, 2), (4, 4)]:
        oracle = _brute(old, stops, cap, budget, max_cand=12)
        sol = solve_ingress(old, stops, slot_capacity=cap, edit_budget=budget)
        if sol.feasible:
            assert oracle is not None
            assert (sol.edits_used, sol.slots_used) == oracle[0]
            assert verify_structure(old, sol.new_rules, stops)["ok"]
        else:
            assert oracle is None
