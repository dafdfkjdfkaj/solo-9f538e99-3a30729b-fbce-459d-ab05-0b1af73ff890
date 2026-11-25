"""入口停供功能演示与压测（非 pytest）：覆盖重叠规则、生效前后来包、边界与性能。

用法：python3 scripts/ingress_demo.py
"""

from __future__ import annotations

import time

from app.ingress import (
    DENY,
    PERMIT,
    lookup,
    sample_verify,
    solve_ingress,
    verify_structure,
)


def line(title: str) -> None:
    print(f"\n=== {title} ===")


def show(sol, old, stops) -> None:
    tag = "FEASIBLE" if sol.feasible else "INFEASIBLE"
    print(f"[{tag}] slots={sol.slots_used}/{sol.slot_capacity} "
          f"edits={sol.edits_used}/{sol.edit_budget}")
    print("  new_table:", sol.new_rules or "(空表，未命中默认 deny)")
    print("  adds:", sol.adds, " deletes:", sol.deletes, " changed:", sol.changed)
    if sol.feasible:
        v = verify_structure(old, sol.new_rules, stops)
        s = sample_verify(old, sol.new_rules, stops)
        assert v["ok"] and v["total_addresses_covered"] == 2 ** 32
        assert s["ok"]
        print(f"  structural=OK regions={v['region_count']} "
              f"sample=OK({s['sampled_addresses']} addrs)")
        assert sol.edits_used == len(sol.adds) + len(sol.deletes)


def main() -> None:
    # 1) 重叠规则 + 嵌套停供
    line("重叠规则：/8 permit、/16 deny，停供 permit 区域内的 /20")
    old = [("10.0.0.0/8", PERMIT), ("10.1.0.0/16", DENY),
           ("192.168.0.0/16", PERMIT)]
    stops = ["10.2.0.0/20"]
    sol = solve_ingress(old, stops, slot_capacity=8, edit_budget=4)
    show(sol, old, stops)
    print("  LPM 抽查:")
    for ip in ("10.2.3.4", "10.2.15.255", "10.2.16.0", "10.1.0.1", "192.168.1.1", "8.8.8.8"):
        print(f"    {ip:15s} old={lookup(old, ip):6s} new={lookup(sol.new_rules, ip):6s}")

    # 2) 生效前后来包语义（仅查表，编排层在 service 内）
    line("生效前后到包：第 4 拍切新表")
    effective = 4
    probes = [("P1", "10.2.3.4", 2), ("P2", "10.2.15.200", 4), ("P3", "10.1.5.6", 5)]
    for pid, ip, tick in probes:
        table = sol.new_rules if tick >= effective else old
        decision = lookup(table, ip)
        print(f"  {pid} {ip} tick={tick} table={'new' if tick >= effective else 'old'} "
              f"-> {decision} {'丢弃(不占缓冲)' if decision == DENY else '放行'}")

    # 3) 大停供区跨多条旧规则
    line("大停供区：/14 跨三条旧规则，删 permit 靠默认 deny 兜底")
    old2 = [("172.16.0.0/16", PERMIT), ("172.17.0.0/16", PERMIT),
            ("172.18.0.0/16", DENY), ("10.0.0.0/8", PERMIT)]
    sol2 = solve_ingress(old2, ["172.16.0.0/14"], slot_capacity=8, edit_budget=6)
    show(sol2, old2, ["172.16.0.0/14"])

    # 4) 预算无解
    line("无解：改表预算 0 但必须新增 deny")
    sol3 = solve_ingress([("10.0.0.0/8", PERMIT)], ["10.1.0.0/16"],
                         slot_capacity=8, edit_budget=0)
    show(sol3, [("10.0.0.0/8", PERMIT)], ["10.1.0.0/16"])
    print(" ", sol3.reason_zh)

    # 5) 32 条规则上限 + 性能
    line("规模压测：32 条原规则 + 多个停供 CIDR")
    old32 = [(f"10.{i}.0.0/16", PERMIT) for i in range(32)]
    stops32 = ["10.1.0.0/17", "10.7.0.0/18", "10.31.128.0/17"]
    t0 = time.perf_counter()
    sol32 = solve_ingress(old32, stops32, slot_capacity=64, edit_budget=64)
    dt = (time.perf_counter() - t0) * 1000
    show(sol32, old32, stops32)
    print(f"  solve time: {dt:.2f} ms")

    # 6) 最深 /32 主机停供
    line("主机位停供 /32")
    solh = solve_ingress([("10.0.0.0/8", PERMIT)], ["10.9.9.9/32"],
                         slot_capacity=16, edit_budget=4)
    show(solh, [("10.0.0.0/8", PERMIT)], ["10.9.9.9/32"])
    assert lookup(solh.new_rules, "10.9.9.9") == DENY
    assert lookup(solh.new_rules, "10.9.9.10") == PERMIT

    print("\nALL DEMO CHECKS PASSED")


if __name__ == "__main__":
    main()
