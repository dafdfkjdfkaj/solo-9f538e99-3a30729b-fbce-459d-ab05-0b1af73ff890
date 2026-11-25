"""入口停供编排层：过滤表求解 -> 探测包按当拍入口表分类 -> 复用换路状态机试跑。

口径（与 README/题面一致）
--------------------------
- 新表从 ``effective_tick`` 起生效：到达拍 < 生效拍按**原表** LPM 查表，
  到达拍 >= 生效拍按**新表** LPM 查表；未命中一律 deny。
- 被入口 deny 的探测包**单列**：不进入口缓冲、不计入送达目标，也不参与换路规划；
  演练开始前已在旧路上的存量包（in-flight）不受过滤影响，继续演练。
- 若两项预算内没有合规新表：返回 ``ingress_status=infeasible``，整场用**原表**，
  探测包一律按原表分类，且不产出任何改表动作。
- 换路演练本身复用 app.planner / app.runner 的同一套严格状态机，
  因此"已在缓冲或在途的包继续演练"由既有机制保证。
"""

from __future__ import annotations

from typing import Any

from .domain import ConfigError, build_static
from .ingress import (
    DENY,
    IngressConfigError,
    IngressSolution,
    lookup,
    normalize_cidr,
    parse_ipv4,
    sample_verify,
    solve_ingress,
    verify_structure,
)
from .planner import find_earliest_plan
from .runner import Runner
from .schemas import IngressStopRequest


def _rules_to_pairs(rules: list[Any]) -> list[tuple[str, str]]:
    return [(normalize_cidr(r.cidr), r.action) for r in rules]


def classify_probes(
    req: IngressStopRequest,
    *,
    use_new_table: bool,
    new_rules: list[tuple[str, str]],
) -> list[dict[str, Any]]:
    """按每个探测包到达拍的生效表做 LPM 分类，返回逐包判定明细。"""
    old_rules = _rules_to_pairs(req.ingress_rules)

    out: list[dict[str, Any]] = []
    for i, probe in enumerate(req.probes, start=1):
        pid = probe.id or f"P{i}"
        addr = parse_ipv4(probe.destination_ip)
        if use_new_table and probe.arrival_tick >= req.effective_tick:
            active_table = new_rules
            active_table_name = "new"
        else:
            active_table = old_rules
            active_table_name = "old"
        decision = lookup(active_table, addr)
        out.append({
            "packet_id": pid,
            "destination_ip": probe.destination_ip,
            "arrival_tick": probe.arrival_tick,
            "active_table": active_table_name,
            "lpm_action": decision,
            "verdict": "dropped" if decision == DENY else "admitted",
            "reason_zh": (
                f"第 {probe.arrival_tick} 拍到达，"
                + ("新表" if active_table_name == "new" else "原表")
                + ("最长前缀匹配为 deny，入口丢弃（不占缓冲、不计送达目标）"
                   if decision == DENY else "最长前缀匹配为 permit，放行进入入口队列")
            ),
        })
    return out


def _build_drill_static(req: IngressStopRequest, classification: list[dict[str, Any]]):
    """构造换路演练 Static；放行探测包沿用其在 probes 中的原始 id，保证两层可对账。"""
    drill = req.drill
    # 存量包 id 与探测包 id 去重合并：build_static 会再做一次唯一化兜底
    existing_ids = {
        (p.id or f"E{i + 1:02d}") for i, p in enumerate(drill.existing_packets)
    }
    arrival_specs: list[dict[str, Any]] = []
    used: set[str] = set(existing_ids)
    for c in classification:
        if c["verdict"] != "admitted":
            continue
        pid = c["packet_id"]
        if pid in used:
            pid = f"{pid}-probe"
        used.add(pid)
        arrival_specs.append({"id": pid, "tick": c["arrival_tick"]})

    return build_static(
        prefix=drill.prefix,
        old_path=drill.old_path,
        new_path=drill.new_path,
        table_capacities=drill.table_capacities,
        existing_positions=[p.model_dump() for p in drill.existing_packets],
        arrival_ticks=arrival_specs,
        buffer_capacity=drill.buffer_capacity,
        deadline=drill.deadline,
        release_per_tick=drill.release_per_tick,
    )


def _ingress_solution_view(sol: IngressSolution, old_rules: list[tuple[str, str]]) -> dict[str, Any]:
    return {
        "feasible": sol.feasible,
        "reason_zh": sol.reason_zh,
        "new_table": [{"cidr": cidr, "action": action} for cidr, action in sol.new_rules],
        "slot_capacity": sol.slot_capacity,
        "slots_used": sol.slots_used,
        "edit_budget": sol.edit_budget,
        "edits_used": sol.edits_used,
        "minimum_feasible_slots": sol.minimum_feasible_slots,
        "minimum_feasible_edits": sol.minimum_feasible_edits,
        "change_list": {
            "adds": [{"cidr": c, "action": _action_at(sol.new_rules, c)} for c in sol.adds],
            "deletes": [{"cidr": c, "action": a} for c, a in sol.deletes],
            "action_changes": sol.changed,
            "total_operations": sol.edits_used,
            "counting_zh": "增、删各 1 次；同前缀换动作 = 1 删 + 1 增（2 次）",
        },
        "old_table": [{"cidr": cidr, "action": action} for cidr, action in old_rules],
    }


def _action_at(rules: list[tuple[str, str]], cidr: str) -> str:
    for c, action in rules:
        if c == cidr:
            return action
    return DENY


def run_ingress_stop(req: IngressStopRequest) -> dict[str, Any]:
    """主入口：求解过滤表、分类探测包、试跑换路演练并组装报告。"""
    old_rules = _rules_to_pairs(req.ingress_rules)
    stop_cidrs = req.stop_cidrs

    # 目的 IPv4 提前校验（parse 失败转成与业务一致的 422）
    ip_errors: list[str] = []
    for probe in req.probes:
        try:
            parse_ipv4(probe.destination_ip)
        except ValueError as exc:
            ip_errors.append(f"探测包 {probe.id or probe.destination_ip} 的目的 IPv4 非法：{exc}")
    if ip_errors:
        raise ConfigError(ip_errors)

    # ---- 1. 过滤表求解（非法 CIDR/预算在这里转成 422） ----
    try:
        sol = solve_ingress(
            old_rules,
            stop_cidrs,
            slot_capacity=req.slot_capacity,
            edit_budget=req.edit_budget,
        )
    except IngressConfigError as exc:
        raise ConfigError(exc.errors) from exc

    use_new_table = sol.feasible

    # ---- 2. 逐探测包按当拍生效表分类 ----
    classification = classify_probes(req, use_new_table=use_new_table,
                                     new_rules=sol.new_rules)
    dropped = [c for c in classification if c["verdict"] == "dropped"]
    admitted = [c for c in classification if c["verdict"] == "admitted"]

    # ---- 3. 只把放行包喂给换路状态机（丢弃包不占缓冲、不计送达） ----
    stc = _build_drill_static(req, classification)
    plan = find_earliest_plan(stc)

    drill_report: dict[str, Any]
    if plan.feasible and plan.actions is not None:
        runner = Runner(stc)
        runner.run(plan.actions)
        drill_report = {
            "drill_status": "feasible",
            "goal_tick": runner.summary()["executed_ticks"],
            "search_nodes": plan.nodes,
            "elapsed_ms": round(plan.elapsed_ms, 2),
            "ticks": _annotate_ticks(runner.tick_reports, classification, req, use_new_table),
            "packet_trajectories": runner.trajectories(),
            **runner.summary(),
        }
    else:
        drill_report = {
            "drill_status": "infeasible",
            "goal_tick": None,
            "search_nodes": plan.nodes,
            "elapsed_ms": round(plan.elapsed_ms, 2),
            "ticks": [],
            "packet_trajectories": [],
            "note_zh": "换路演练本身在期限内无解（与入口停供求解相互独立）；过滤表结论仍按上方给出。",
        }

    # ---- 4. 结构化核对 + 随机抽样复核（有新表时） ----
    verification: dict[str, Any]
    if use_new_table:
        verification = {
            "structural": verify_structure(old_rules, sol.new_rules, stop_cidrs),
            "sampling": sample_verify(old_rules, sol.new_rules, stop_cidrs),
        }
    else:
        verification = {
            "structural": None,
            "sampling": None,
            "note_zh": "预算内无合规新表，整场沿用原表，未产生新表，无需等价核对。",
        }

    effective_table = sol.new_rules if use_new_table else old_rules
    return {
        "ingress_status": "feasible" if use_new_table else "infeasible",
        "feasible": use_new_table,
        "summary_zh": _summary(req, sol, dropped, admitted, drill_report),
        "effective_tick": req.effective_tick,
        "effective_table_from_tick": (
            req.effective_tick if use_new_table else None
        ),
        "old_table_kept": not use_new_table,
        "stop_cidrs": [normalize_cidr(c) for c in stop_cidrs],
        "ingress_solution": _ingress_solution_view(sol, old_rules),
        "probe_classification": classification,
        "dropped_packets": dropped,
        "admitted_packets": admitted,
        "counts": {
            "probes_total": len(classification),
            "dropped": len(dropped),
            "admitted": len(admitted),
        },
        "effective_table_lpm_preview": [
            {
                "packet_id": c["packet_id"],
                "destination_ip": c["destination_ip"],
                "arrival_tick": c["arrival_tick"],
                "table_used": c["active_table"],
                "action": c["lpm_action"],
                "verdict": c["verdict"],
            }
            for c in classification
        ],
        "verification": verification,
        "drill": drill_report,
        "effective_table_rules": [
            {"cidr": c, "action": a} for c, a in effective_table
        ],
    }


def _annotate_ticks(
    tick_reports: list[dict[str, Any]],
    classification: list[dict[str, Any]],
    req: IngressStopRequest,
    use_new_table: bool,
) -> list[dict[str, Any]]:
    """在逐拍报告上补充入口过滤视角：该拍到包的 LPM 判定、生效表切换标记。"""
    by_tick = {c["arrival_tick"]: c for c in classification}
    for report in tick_reports:
        tick = report["tick"]
        probe = by_tick.get(tick)
        report["ingress_filter"] = {
            "table_in_force": (
                "new" if use_new_table and tick >= req.effective_tick else "old"
            ),
            "new_table_active_this_tick": use_new_table and tick >= req.effective_tick,
            "switchover_this_tick": use_new_table and tick == req.effective_tick,
        }
        if probe is not None:
            report["ingress_filter"]["probe"] = {
                "packet_id": probe["packet_id"],
                "destination_ip": probe["destination_ip"],
                "lpm_action": probe["lpm_action"],
                "verdict": probe["verdict"],
            }
        else:
            report["ingress_filter"]["probe"] = None
    return tick_reports


def _summary(
    req: IngressStopRequest,
    sol: IngressSolution,
    dropped: list[dict[str, Any]],
    admitted: list[dict[str, Any]],
    drill_report: dict[str, Any],
) -> str:
    parts: list[str] = []
    if sol.feasible:
        parts.append(
            f"入口停供可执行：新表 {sol.slots_used}/{sol.slot_capacity} 表位、"
            f"改表 {sol.edits_used}/{sol.edit_budget} 次，自第 {req.effective_tick} 拍生效，"
            "停供网段全部丢弃且其余地址与原表逐地址一致。"
        )
    else:
        parts.append("入口停供无解：两项预算内不存在合规新表，整场沿用原表、不做任何改表。")
    parts.append(
        f"探测包 {len(dropped) + len(admitted)} 个：入口丢弃 {len(dropped)} 个"
        "（单列、不占缓冲、不计送达目标），放行 "
        f"{len(admitted)} 个进入换路演练。"
    )
    if drill_report["drill_status"] == "feasible":
        parts.append(f"换路演练第 {drill_report['goal_tick']} 拍达成目标。")
    else:
        parts.append("换路演练本身期限内无解，详见 drill 节点。")
    return "".join(parts)
