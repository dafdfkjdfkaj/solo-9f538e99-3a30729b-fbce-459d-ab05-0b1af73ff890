"""预置演练场景：/docs 一键填充、GET /api/v1/examples、测试共用。"""

from __future__ import annotations

from typing import Any

# 1) 宽裕双版本：入口 I 容量 2，可同时挂旧/新两个下一跳；含存量包与后续到包。
FEASIBLE_DUAL: dict[str, Any] = {
    "prefix": "203.0.113.0/24",
    "old_path": ["I", "S1", "S2", "E"],
    "new_path": ["I", "N1", "S2", "E"],
    "table_capacities": {"I": 2, "S1": 1, "N1": 1, "S2": 1, "E": 1},
    "existing_packets": [{"id": "E01", "switch": "S1"}],
    "arrival_ticks": [2, 6],
    "buffer_capacity": 3,
    "deadline": 10,
}

# 2) 容量=1 必须“等在途包离开 -> 原子替换”的紧凑场景（无后续包也能完成切换撤旧）。
FEASIBLE_REPLACE_WAIT: dict[str, Any] = {
    "prefix": "198.51.100.0/24",
    "old_path": ["I", "S", "A", "E"],
    "new_path": ["I", "S", "B", "E"],
    "table_capacities": {"I": 1, "S": 1, "A": 1, "B": 1, "E": 1},
    "existing_packets": [{"id": "E01", "switch": "S"}],
    "arrival_ticks": [],
    "buffer_capacity": 1,
    "deadline": 6,
}

# 3) 缓冲边界（可解）：旧路 I-U-V-S-E、新路 I-S-N-E，S 是共享分歧机且容量 1。
#    两台存量包压在 V/S，1..9 拍连续到包；B=1 时搜索找到“关一拍错峰”的方案。
BUFFER_BOUNDARY_OK: dict[str, Any] = {
    "prefix": "192.0.2.0/24",
    "old_path": ["I", "U", "V", "S", "E"],
    "new_path": ["I", "S", "N", "E"],
    "table_capacities": {"I": 1, "U": 1, "V": 1, "S": 1, "N": 1, "E": 1},
    "existing_packets": [
        {"id": "E01", "switch": "V"},
        {"id": "E02", "switch": "S"},
    ],
    "arrival_ticks": [1, 2, 3, 4, 5, 6, 7, 8, 9],
    "buffer_capacity": 1,
    "deadline": 12,
}

# 4) 同一冲突把缓冲改成 0：无解；归因会指出放宽缓冲或表容可解，旧表照用。
BUFFER_ZERO_INFEASIBLE: dict[str, Any] = {
    **BUFFER_BOUNDARY_OK,
    "buffer_capacity": 0,
}

# 5) 纯期限不够：第 12 拍才到的包，任一路都要 4 拍，第 12 拍期限内不可能送达。
DEADLINE_INFEASIBLE: dict[str, Any] = {
    "prefix": "203.0.113.7/32",
    "old_path": ["I", "A", "C", "E"],
    "new_path": ["I", "B", "D", "E"],
    "table_capacities": {s: 2 for s in ["I", "A", "B", "C", "D", "E"]},
    "existing_packets": [],
    "arrival_ticks": [12],
    "buffer_capacity": 4,
    "deadline": 12,
}

# 6) What-if：存量包 E01 此刻就在共享分歧机 S，第 1 拍直接 replace S 的下一跳。
#    第 2 拍又把新路 B→E 补齐，于是旧包被静默改道、最终“偏路径送达”——
#    包没丢，但违反了“沿放行时路径走完”，在真实运维里属于绕过审计路径。
INFLIGHT_WHATIF: dict[str, Any] = {
    "drill": {
        "prefix": "198.51.100.0/24",
        "old_path": ["I", "S", "A", "E"],
        "new_path": ["I", "S", "B", "E"],
        "table_capacities": {"I": 1, "S": 1, "A": 1, "B": 1, "E": 1},
        "existing_packets": [{"id": "E01", "switch": "S"}],
        "arrival_ticks": [],
        "buffer_capacity": 1,
        "deadline": 4,
    },
    "script": [
        {"tick": 1, "action": "replace", "switch": "S"},
        {"tick": 2, "action": "add", "switch": "B"},
    ],
    "cutover_tick": None,
    "closed_ticks": [],
    "replay_ticks": 3,
}

# 6b) What-if：第 1 拍 replace S 把包改道到 B，但新路表项没铺完 -> 第 2 拍 B 无表，黑洞。
INFLIGHT_REPLACE_BLACKHOLE: dict[str, Any] = {
    "drill": {
        "prefix": "198.51.100.0/24",
        "old_path": ["I", "S", "A", "E"],
        "new_path": ["I", "S", "B", "E"],
        "table_capacities": {"I": 1, "S": 1, "A": 1, "B": 1, "E": 1},
        "existing_packets": [{"id": "E01", "switch": "S"}],
        "arrival_ticks": [],
        "buffer_capacity": 1,
        "deadline": 3,
    },
    "script": [{"tick": 1, "action": "replace", "switch": "S"}],
    "cutover_tick": None,
    "closed_ticks": [],
    "replay_ticks": 2,
}

# 7) What-if 删除变体：第 1 拍删掉 S 的旧项下一跳，包在 S 当场黑洞。
INFLIGHT_DELETE_WHATIF: dict[str, Any] = {
    "drill": {
        "prefix": "198.51.100.0/24",
        "old_path": ["I", "S", "A", "E"],
        "new_path": ["I", "S", "B", "E"],
        "table_capacities": {"I": 1, "S": 1, "A": 1, "B": 1, "E": 1},
        "existing_packets": [{"id": "E01", "switch": "S"}],
        "arrival_ticks": [],
        "buffer_capacity": 1,
        "deadline": 3,
    },
    "script": [{"tick": 1, "action": "delete", "switch": "S"}],
    "cutover_tick": None,
    "closed_ticks": [],
    "replay_ticks": 2,
}

PLAN_EXAMPLES: dict[str, dict[str, Any]] = {
    "宽裕双版本_有解": {
        "summary": "有解·双版本共存（推荐先试）",
        "description": "入口容量 2，可同时挂旧/新下一跳；含 1 个存量包和第 2、6 拍到包。",
        "value": FEASIBLE_DUAL,
    },
    "容量1_等包离开再替换_有解": {
        "summary": "有解·表容=1 的等待与原子替换",
        "value": FEASIBLE_REPLACE_WAIT,
    },
    "缓冲上限1_错峰_有解": {
        "summary": "有解·饱和到包下用 1 个缓冲位错峰",
        "value": BUFFER_BOUNDARY_OK,
    },
    "缓冲0_无解_约束归因": {
        "summary": "无解·缓冲上限 0（旧表照用 + 归因）",
        "value": BUFFER_ZERO_INFEASIBLE,
    },
    "期限不足_无解": {
        "summary": "无解·第 12 拍到包赶不上期限",
        "value": DEADLINE_INFEASIBLE,
    },
}

WHATIF_EXAMPLES: dict[str, dict[str, Any]] = {
    "在途包遇replace_改道并偏路径送达": {
        "summary": "在途包当头被 replace：改道到新路，随后被偏路径送达（静默违规）",
        "value": INFLIGHT_WHATIF,
    },
    "在途包遇replace_改道后下一拍黑洞": {
        "summary": "replace 后新路未铺完：包被改道 B，下一拍无表项丢弃",
        "value": INFLIGHT_REPLACE_BLACKHOLE,
    },
    "在途包遇delete_当场黑洞": {
        "summary": "在途包当头被 delete：无表项丢弃",
        "value": INFLIGHT_DELETE_WHATIF,
    },
}

ALL_FIXTURES: dict[str, Any] = {
    "feasible_dual": FEASIBLE_DUAL,
    "feasible_replace_wait": FEASIBLE_REPLACE_WAIT,
    "buffer_boundary_ok": BUFFER_BOUNDARY_OK,
    "buffer_zero_infeasible": BUFFER_ZERO_INFEASIBLE,
    "deadline_infeasible": DEADLINE_INFEASIBLE,
    "inflight_whatif": INFLIGHT_WHATIF,
    "inflight_replace_blackhole": INFLIGHT_REPLACE_BLACKHOLE,
    "inflight_delete_whatif": INFLIGHT_DELETE_WHATIF,
}


# ---------------------------------------------------------------------------
# 入口停供（IPv4 过滤表）预置场景
# ---------------------------------------------------------------------------

# 共用的换路演练骨架：入口 I 容量 2，旧路 I-S1-S2-E、新路 I-N1-S2-E，
# 一个存量包 E01 在 S1；探测包通过 probes 显式给目的 IPv4。
_INGRESS_DRILL: dict[str, Any] = {
    "prefix": "203.0.113.0/24",
    "old_path": ["I", "S1", "S2", "E"],
    "new_path": ["I", "N1", "S2", "E"],
    "table_capacities": {"I": 2, "S1": 1, "N1": 1, "S2": 1, "E": 1},
    "existing_packets": [{"id": "E01", "switch": "S1"}],
    "arrival_ticks": [],
    "buffer_capacity": 3,
    "deadline": 10,
}

# 1) 有解·主场景：原表 3 条规则（含一条 deny 与嵌套），停供一个 permit 区域内的 /20；
#    生效拍 4，探测包横跨生效前后，且有一个包正打在停供网段上被丢。
INGRESS_STOP_OK: dict[str, Any] = {
    "drill": dict(_INGRESS_DRILL),
    "ingress_rules": [
        {"cidr": "10.0.0.0/8", "action": "permit"},
        {"cidr": "10.1.0.0/16", "action": "deny"},
        {"cidr": "192.168.0.0/16", "action": "permit"},
    ],
    "stop_cidrs": ["10.2.0.0/20"],
    "effective_tick": 4,
    "slot_capacity": 8,
    "edit_budget": 4,
    "probes": [
        {"id": "P1", "destination_ip": "10.2.3.4", "arrival_tick": 2},
        {"id": "P2", "destination_ip": "10.2.15.200", "arrival_tick": 4},
        {"id": "P3", "destination_ip": "10.1.5.6", "arrival_tick": 5},
        {"id": "P4", "destination_ip": "192.168.1.1", "arrival_tick": 6},
        {"id": "P5", "destination_ip": "8.8.8.8", "arrival_tick": 7},
    ],
}

# 2) 有解·重叠规则零改动：停供 CIDR 完全落在原表已 deny 的区域内，新表=旧表，0 次改表。
INGRESS_STOP_ZERO_EDIT: dict[str, Any] = {
    "drill": dict(_INGRESS_DRILL),
    "ingress_rules": [
        {"cidr": "10.0.0.0/8", "action": "permit"},
        {"cidr": "10.1.0.0/16", "action": "deny"},
    ],
    "stop_cidrs": ["10.1.0.0/17"],
    "effective_tick": 3,
    "slot_capacity": 8,
    "edit_budget": 4,
    "probes": [
        {"id": "P1", "destination_ip": "10.1.0.7", "arrival_tick": 1},
        {"id": "P2", "destination_ip": "10.1.128.9", "arrival_tick": 3},
        {"id": "P3", "destination_ip": "10.9.9.9", "arrival_tick": 4},
    ],
}

# 3) 无解·改表预算被压到 0，但停供要求必须新增一条 deny；整场沿用原表。
INGRESS_STOP_INFEASIBLE: dict[str, Any] = {
    "drill": dict(_INGRESS_DRILL),
    "ingress_rules": [
        {"cidr": "10.0.0.0/8", "action": "permit"},
    ],
    "stop_cidrs": ["10.1.0.0/16"],
    "effective_tick": 4,
    "slot_capacity": 8,
    "edit_budget": 0,
    "probes": [
        {"id": "P1", "destination_ip": "10.1.1.1", "arrival_tick": 2},
        {"id": "P2", "destination_ip": "10.1.2.2", "arrival_tick": 5},
        {"id": "P3", "destination_ip": "10.9.9.9", "arrival_tick": 6},
    ],
}

# 4) 有解·大停供区跨多条旧规则 + 生效拍前后来包，验证“删旧 permit + 默认 deny 兜底”。
INGRESS_STOP_BIG_RANGE: dict[str, Any] = {
    "drill": dict(_INGRESS_DRILL),
    "ingress_rules": [
        {"cidr": "172.16.0.0/16", "action": "permit"},
        {"cidr": "172.17.0.0/16", "action": "permit"},
        {"cidr": "172.18.0.0/16", "action": "deny"},
        {"cidr": "10.0.0.0/8", "action": "permit"},
    ],
    "stop_cidrs": ["172.16.0.0/14"],
    "effective_tick": 5,
    "slot_capacity": 8,
    "edit_budget": 6,
    "probes": [
        {"id": "P1", "destination_ip": "172.16.0.1", "arrival_tick": 3},
        {"id": "P2", "destination_ip": "172.17.9.9", "arrival_tick": 5},
        {"id": "P3", "destination_ip": "172.19.0.1", "arrival_tick": 6},
        {"id": "P4", "destination_ip": "10.1.1.1", "arrival_tick": 7},
    ],
}

INGRESS_STOP_EXAMPLES: dict[str, dict[str, Any]] = {
    "入口停供_有解_生效前后到包": {
        "summary": "有解·停供 /20，生效拍 4，探测包横跨生效前后（含被丢包）",
        "description": "原表 3 条（含 deny 与嵌套）；新表在预算内新增停供 deny，逐包按当拍表 LPM 判定。",
        "value": INGRESS_STOP_OK,
    },
    "入口停供_有解_零改动": {
        "summary": "有解·停供区已在原表 deny 内，新表=旧表，改表 0 次",
        "value": INGRESS_STOP_ZERO_EDIT,
    },
    "入口停供_无解_预算0_原表照用": {
        "summary": "无解·改表预算 0 但必须新增 deny，整场沿用原表",
        "value": INGRESS_STOP_INFEASIBLE,
    },
    "入口停供_有解_大停供区跨多规则": {
        "summary": "有解·停供 /14 跨三条旧规则，删 permit + 默认 deny 兜底",
        "value": INGRESS_STOP_BIG_RANGE,
    },
}

ALL_FIXTURES.update(
    ingress_stop_ok=INGRESS_STOP_OK,
    ingress_stop_zero_edit=INGRESS_STOP_ZERO_EDIT,
    ingress_stop_infeasible=INGRESS_STOP_INFEASIBLE,
    ingress_stop_big_range=INGRESS_STOP_BIG_RANGE,
)
