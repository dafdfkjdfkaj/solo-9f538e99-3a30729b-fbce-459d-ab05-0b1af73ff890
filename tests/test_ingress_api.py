"""入口停供 /api/v1/ingress-stop 的 HTTP 层测试。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.examples import (
    INGRESS_STOP_BIG_RANGE,
    INGRESS_STOP_INFEASIBLE,
    INGRESS_STOP_OK,
    INGRESS_STOP_ZERO_EDIT,
)
from app.main import app

client = TestClient(app)


def test_ingress_stop_feasible_end_to_end():
    r = client.post("/api/v1/ingress-stop", json=INGRESS_STOP_OK)
    assert r.status_code == 200, r.text
    d = r.json()

    assert d["ingress_status"] == "feasible"
    assert d["feasible"] is True
    assert d["old_table_kept"] is False
    assert d["effective_tick"] == 4
    assert d["effective_table_from_tick"] == 4

    sol = d["ingress_solution"]
    assert sol["slots_used"] <= sol["slot_capacity"]
    assert sol["edits_used"] <= sol["edit_budget"]
    # 增删清单与计数口径自洽
    assert sol["change_list"]["total_operations"] == sol["edits_used"]

    # 每个探测包都有当拍表的 LPM 判定
    assert d["counts"]["probes_total"] == 5
    assert d["counts"]["dropped"] + d["counts"]["admitted"] == 5
    by_id = {c["packet_id"]: c for c in d["probe_classification"]}
    # P2 打在停供 /20 内且第 4 拍（新表生效）到达 -> 丢弃
    p2 = by_id["P2"]
    assert p2["verdict"] == "dropped" and p2["active_table"] == "new"
    # P1 同样在停供网段，但第 2 拍（原表）到达 -> 原表 permit -> 放行
    p1 = by_id["P1"]
    assert p1["verdict"] == "admitted" and p1["active_table"] == "old"
    # P5 未命中任何规则 -> 默认 deny
    assert by_id["P5"]["verdict"] == "dropped"

    # 被丢包单列
    dropped_ids = {p["packet_id"] for p in d["dropped_packets"]}
    assert "P2" in dropped_ids and "P5" in dropped_ids and "P1" not in dropped_ids

    # 结构化核对与抽样都通过
    assert d["verification"]["structural"]["ok"] is True
    assert d["verification"]["structural"]["total_addresses_covered"] == 2 ** 32
    assert d["verification"]["sampling"]["ok"] is True

    # 换路演练：只有放行包进入，且演练可行；包 id 与 probes 原始 id 一致，便于对账
    assert d["drill"]["drill_status"] == "feasible"
    admitted_ids = {c["packet_id"] for c in d["admitted_packets"]}
    drill_arrival_ids = {
        p["packet_id"]
        for p in d["drill"]["packet_trajectories"]
        if p["kind"] == "arrival"
    }
    assert drill_arrival_ids == admitted_ids
    # 被丢包绝不出现在换路轨迹里
    all_drill_ids = {p["packet_id"] for p in d["drill"]["packet_trajectories"]}
    assert dropped_ids.isdisjoint(all_drill_ids)

    # 逐拍报告带过滤视角，且第 4 拍标记切表
    switch_ticks = [
        t["tick"] for t in d["drill"]["ticks"]
        if t["ingress_filter"]["switchover_this_tick"]
    ]
    assert switch_ticks == [4]


def test_ingress_stop_zero_edit():
    d = client.post("/api/v1/ingress-stop", json=INGRESS_STOP_ZERO_EDIT).json()
    assert d["ingress_status"] == "feasible"
    sol = d["ingress_solution"]
    assert sol["edits_used"] == 0
    assert sol["change_list"]["adds"] == []
    assert sol["change_list"]["deletes"] == []
    # 停供区本就 deny：生效后到达的 P2 仍被丢，且与新表/原表一致
    by_id = {c["packet_id"]: c for c in d["probe_classification"]}
    assert by_id["P2"]["verdict"] == "dropped"
    assert by_id["P3"]["verdict"] == "admitted"


def test_ingress_stop_infeasible_keeps_old_table():
    r = client.post("/api/v1/ingress-stop", json=INGRESS_STOP_INFEASIBLE)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["ingress_status"] == "infeasible"
    assert d["feasible"] is False
    assert d["old_table_kept"] is True
    assert d["effective_table_from_tick"] is None
    assert d["ingress_solution"]["new_table"] == []
    assert "原表" in d["ingress_solution"]["reason_zh"]
    # 整场用原表：第 5 拍到、打在待停供段的 P2 按原表 permit 放行
    by_id = {c["packet_id"]: c for c in d["probe_classification"]}
    assert all(c["active_table"] == "old" for c in d["probe_classification"])
    assert by_id["P2"]["verdict"] == "admitted"
    # 无新表 -> 不做等价核对
    assert d["verification"]["structural"] is None


def test_ingress_stop_big_range_delete_and_default_deny():
    d = client.post("/api/v1/ingress-stop", json=INGRESS_STOP_BIG_RANGE).json()
    assert d["ingress_status"] == "feasible"
    sol = d["ingress_solution"]
    # /14 停供：172.16/17 两条 permit 必须撤
    remaining = {r["cidr"] for r in sol["new_table"]}
    assert "172.16.0.0/16" not in remaining
    assert "172.17.0.0/16" not in remaining
    by_id = {c["packet_id"]: c for c in d["probe_classification"]}
    # P1 第 3 拍原表 permit 放行；P2 第 5 拍新表默认 deny 丢弃
    assert by_id["P1"]["verdict"] == "admitted"
    assert by_id["P2"]["verdict"] == "dropped"
    # 172.19 在 /14 外（/14 = 172.16..172.19？实际 /14 覆盖 .16-.19）——按表实测
    assert by_id["P3"]["verdict"] == "dropped"


def test_ingress_stop_validation_errors_are_422():
    # 规则超 32 条
    too_many = dict(INGRESS_STOP_OK)
    too_many["ingress_rules"] = [
        {"cidr": f"10.{i}.0.0/16", "action": "permit"} for i in range(33)
    ]
    assert client.post("/api/v1/ingress-stop", json=too_many).status_code == 422

    # 探测包到达拍重复
    dup = dict(INGRESS_STOP_OK)
    dup["probes"] = [
        {"id": "X1", "destination_ip": "10.0.0.1", "arrival_tick": 2},
        {"id": "X2", "destination_ip": "10.0.0.2", "arrival_tick": 2},
    ]
    assert client.post("/api/v1/ingress-stop", json=dup).status_code == 422

    # 非法目的 IPv4
    bad_ip = dict(INGRESS_STOP_OK)
    bad_ip["probes"] = [{"id": "X1", "destination_ip": "10.0.0.999", "arrival_tick": 2}]
    r = client.post("/api/v1/ingress-stop", json=bad_ip)
    assert r.status_code == 422

    # 非法 CIDR
    bad_cidr = dict(INGRESS_STOP_OK)
    bad_cidr["stop_cidrs"] = ["10.0.0.0/40"]
    assert client.post("/api/v1/ingress-stop", json=bad_cidr).status_code == 422

    # 生效拍越界
    bad_tick = dict(INGRESS_STOP_OK)
    bad_tick["effective_tick"] = 13
    assert client.post("/api/v1/ingress-stop", json=bad_tick).status_code == 422


def test_ingress_stop_dropped_packets_never_touch_buffer():
    d = client.post("/api/v1/ingress-stop", json=INGRESS_STOP_OK).json()
    dropped_ids = {p["packet_id"] for p in d["dropped_packets"]}
    for tick in d["drill"]["ticks"]:
        buffered = set(tick["buffer"]["packet_ids"])
        assert buffered.isdisjoint(dropped_ids)
        arrivals = set(tick["arrivals"])
        assert arrivals.isdisjoint(dropped_ids)


def test_ingress_stop_examples_registered_in_openapi():
    spec = client.get("/openapi.json").json()
    body = spec["paths"]["/api/v1/ingress-stop"]["post"]["requestBody"]
    examples = body["content"]["application/json"]["examples"]
    assert "入口停供_有解_生效前后到包" in examples
    assert "入口停供_无解_预算0_原表照用" in examples


def test_ingress_stop_effective_tick_one_uses_new_table_immediately():
    # 生效拍 = 1：所有探测包（最早第 1 拍）都按新表判定
    body = {
        "drill": {
            "prefix": "203.0.113.0/24",
            "old_path": ["I", "S1", "E"],
            "new_path": ["I", "N1", "E"],
            "table_capacities": {"I": 2, "S1": 1, "N1": 1, "E": 1},
            "existing_packets": [],
            "arrival_ticks": [],
            "buffer_capacity": 2,
            "deadline": 8,
        },
        "ingress_rules": [{"cidr": "10.0.0.0/8", "action": "permit"}],
        "stop_cidrs": ["10.1.0.0/16"],
        "effective_tick": 1,
        "slot_capacity": 8,
        "edit_budget": 4,
        "probes": [
            {"id": "P1", "destination_ip": "10.1.1.1", "arrival_tick": 1},
            {"id": "P2", "destination_ip": "10.9.9.9", "arrival_tick": 2},
        ],
    }
    d = client.post("/api/v1/ingress-stop", json=body).json()
    assert d["ingress_status"] == "feasible"
    by_id = {c["packet_id"]: c for c in d["probe_classification"]}
    assert all(c["active_table"] == "new" for c in d["probe_classification"])
    assert by_id["P1"]["verdict"] == "dropped"   # 停供段，新表生效即丢
    assert by_id["P2"]["verdict"] == "admitted"
    # 切表拍就是第 1 拍
    assert d["drill"]["ticks"][0]["ingress_filter"]["switchover_this_tick"] is True


def test_ingress_stop_all_probes_dropped_runs_drill_with_existing_only():
    # 所有新到包都被丢：换路演练只剩存量包，仍可正常规划
    body = {
        "drill": {
            "prefix": "203.0.113.0/24",
            "old_path": ["I", "S1", "S2", "E"],
            "new_path": ["I", "N1", "S2", "E"],
            "table_capacities": {"I": 2, "S1": 1, "N1": 1, "S2": 1, "E": 1},
            "existing_packets": [{"id": "E01", "switch": "S1"}],
            "arrival_ticks": [],
            "buffer_capacity": 2,
            "deadline": 8,
        },
        "ingress_rules": [{"cidr": "10.0.0.0/8", "action": "permit"}],
        "stop_cidrs": ["0.0.0.0/0"],
        "effective_tick": 2,
        "slot_capacity": 8,
        "edit_budget": 4,
        "probes": [
            {"id": "P1", "destination_ip": "10.0.0.1", "arrival_tick": 2},
            {"id": "P2", "destination_ip": "8.8.8.8", "arrival_tick": 3},
        ],
    }
    d = client.post("/api/v1/ingress-stop", json=body).json()
    assert d["counts"] == {"probes_total": 2, "dropped": 2, "admitted": 0}
    # 换路轨迹里只有存量包，没有任何 arrival 包
    kinds = {p["kind"] for p in d["drill"]["packet_trajectories"]}
    assert kinds == {"existing"}
    assert d["drill"]["drill_status"] == "feasible"
    # 被丢包不出现在任何一拍的 arrivals/buffer
    for tick in d["drill"]["ticks"]:
        assert tick["arrivals"] == []


def test_ingress_stop_probe_id_collision_with_existing_is_disambiguated():
    # 探测包 id 与存量包撞名时，换路层的 arrival 包 id 加 -probe 后缀，两者都保留
    body = dict(INGRESS_STOP_OK)
    body = {
        **body,
        "probes": [
            {"id": "E01", "destination_ip": "192.168.1.1", "arrival_tick": 6},
        ],
    }
    d = client.post("/api/v1/ingress-stop", json=body).json()
    drill_ids = {p["packet_id"] for p in d["drill"]["packet_trajectories"]}
    assert "E01" in drill_ids            # 存量包
    assert "E01-probe" in drill_ids      # 撞名的放行探测包
