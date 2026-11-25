"""入口停供（IPv4 过滤表）求解器。

题目口径
--------
- 入口有一张 CIDR 表，每项动作只有 ``permit``（放行）/ ``deny``（丢弃）；
  查表按**最长前缀匹配（LPM）**，未命中即**丢弃**（根默认 deny）。
- 停供要求：给定若干 CIDR ``stop_cidrs``，其并集中的每个地址在新表下都必须 deny；
  并集外的每个地址在新表下的处理必须与**原表逐地址一致**（permit/deny 都不变）。
- 两项预算：新表条目数（表位上限，deny 项也占表位）、改表预算
  （增、删各算 1 次；同前缀换动作 = 1 删 + 1 增 = 2 次）。

算法（不逐个枚举地址）
----------------------
把原表前缀与停供前缀都插入一棵二进制 trie。32 位地址空间被这些前缀切成一组
互不重叠的结构化区域（trie 叶节点 + 内部节点未建子树的 gap），每个区域内
"目标动作" 处处相同，因此只在 trie 上做 DP，复杂度只与前缀条数有关，
与地址总数无关。

DP 语义（关键）
~~~~~~~~~~~~~~~
``solve(node, inh)`` 求该节点区域在 "新表继承动作 ``inh``" 下的
``(slots, edits)`` 帕累托前沿。``inh`` 的含义是：若本节点子树内**一条新规则
都不发射**，地址会命中的最近祖先新规则动作；根的 inh 为 deny（未命中即丢弃）。
旧表规则只用于两件事：决定区域的目标动作、计算改表成本，不参与 inh 传播。

每个节点两种选择：

- **emit(a)**：在本节点发射动作 ``a`` 的规则。要求本节点所有 gap 区域
  （叶节点即自身区域）的目标动作恰为 ``a``；孩子以 ``inh'=a`` 递归。
- **recurse**：本节点不发射规则。要求所有 gap 区域（叶节点即自身区域）
  目标动作恰为 ``inh``；孩子以原 ``inh`` 递归。

根节点前沿覆盖全 32 位地址空间；按两项预算筛选，优先改表最少、再表位最少；
预算内没有点即无解，调用方整场沿用原表。

本模块只依赖标准库，可被测试/脚本直接调用，不依赖 FastAPI。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from typing import Iterable, Literal

Action = Literal["permit", "deny"]
PERMIT: Action = "permit"
DENY: Action = "deny"

MAX_OLD_RULES = 32
ADDR_BITS = 32


class IngressConfigError(ValueError):
    """入口停供输入不合法。errors 为全部可读原因。"""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


# ---------------------------------------------------------------------------
# IPv4 / CIDR 基础工具
# ---------------------------------------------------------------------------


def parse_ipv4(text: str) -> int:
    """把点分十进制 IPv4 解析为 0..2^32-1 整数；非法时抛 ValueError。"""
    if not isinstance(text, str):
        raise ValueError(f"IPv4 必须是字符串：{text!r}")
    parts = text.strip().split(".")
    if len(parts) != 4:
        raise ValueError(f"IPv4 {text!r} 必须是 4 段点分十进制")
    value = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(f"IPv4 {text!r} 的段 {part!r} 非法")
        octet = int(part)
        if not 0 <= octet <= 255:
            raise ValueError(f"IPv4 {text!r} 的段 {octet} 超出 0..255")
        value = (value << 8) | octet
    return value


def format_ipv4(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def parse_cidr(text: str) -> tuple[int, int]:
    """解析 'a.b.c.d/len'，返回 (网络地址整数, 前缀长度)；自动归一化主机位。"""
    if not isinstance(text, str) or "/" not in text:
        raise ValueError(f"CIDR {text!r} 必须形如 a.b.c.d/前缀长度")
    ip_part, _, len_part = text.strip().partition("/")
    if not len_part.isdigit():
        raise ValueError(f"CIDR {text!r} 的前缀长度必须是整数")
    length = int(len_part)
    if not 0 <= length <= ADDR_BITS:
        raise ValueError(f"CIDR {text!r} 的前缀长度必须在 0..{ADDR_BITS}")
    ip = parse_ipv4(ip_part)
    network = 0 if length == 0 else ip & (((1 << ADDR_BITS) - 1) << (ADDR_BITS - length))
    return network, length


def format_cidr(network: int, length: int) -> str:
    return f"{format_ipv4(network)}/{length}"


def cidr_contains(network: int, length: int, address: int) -> bool:
    if length == 0:
        return True
    return address >> (ADDR_BITS - length) == network >> (ADDR_BITS - length)


def normalize_cidr(text: str) -> str:
    network, length = parse_cidr(text)
    return format_cidr(network, length)


# ---------------------------------------------------------------------------
# trie
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class TrieNode:
    depth: int                                  # 前缀长度（根 = 0）
    network: int                                # 该节点前缀的网络地址
    bit: int = -1                               # 进入本节点走的边（根 -1，其余 0/1）
    children: dict[int, "TrieNode"] = field(default_factory=dict)
    old_action: Action | None = None            # 原表在此前缀上的动作
    is_stop: bool = False                       # 是否为停供 CIDR 节点
    parent: "TrieNode | None" = field(default=None, repr=False)

    @property
    def cidr(self) -> str:
        return format_cidr(self.network, self.depth)


def _child_network(node: TrieNode, bit: int) -> int:
    if node.depth == ADDR_BITS:
        return node.network
    return node.network | (bit << (ADDR_BITS - node.depth - 1))


def _insert_prefix(root: TrieNode, network: int, length: int) -> TrieNode:
    node = root
    for depth in range(1, length + 1):
        bit = (network >> (ADDR_BITS - depth)) & 1
        nxt = node.children.get(bit)
        if nxt is None:
            nxt = TrieNode(depth=depth, network=_child_network(node, bit), bit=bit, parent=node)
            node.children[bit] = nxt
        node = nxt
    return node


def build_trie(
    old_rules: Iterable[tuple[str, Action]],
    stop_cidrs: Iterable[str] = (),
) -> TrieNode:
    """把原表规则与停供前缀插入同一棵 trie。重复原表前缀会被显式拒绝。"""
    root = TrieNode(depth=0, network=0)
    seen: set[tuple[int, int]] = set()

    for raw, action in old_rules:
        network, length = parse_cidr(raw)
        if (network, length) in seen:
            raise IngressConfigError([f"原表存在重复前缀 {format_cidr(network, length)}"])
        seen.add((network, length))
        node = _insert_prefix(root, network, length)
        if node.old_action is not None:
            raise IngressConfigError([f"原表存在重复前缀 {node.cidr}"])
        node.old_action = action

    for raw in stop_cidrs:
        network, length = parse_cidr(raw)
        _insert_prefix(root, network, length).is_stop = True

    return root


def iter_nodes(root: TrieNode) -> Iterable[TrieNode]:
    yield root
    for child in root.children.values():
        yield from iter_nodes(child)


# ---------------------------------------------------------------------------
# 区域目标动作：停供并集内一律 deny；并集外保持原表 LPM 结果（未命中 = deny）
# ---------------------------------------------------------------------------


def inside_stop(node: TrieNode) -> bool:
    """节点前缀是否完全落在某个停供 CIDR 内（自身或祖先带 is_stop）。"""
    cur: TrieNode | None = node
    while cur is not None:
        if cur.is_stop:
            return True
        cur = cur.parent
    return False


def old_decision_at(node: TrieNode) -> Action:
    """原表在该节点区域上的 LPM 动作：最近带旧规则的祖先（含自身），否则 deny。"""
    cur: TrieNode | None = node
    while cur is not None:
        if cur.old_action is not None:
            return cur.old_action
        cur = cur.parent
    return DENY


def region_target(node: TrieNode) -> Action:
    """该节点（无内部边界）区域上的目标动作 f*。"""
    return DENY if inside_stop(node) else old_decision_at(node)


def old_lpm(root: TrieNode, address: int) -> Action:
    """原表对单个地址的 LPM 动作；未命中返回 deny。供仿真/抽样核对使用。"""
    node = root
    decision: Action = node.old_action if node.old_action is not None else DENY
    for depth in range(1, ADDR_BITS + 1):
        bit = (address >> (ADDR_BITS - depth)) & 1
        nxt = node.children.get(bit)
        if nxt is None:
            break
        node = nxt
        if node.old_action is not None:
            decision = node.old_action
    return decision


# ---------------------------------------------------------------------------
# 帕累托 DP
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FrontierPoint:
    slots: int
    edits: int
    kind: str                                    # emit | recurse | gap
    action: Action | None = None
    child_points: dict[int, "FrontierPoint"] | None = None


def _emit_cost(node: TrieNode, action: Action) -> int:
    """在该节点放一条 action 规则相对原表的改表次数。"""
    if node.old_action is None:
        return 1                      # 原表此处没有规则 -> 纯新增
    if node.old_action == action:
        return 0                      # 规则原样保留
    return 2                          # 同前缀换动作 -> 一删一增


def _prune(points: list[FrontierPoint]) -> list[FrontierPoint]:
    """帕累托裁剪：按 slots 升序，只保留 edits 严格递减的点。"""
    points.sort(key=lambda p: (p.slots, p.edits, 0 if p.kind == "recurse" else 1))
    kept: list[FrontierPoint] = []
    best_edits: int | None = None
    for p in points:
        if best_edits is None or p.edits < best_edits:
            kept.append(p)
            best_edits = p.edits
    return kept


def solve_ingress_dp(
    root: TrieNode,
    *,
    max_slots: int,
    max_edits: int,
) -> list[FrontierPoint]:
    """在给定上限内求根前沿。节点按 (id, inh) 记忆化，每节点至多 2 个 inh 状态。"""

    @lru_cache(maxsize=None)
    def solve(node: TrieNode, inh: Action) -> tuple[FrontierPoint, ...]:
        is_leaf = not node.children
        target = region_target(node)

        points: list[FrontierPoint] = []

        # ---- 选项 A：本节点发射一条规则 ----
        for action in (PERMIT, DENY):
            if is_leaf:
                gap_ok = target == action
            else:
                gap_ok = all(
                    region_target_gap(node, bit) == action
                    for bit in (0, 1)
                    if bit not in node.children
                )
            if not gap_ok:
                continue
            slots = 1
            edits = _emit_cost(node, action)
            # 枚举孩子前沿的全部帕累托组合（gap 孩子在组合器内按 0/0 处理）。
            combos = _combine_children(node, action, solve, slots, edits,
                                       max_slots, max_edits)
            for child_slots, child_edits, pts in combos:
                points.append(FrontierPoint(
                    slots=slots + child_slots,
                    edits=edits + child_edits,
                    kind="emit",
                    action=action,
                    child_points=pts,
                ))

        # ---- 选项 B：本节点不发射，交给祖先规则（inh）覆盖 gap/自身 ----
        if is_leaf:
            recurse_ok = target == inh
            if recurse_ok:
                # 若本节点挂着旧规则却不发射：该规则被遗弃，必须删除（1 次）。
                orphan_cost = 1 if node.old_action is not None else 0
                points.append(FrontierPoint(slots=0, edits=orphan_cost, kind="recurse"))
        else:
            gap_ok = all(
                region_target_gap(node, bit) == inh
                for bit in (0, 1)
                if bit not in node.children
            )
            if gap_ok:
                # 内部节点挂着旧规则却不发射：该规则同样被遗弃，计 1 次删除。
                orphan_cost = 1 if node.old_action is not None else 0
                combos = _combine_children(node, inh, solve, 0, orphan_cost,
                                           max_slots, max_edits)
                for child_slots, child_edits, pts in combos:
                    points.append(FrontierPoint(
                        slots=child_slots,
                        edits=orphan_cost + child_edits,
                        kind="recurse",
                        child_points=pts,
                    ))

        return tuple(_prune(points))

    return list(solve(root, DENY))


def region_target_gap(node: TrieNode, missing_bit: int) -> Action:
    """节点 u 下缺失孩子（一整棵空子树）区域的目标动作。

    区域内没有任何 trie 节点 -> 没有停供边界、也没有原表规则，目标动作处处相同：
      - u 已在停供并集内 -> 整段 deny；
      - 否则原表 LPM 恒为 u 处能命中的最近祖先规则（old_decision_at(u)）。
    """
    if inside_stop(node):
        return DENY
    return old_decision_at(node)


def _combine_children(
    node: TrieNode,
    inh: Action,
    solve,
    base_slots: int,
    base_edits: int,
    max_slots: int,
    max_edits: int,
) -> list[tuple[int, int, dict[int, FrontierPoint]]]:
    """枚举两个孩子前沿的帕累托组合（缺失孩子贡献 0/0 的 gap 点）。"""
    fronts: dict[int, tuple[FrontierPoint, ...]] = {}
    for bit in (0, 1):
        child = node.children.get(bit)
        if child is None:
            fronts[bit] = (FrontierPoint(slots=0, edits=0, kind="gap"),)
        else:
            fronts[bit] = solve(child, inh)

    out: list[tuple[int, int, dict[int, FrontierPoint]]] = []
    for pl in fronts[0]:
        for pr in fronts[1]:
            slots = base_slots + pl.slots + pr.slots
            edits = base_edits + pl.edits + pr.edits
            if slots > max_slots or edits > max_edits:
                continue
            out.append((slots - base_slots, edits - base_edits, {0: pl, 1: pr}))
    # 同维去重并帕累托化，减少上层组合爆炸
    unique = {(s, e): pts for s, e, pts in out}
    pts_list = [FrontierPoint(slots=s, edits=e, kind="combo", child_points=pts)
                for (s, e), pts in unique.items()]
    pruned = _prune(pts_list)
    return [(p.slots, p.edits, p.child_points) for p in pruned]  # type: ignore[arg-type]


def reconstruct(
    node: TrieNode, point: FrontierPoint, out: list[tuple[str, Action]]
) -> None:
    """按选中的前沿点把新表规则收集到 out（前缀, 动作）。"""
    if point.kind in ("gap",):
        return
    if point.kind == "emit":
        out.append((node.cidr, point.action))  # type: ignore[arg-type]
    if point.child_points:
        for bit in (0, 1):
            child = node.children.get(bit)
            sub = point.child_points.get(bit)
            if child is not None and sub is not None:
                reconstruct(child, sub, out)


# ---------------------------------------------------------------------------
# 对外求解入口与结果
# ---------------------------------------------------------------------------


@dataclass
class IngressSolution:
    feasible: bool
    new_rules: list[tuple[str, Action]]            # 新表（已按前缀排序）
    adds: list[str]                                # 纯新增前缀
    deletes: list[tuple[str, Action]]              # 被删/被换动作的旧规则
    changed: list[dict[str, str]]                  # 同前缀换动作明细
    slots_used: int
    slot_capacity: int
    edits_used: int
    edit_budget: int
    minimum_feasible_slots: int | None             # 不受预算时的理论最小表位
    minimum_feasible_edits: int | None             # 不受预算时的理论最少改表
    reason_zh: str


def _sorted_rules(rules: Iterable[tuple[str, Action]]) -> list[tuple[str, Action]]:
    return sorted(rules, key=lambda ra: parse_cidr(ra[0]))


def diff_rules(
    old_rules: list[tuple[str, Action]],
    new_rules: list[tuple[str, Action]],
) -> tuple[list[str], list[tuple[str, Action]], list[dict[str, str]]]:
    """按 "增/删各 1 次、换动作 1 删 1 增" 的口径生成增删清单。"""
    old_map = dict(old_rules)
    new_map = dict(new_rules)

    adds: list[str] = []
    deletes: list[tuple[str, Action]] = []
    changed: list[dict[str, str]] = []

    for cidr, action in new_rules:
        old_action = old_map.get(cidr)
        if old_action is None:
            adds.append(cidr)                       # 纯新增：1 次
        elif old_action != action:
            deletes.append((cidr, old_action))      # 换动作：先删后增，共 2 次
            adds.append(cidr)
            changed.append({"cidr": cidr, "from": old_action, "to": action})

    for cidr, action in old_rules:
        if cidr not in new_map:
            deletes.append((cidr, action))          # 纯删除：1 次

    adds.sort(key=parse_cidr)
    deletes.sort(key=lambda ra: parse_cidr(ra[0]))
    changed.sort(key=lambda item: parse_cidr(item["cidr"]))
    return adds, deletes, changed


def solve_ingress(
    old_rules: list[tuple[str, Action]],
    stop_cidrs: list[str],
    *,
    slot_capacity: int,
    edit_budget: int,
) -> IngressSolution:
    """主入口：在两项预算内求一张合规新表；预算内没有则 feasible=False。"""
    norm_old: list[tuple[str, Action]] = []
    errors: list[str] = []
    if len(old_rules) > MAX_OLD_RULES:
        errors.append(f"原表最多 {MAX_OLD_RULES} 条 CIDR，收到 {len(old_rules)} 条")
    for raw, action in old_rules:
        try:
            if action not in (PERMIT, DENY):
                errors.append(f"规则 {raw!r} 的动作 {action!r} 非法，只允许 permit/deny")
                continue
            norm_old.append((normalize_cidr(raw), action))
        except ValueError as exc:
            errors.append(str(exc))

    norm_stops: list[str] = []
    for raw in stop_cidrs:
        try:
            norm_stops.append(normalize_cidr(raw))
        except ValueError as exc:
            errors.append(str(exc))

    if not isinstance(slot_capacity, int) or isinstance(slot_capacity, bool) or slot_capacity < 0:
        errors.append("表位上限 slot_capacity 必须是非负整数")
    if not isinstance(edit_budget, int) or isinstance(edit_budget, bool) or edit_budget < 0:
        errors.append("改表预算 edit_budget 必须是非负整数")
    if errors:
        raise IngressConfigError(errors)

    norm_stops = sorted(set(norm_stops), key=parse_cidr)

    # 第一遍：用宽松上限求完整前沿，拿理论最小值（用于无解归因）。
    root = build_trie(norm_old, norm_stops)
    node_count = sum(1 for _ in iter_nodes(root))
    hard_slots = max(node_count, slot_capacity)
    hard_edits = max(2 * len(norm_old) + len(norm_stops) + 2, edit_budget)
    full_frontier = solve_ingress_dp(root, max_slots=hard_slots, max_edits=hard_edits)

    min_slots = min((p.slots for p in full_frontier), default=None)
    min_edits = min((p.edits for p in full_frontier), default=None)

    # 第二遍：按真实预算裁剪求解（记忆化按上限独立，保证不混入超预算点）。
    if hard_slots == slot_capacity and hard_edits == edit_budget:
        frontier = full_frontier
    else:
        frontier = solve_ingress_dp(root, max_slots=slot_capacity, max_edits=edit_budget)

    if not frontier:
        return IngressSolution(
            feasible=False,
            new_rules=[],
            adds=[],
            deletes=[],
            changed=[],
            slots_used=0,
            slot_capacity=slot_capacity,
            edits_used=0,
            edit_budget=edit_budget,
            minimum_feasible_slots=min_slots,
            minimum_feasible_edits=min_edits,
            reason_zh=(
                "两项预算内不存在合规新表"
                f"（理论最小表位={min_slots}，理论最少改表={min_edits}；"
                f"给定表位上限={slot_capacity}，改表预算={edit_budget}）。"
                "整场演练继续使用原表，不做任何改表动作。"
            ),
        )

    # 优先改表最少，其次表位最少；排序确定性由 _prune 保证。
    chosen = min(frontier, key=lambda p: (p.edits, p.slots))
    rules: list[tuple[str, Action]] = []
    reconstruct(root, chosen, rules)
    new_rules = _sorted_rules(rules)
    adds, deletes, changed = diff_rules(norm_old, new_rules)

    return IngressSolution(
        feasible=True,
        new_rules=new_rules,
        adds=adds,
        deletes=deletes,
        changed=changed,
        slots_used=len(new_rules),
        slot_capacity=slot_capacity,
        edits_used=chosen.edits,
        edit_budget=edit_budget,
        minimum_feasible_slots=min_slots,
        minimum_feasible_edits=min_edits,
        reason_zh=(
            f"找到合规新表：{len(new_rules)} 条表位（上限 {slot_capacity}），"
            f"改表 {chosen.edits} 次（预算 {edit_budget}）；"
            "停供网段全部丢弃，其余地址与原表逐地址一致。"
        ),
    )


# ---------------------------------------------------------------------------
# 结构化等价核对（不枚举地址）+ 随机抽样复核 + LPM 查表
# ---------------------------------------------------------------------------


def verify_structure(
    old_rules: list[tuple[str, Action]],
    new_rules: list[tuple[str, Action]],
    stop_cidrs: list[str],
) -> dict[str, object]:
    """用 trie 区域划分做结构化核对：每个区域内目标动作与新表 LPM 必须一致。

    区域数只与前缀条数有关（线性），不枚举地址；区域内无任何边界前缀，
    故取区域首地址代表全区域做 LPM 即构成对整个区域的结构性证明。
    """
    norm_old = [(normalize_cidr(c), a) for c, a in old_rules]
    norm_new = [(normalize_cidr(c), a) for c, a in new_rules]
    stops = sorted({normalize_cidr(c) for c in stop_cidrs}, key=parse_cidr)
    stop_networks = [parse_cidr(c) for c in stops]

    # 仅用前缀形状建边界 trie：原表∪新表∪停供的全部前缀去重后插入，动作标记不依赖它。
    boundary = TrieNode(depth=0, network=0)
    boundary_prefixes = {c for c, _ in norm_old} | {c for c, _ in norm_new} | set(stops)
    for cidr in boundary_prefixes:
        network, length = parse_cidr(cidr)
        _insert_prefix(boundary, network, length)

    regions: list[dict[str, object]] = []
    ok = True

    def walk(node: TrieNode) -> None:
        nonlocal ok
        if not node.children:
            representative = node.network
            old_dec = lookup(norm_old, representative)
            in_stop = any(cidr_contains(n, l, representative) for n, l in stop_networks)
            target = DENY if in_stop else old_dec
            new_dec = lookup(norm_new, representative)
            match = new_dec == target
            ok = ok and match
            regions.append({
                "prefix": node.cidr,
                "address_count": 1 << (ADDR_BITS - node.depth),
                "inside_stop_cidr": in_stop,
                "old_table_action": old_dec,
                "target_action": target,
                "new_table_action": new_dec,
                "match": match,
            })
            return

        for bit in (0, 1):
            child = node.children.get(bit)
            if child is None:
                gap_network = _child_network(node, bit)
                old_dec = lookup(norm_old, gap_network)
                in_stop = any(cidr_contains(n, l, gap_network) for n, l in stop_networks)
                target = DENY if in_stop else old_dec
                new_dec = lookup(norm_new, gap_network)
                match = new_dec == target
                ok = ok and match
                regions.append({
                    "prefix": format_cidr(gap_network, node.depth + 1),
                    "address_count": 1 << (ADDR_BITS - node.depth - 1),
                    "inside_stop_cidr": in_stop,
                    "old_table_action": old_dec,
                    "target_action": target,
                    "new_table_action": new_dec,
                    "match": match,
                })
            else:
                walk(child)

    walk(boundary)
    return {
        "ok": ok,
        "region_count": len(regions),
        "total_addresses_covered": sum(int(r["address_count"]) for r in regions),
        "regions": regions,
    }


def sample_verify(
    old_rules: list[tuple[str, Action]],
    new_rules: list[tuple[str, Action]],
    stop_cidrs: list[str],
    *,
    samples: int = 2000,
    seed: int = 20261125,
) -> dict[str, object]:
    """随机抽样复核（辅助证据，结构化核对才是完备证明）：覆盖随机地址与边界地址。"""
    import random

    norm_old = [(normalize_cidr(c), a) for c, a in old_rules]
    norm_new = [(normalize_cidr(c), a) for c, a in new_rules]
    stops = sorted({normalize_cidr(c) for c in stop_cidrs}, key=parse_cidr)
    stop_networks = [parse_cidr(c) for c in stops]

    rng = random.Random(seed)
    probes: set[int] = set(rng.randrange(1 << ADDR_BITS) for _ in range(samples))
    # 每个前缀的网络地址、广播地址也纳入抽样
    for cidr, _ in [*norm_old, *norm_new, *[(c, DENY) for c in stops]]:
        network, length = parse_cidr(cidr)
        probes.add(network)
        if length < ADDR_BITS:
            probes.add(network + (1 << (ADDR_BITS - length)) - 1)

    mismatches: list[dict[str, object]] = []
    for addr in probes:
        in_stop = any(cidr_contains(n, l, addr) for n, l in stop_networks)
        target = DENY if in_stop else lookup(norm_old, addr)
        new_dec = lookup(norm_new, addr)
        if new_dec != target:
            mismatches.append({
                "address": format_ipv4(addr),
                "inside_stop_cidr": in_stop,
                "target_action": target,
                "new_table_action": new_dec,
            })

    return {
        "ok": not mismatches,
        "sampled_addresses": len(probes),
        "mismatch_count": len(mismatches),
        "mismatches": mismatches[:20],
        "seed": seed,
    }


def lookup(
    rules: list[tuple[str, Action]], address: str | int, *, default: Action = DENY
) -> Action:
    """对给定表做 LPM 查表；未命中返回 default（题面为 deny）。"""
    addr = parse_ipv4(address) if isinstance(address, str) else address
    best_len = -1
    decision: Action = default
    for raw, action in rules:
        network, length = parse_cidr(raw)
        if cidr_contains(network, length, addr) and length > best_len:
            best_len = length
            decision = action
    return decision
