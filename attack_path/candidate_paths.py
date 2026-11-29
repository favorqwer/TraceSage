"""研究点二第三阶段模块一：由全图静态贝叶斯网络后验驱动的候选攻击路径解码与事件级因果图构建。

核心机制（通用、无场景特化规则）：
1. 修正只读系统库判定：仅将 /usr/lib、/lib、/etc/ld.so、/usr/share 视为只读系统库，
   将 /usr/bin、/bin、/usr/sbin、/sbin 独立归类为 sys_bin_exec，取消对 f2p:exec 系统工具的误惩罚；
2. 第一层全图静态贝叶斯网络信念传播（当传入 params 时）：
   在 VersionedDAG 上固定硬证据 X_poi = 1，算出全图每条操作边的后验概率 P(X_e=1 | O, X_poi=1)
   和每条 state_carry 边的跨版本/跨时间衰减传播概率 q_carry(dv, dt)；
3. 贝叶斯后验驱动解码：
   - 多门槛最大后验对数几率收益 DP（自动串联完整多阶段高后验攻击链，抑制 2 跳短路径绕过）；
   - 高后验锚点双向最大收益拼接（捕捉复杂分叉汇合的数据流/控制流主链）；
   - 贝叶斯负对数代价局部偏离多样化 A*（按通用入口类别分层配额，捕捉并行微分支）；
4. 组装事件级因果有向无环图 G_a^E = (U, F)，精确记录每条因果边跨越的实体版本数 version_gap。
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import heapq
import math
from typing import Optional

from attack_path.dag import LogicEdge, VersionedDAG
from attack_path.eval_paths import CandidatePath
from attack_path.features import (
    DAGGraphContext,
    classify_entry_node,
    compute_bn_logit_reward,
    edge_file_role,
    has_positive_llm_verdict,
    is_pipe_ipc_key,
    is_readonly_sys_lib_key,
    is_sys_bin_key,
)


@dataclass(frozen=True)
class CandidateGenConfig:
    """候选路径解码预算与先验配置（通用默认值，无场景特化）。"""

    max_candidates: int = 360
    max_op_hops: int = 45
    # 按通用入口类别的分层名额
    quota_external_network: int = 100
    quota_process_root: int = 40
    quota_data_or_ipc: int = 35
    quota_sys_bin_exec: int = 20
    quota_readonly_sys: int = 5
    # 局部偏离多样化路径参数
    k_diverse_per_entry: int = 4
    max_paths_per_entry: int = 12
    diversity_edge_multiplier: float = 1.65
    max_pops_per_search: int = 240
    # 无拟合参数时的兜底通用先验代价
    state_carry_cost_a: float = 0.08
    state_carry_cost_b: float = 2.50
    confirmed_base_cost: float = 0.45
    unexcluded_base_cost: float = 1.20
    llm_verdict_bonus: float = 0.22
    rag_rule_bonus: float = 0.16
    dataflow_bonus: float = 0.08
    readonly_sys_file_penalty: float = 2.20
    min_op_cost: float = 0.02


@dataclass(frozen=True)
class ExtractedCandidatePath:
    """从 VersionedDAG 解码出的单条纯事件候选路径（已剥离 state_carry）。"""

    candidate_id: str
    prior_cost: float
    avg_op_cost: float
    evidence_density: float
    entry_node_id: str
    entry_category: str
    op_edge_ids: tuple[str, ...]
    kernel_event_ids: tuple[int, ...]
    poi_edge_id: str
    step_version_gaps: tuple[int, ...] = field(default_factory=tuple)

    def to_eval_candidate(self) -> CandidatePath:
        return CandidatePath(
            candidate_id=self.candidate_id,
            score=-self.avg_op_cost,
            raw_event_ids=self.kernel_event_ids,
            edge_ids=self.op_edge_ids,
            note=(
                f"entry={self.entry_category},hops={len(self.op_edge_ids)},"
                f"avg_cost={self.avg_op_cost:.3f},ev_dens={self.evidence_density:.2f}"
            ),
        )


@dataclass(frozen=True)
class EventCausalEdge:
    """事件级因果图中的事件间有向依赖边 e_{ij}（式 2-11），含跨越实体版本数 version_gap。"""

    edge_key: str
    src_op_id: str
    dst_op_id: str
    shared_entity_id: str
    shared_entity_kind: str
    delta_ns: int
    version_gap: int = 0


@dataclass(frozen=True)
class EventCausalGraph:
    """事件级因果有向无环图 G_a^E = (U, F)（式 2-11）。"""

    scenario: str
    poi_op_id: str
    event_nodes: tuple[str, ...]
    causal_edges: dict[str, EventCausalEdge]
    parents: dict[str, tuple[str, ...]]
    children: dict[str, tuple[str, ...]]
    is_acyclic: bool


@dataclass(frozen=True)
class CandidateGenResult:
    """模块一完整输出：候选路径集合与对应的事件级因果无环图。"""

    scenario: str
    poi_edge_id: str
    candidates: tuple[ExtractedCandidatePath, ...]
    event_graph: EventCausalGraph
    stats: dict[str, int | float] = field(default_factory=dict)


_classify_entry_node = classify_entry_node


def _entry_category_cost_bias(cat: str) -> float:
    if cat == "external_network":
        return 0.0
    if cat == "process_root":
        return 0.08
    if cat in ("data_file", "pipe_ipc"):
        return 0.18
    if cat == "sys_bin_exec":
        return 0.45
    if cat == "unix_sock":
        return 0.65
    if cat == "readonly_sys_file":
        return 2.20
    return 0.50


def select_terminal_poi_edge(dag: VersionedDAG, poi_event_id: Optional[int] = None) -> Optional[str]:
    """精确锚定告警终点操作边。"""
    if poi_event_id is not None:
        target = int(poi_event_id)
        exact_matches = [
            eid for eid, ed in dag.edges.items()
            if ed.edge_kind == "op" and target in ed.kernel_event_ids
        ]
        if exact_matches:
            exact_matches.sort(
                key=lambda eid: (
                    1 if dag.edges[eid].is_poi else 0,
                    dag.edges[eid].end_ns,
                    dag.edges[eid].start_ns,
                    eid,
                ),
                reverse=True,
            )
            return exact_matches[0]

    poi_ops = [eid for eid in dag.poi_edge_ids if eid in dag.edges and dag.edges[eid].edge_kind == "op"]
    if not poi_ops:
        return None
    poi_ops.sort(
        key=lambda eid: (
            dag.edges[eid].end_ns,
            dag.edges[eid].start_ns,
            max(dag.edges[eid].kernel_event_ids) if dag.edges[eid].kernel_event_ids else 0,
            eid,
        ),
        reverse=True,
    )
    return poi_ops[0]


def _op_edge_cost(dag: VersionedDAG, edge: LogicEdge, cfg: CandidateGenConfig) -> float:
    """无拟合参数时的通用先验代价。"""
    cost = cfg.confirmed_base_cost if edge.confirmed_count > 0 else cfg.unexcluded_base_cost
    if has_positive_llm_verdict(edge):
        cost -= cfg.llm_verdict_bonus
    if edge.rag_rules:
        cost -= cfg.rag_rule_bonus
    role = edge_file_role(dag, edge)
    if role == "readonly_sys":
        if edge.rel == "f2p":
            cost += cfg.readonly_sys_file_penalty
    elif role == "sys_bin":
        if edge.rel == "f2p" and edge.primary_action != "exec":
            cost += cfg.readonly_sys_file_penalty * 0.8
    elif role != "":
        cost -= cfg.dataflow_bonus
    return max(cfg.min_op_cost, cost)


def _backward_reachable_nodes(dag: VersionedDAG, target_node_id: str) -> set[str]:
    vis = {target_node_id}
    q = deque([target_node_id])
    while q:
        cur = q.popleft()
        for in_eid in dag.in_edges.get(cur, ()):
            u = dag.edges[in_eid].src_node_id
            if u not in vis:
                vis.add(u)
                q.append(u)
    return vis


def state_carry_path(dag: VersionedDAG, src_id: str, dst_id: str) -> Optional[tuple[str, ...]]:
    """Return the actual state edges connecting two versions of one entity."""
    if src_id == dst_id:
        return ()
    src, dst = dag.nodes[src_id], dag.nodes[dst_id]
    if src.entity_id != dst.entity_id or src.version >= dst.version:
        return None
    chain = []
    while src_id != dst_id:
        carry = next((dag.edges[eid] for eid in dag.out_edges.get(src_id, ())
                      if dag.edges[eid].edge_kind == "state_carry"), None)
        if carry is None:
            return None
        src_id = carry.dst_node_id
        version = dag.nodes[src_id].version
        if not src.version < version <= dst.version:
            return None
        src = dag.nodes[src_id]
        chain.append(carry.edge_id)
    return tuple(chain)


def _connect_candidate(dag: VersionedDAG, entry_id: str, edge_ids: tuple[str, ...]) -> Optional[tuple[str, ...]]:
    connected = []
    current = entry_id
    for eid in edge_ids:
        edge = dag.edges[eid]
        carry = state_carry_path(dag, current, edge.src_node_id)
        if carry is None:
            return None
        connected.extend(carry)
        connected.append(eid)
        current = edge.dst_node_id
    return tuple(connected)


def _reconstruct_op_sequence(
    dag: VersionedDAG,
    raw_edge_seq: tuple[str, ...],
    poi_edge_id: str,
) -> tuple[tuple[str, ...], tuple[int, ...], tuple[int, ...]]:
    """剥离 state_carry 还原纯事件序列，并精确记录相邻两操作边之间跨越的实体版本数。"""
    op_ids: list[str] = []
    keids: list[int] = []
    seen_keids: set[int] = set()
    step_gaps: list[int] = []
    carry_acc = 0

    for eid in raw_edge_seq:
        ed = dag.edges[eid]
        if ed.edge_kind == "op":
            if op_ids:
                step_gaps.append(carry_acc)
            carry_acc = 0
            op_ids.append(eid)
            for k in ed.kernel_event_ids:
                if k not in seen_keids:
                    seen_keids.add(k)
                    keids.append(int(k))
        else:
            sn = dag.nodes.get(ed.src_node_id)
            dn = dag.nodes.get(ed.dst_node_id)
            carry_acc += max(1, (dn.version - sn.version) if (sn and dn) else 1)

    poi_ed = dag.edges[poi_edge_id]
    if op_ids:
        step_gaps.append(carry_acc)
    op_ids.append(poi_edge_id)
    for k in poi_ed.kernel_event_ids:
        if k not in seen_keids:
            seen_keids.add(k)
            keids.append(int(k))
    return tuple(op_ids), tuple(keids), tuple(step_gaps)


def build_event_causal_graph(
    dag: VersionedDAG,
    poi_edge_id: str,
    candidates: tuple[ExtractedCandidatePath, ...],
) -> EventCausalGraph:
    """将候选路径集合覆盖的操作边与因果衔接组装为事件级有向无环图 G_a^E = (U, F)。"""
    node_set: set[str] = {poi_edge_id}
    causal_edges: dict[str, EventCausalEdge] = {}
    parents_map: dict[str, set[str]] = {}
    children_map: dict[str, set[str]] = {}

    for cand in candidates:
        ops = cand.op_edge_ids
        for op_id in ops:
            node_set.add(op_id)
        for i in range(len(ops) - 1):
            u_op = ops[i]
            v_op = ops[i + 1]
            if u_op == v_op:
                continue
            ekey = f"{u_op}->{v_op}"
            if ekey not in causal_edges:
                u_ed = dag.edges[u_op]
                v_ed = dag.edges[v_op]
                shared_node = dag.nodes.get(u_ed.dst_node_id)
                carry = state_carry_path(dag, u_ed.dst_node_id, v_ed.src_node_id)
                if carry is None:
                    raise ValueError(f"候选 {cand.candidate_id} 的相邻操作不连通：{u_op}, {v_op}")
                vgap = dag.nodes[v_ed.src_node_id].version - dag.nodes[u_ed.dst_node_id].version
                shared_eid = shared_node.entity_id if shared_node else u_ed.dst_node_id
                shared_kind = shared_node.kind if shared_node else ""
                delta_ns = max(0, int(v_ed.start_ns) - int(u_ed.start_ns))
                causal_edges[ekey] = EventCausalEdge(
                    edge_key=ekey,
                    src_op_id=u_op,
                    dst_op_id=v_op,
                    shared_entity_id=shared_eid,
                    shared_entity_kind=shared_kind,
                    delta_ns=delta_ns,
                    version_gap=vgap,
                )
            parents_map.setdefault(v_op, set()).add(u_op)
            children_map.setdefault(u_op, set()).add(v_op)

    indeg = {u: len(parents_map.get(u, ())) for u in node_set}
    ready = sorted(
        [u for u, d in indeg.items() if d == 0],
        key=lambda u: (dag.edges[u].start_ns, u),
    )
    q = deque(ready)
    topo: list[str] = []
    while q:
        u = q.popleft()
        topo.append(u)
        nxt_ready = []
        for v in children_map.get(u, ()):
            indeg[v] -= 1
            if indeg[v] == 0:
                nxt_ready.append(v)
        for v in sorted(nxt_ready, key=lambda x: (dag.edges[x].start_ns, x)):
            q.append(v)

    is_acyclic = len(topo) == len(node_set)
    if not is_acyclic:
        rem = sorted(node_set - set(topo), key=lambda u: (dag.edges[u].start_ns, u))
        topo.extend(rem)

    return EventCausalGraph(
        scenario=dag.scenario,
        poi_op_id=poi_edge_id,
        event_nodes=tuple(topo),
        causal_edges=causal_edges,
        parents={u: tuple(sorted(parents_map.get(u, ()))) for u in topo},
        children={u: tuple(sorted(children_map.get(u, ()))) for u in topo},
        is_acyclic=is_acyclic,
    )


def _backward_dp_with_next(
    dag: VersionedDAG,
    topo_sub: list[str],
    target_node: str,
    edge_weights: dict[str, float],
    max_op_hops: int,
    *,
    maximize: bool,
) -> tuple[dict[str, float], dict[str, int], dict[str, str]]:
    """通用逆向拓扑最优路径 DP（支持最小代价与最大后验收益两种模式）。"""
    best_val: dict[str, float] = {target_node: 0.0}
    best_hops: dict[str, int] = {target_node: 0}
    best_next: dict[str, str] = {}
    init_best = -math.inf if maximize else math.inf

    for u in reversed(topo_sub):
        if u == target_node:
            continue
        bv = init_best
        bh = 0
        be = ""
        for out_eid in dag.out_edges.get(u, ()):
            ed = dag.edges[out_eid]
            v = ed.dst_node_id
            if v not in best_val:
                continue
            ch = best_hops[v] + (1 if ed.edge_kind == "op" else 0)
            if ch >= max_op_hops:
                continue
            cand_v = edge_weights[out_eid] + best_val[v]
            if (cand_v > bv) if maximize else (cand_v < bv):
                bv = cand_v
                bh = ch
                be = out_eid
        if be:
            best_val[u] = bv
            best_hops[u] = bh
            best_next[u] = be
    return best_val, best_hops, best_next


def _forward_max_reward_dp_with_prev(
    dag: VersionedDAG,
    topo_sub: list[str],
    entry_set: set[str],
    edge_rewards: dict[str, float],
    max_op_hops: int,
) -> tuple[dict[str, float], dict[str, int], dict[str, str]]:
    """从所有候选入口运行正向最大后验收益 DP，用于高后验锚点双向拼接。"""
    best_rew: dict[str, float] = {}
    best_hops: dict[str, int] = {}
    best_prev: dict[str, str] = {}
    for ent in entry_set:
        cat = classify_entry_node(dag, ent)
        best_rew[ent] = -_entry_category_cost_bias(cat)
        best_hops[ent] = 0

    for u in topo_sub:
        if u in best_rew and not dag.in_edges.get(u):
            continue
        br = best_rew.get(u, -math.inf)
        bh = best_hops.get(u, 0)
        bp = best_prev.get(u, "")
        for in_eid in dag.in_edges.get(u, ()):
            ed = dag.edges[in_eid]
            p_node = ed.src_node_id
            if p_node not in best_rew:
                continue
            ch = best_hops[p_node] + (1 if ed.edge_kind == "op" else 0)
            if ch >= max_op_hops:
                continue
            rr = best_rew[p_node] + edge_rewards[in_eid]
            if rr > br:
                br = rr
                bh = ch
                bp = in_eid
        if math.isfinite(br):
            best_rew[u] = br
            best_hops[u] = bh
            if bp:
                best_prev[u] = bp
    return best_rew, best_hops, best_prev


def _trace_next_seq(dag: VersionedDAG, start_node: str, target_node: str, next_map: dict[str, str]) -> Optional[tuple[str, ...]]:
    seq: list[str] = []
    cur = start_node
    guard = 0
    while cur != target_node and cur in next_map and guard < 20000:
        eid = next_map[cur]
        seq.append(eid)
        cur = dag.edges[eid].dst_node_id
        guard += 1
    return tuple(seq) if cur == target_node else None


def _single_forward_astar(
    dag: VersionedDAG,
    start_node: str,
    target_node: str,
    base_costs: dict[str, float],
    penalized_edges: dict[str, float],
    h_lower_bound: dict[str, float],
    max_op_hops: int,
    max_pops: int,
) -> tuple[Optional[tuple[str, ...]], int]:
    if start_node not in h_lower_bound:
        return None, 0
    pq: list[tuple[float, float, int, str, tuple[str, ...]]] = [
        (h_lower_bound[start_node], 0.0, 0, start_node, ())
    ]
    best_g_at: dict[str, float] = {start_node: 0.0}
    pops = 0
    while pq and pops < max_pops:
        _, g, op_hops, cur, eseq = heapq.heappop(pq)
        pops += 1
        if cur == target_node:
            return eseq, pops
        if g > best_g_at.get(cur, math.inf) + 1e-9:
            continue
        for out_eid in dag.out_edges.get(cur, ()):
            ed = dag.edges[out_eid]
            nxt = ed.dst_node_id
            if nxt not in h_lower_bound:
                continue
            nh = op_hops + (1 if ed.edge_kind == "op" else 0)
            if nh >= max_op_hops:
                continue
            mult = penalized_edges.get(out_eid, 1.0)
            ng = g + base_costs[out_eid] * mult
            if ng + 1e-9 < best_g_at.get(nxt, math.inf):
                best_g_at[nxt] = ng
                heapq.heappush(pq, (ng + h_lower_bound[nxt], ng, nh, nxt, eseq + (out_eid,)))
    return None, pops


def _diverse_k_paths_from_entry(
    dag: VersionedDAG,
    start_node: str,
    target_node: str,
    base_costs: dict[str, float],
    h_lower_bound: dict[str, float],
    k_limit: int,
    penalty_mult: float,
    max_op_hops: int,
    max_pops: int,
) -> tuple[list[tuple[str, ...]], int]:
    """局部单边偏离 + 整体温和惩罚多样化 K 最优路径搜索。"""
    results: list[tuple[str, ...]] = []
    seen_ops: set[tuple[str, ...]] = set()
    penalized: dict[str, float] = {}
    total_pops = 0

    first_seq, pops = _single_forward_astar(
        dag, start_node, target_node, base_costs, {}, h_lower_bound, max_op_hops, max_pops
    )
    total_pops += pops
    if first_seq is None:
        return results, total_pops
    first_ops = tuple(e for e in first_seq if dag.edges[e].edge_kind == "op")
    seen_ops.add(first_ops)
    results.append(first_seq)
    if k_limit <= 1 or len(first_seq) <= 1:
        return results, total_pops

    mid_edges = sorted(first_seq[1:], key=lambda e: base_costs.get(e, 0.0), reverse=True)
    for target_e in mid_edges[: max(1, k_limit - 1)]:
        if len(results) >= k_limit:
            break
        local_pen = {target_e: penalty_mult * 2.5}
        seq, pops = _single_forward_astar(
            dag, start_node, target_node, base_costs, local_pen, h_lower_bound, max_op_hops, max_pops
        )
        total_pops += pops
        if seq is not None:
            ops = tuple(e for e in seq if dag.edges[e].edge_kind == "op")
            if ops not in seen_ops:
                seen_ops.add(ops)
                results.append(seq)

    for eid in first_seq[1:]:
        penalized[eid] = penalty_mult
    while len(results) < k_limit:
        seq, pops = _single_forward_astar(
            dag, start_node, target_node, base_costs, penalized, h_lower_bound, max_op_hops, max_pops
        )
        total_pops += pops
        if seq is None:
            break
        ops = tuple(e for e in seq if dag.edges[e].edge_kind == "op")
        if ops not in seen_ops:
            seen_ops.add(ops)
            results.append(seq)
        else:
            break
        for eid in seq[1:]:
            penalized[eid] = penalized.get(eid, 1.0) * penalty_mult
    return results, total_pops


def _rank_early_external_entries(
    dag: VersionedDAG,
    candidates_with_tie: list[tuple[str, float]],
    *,
    op_post_map: Optional[dict[str, float]] = None,
    min_first_post: float = 0.72,
) -> list[str]:
    """按首跳操作时间升序排序高置信外部入口（供分层选入口与 DP 早期入口保护共用）。"""
    ranked: list[tuple[int, float, float, str]] = []
    for ent, tie_score in candidates_with_tie:
        out_ops = [
            dag.edges[e]
            for e in dag.out_edges.get(ent, ())
            if dag.edges[e].edge_kind == "op" and (op_post_map is None or e in op_post_map)
        ]
        if not out_ops:
            continue
        if op_post_map is not None:
            best_first_p = max(op_post_map[e.edge_id] for e in out_ops)
            if best_first_p < min_first_post:
                continue
            second_key = -best_first_p
        else:
            second_key = 0.0
        first_ns = min(e.start_ns for e in out_ops)
        ranked.append((first_ns, second_key, tie_score, ent))
    ranked.sort()
    return [item[3] for item in ranked]


def _select_stratified_entries(
    dag: VersionedDAG,
    entry_set: set[str],
    cost_map: dict[str, float],
    hops_map: dict[str, int],
    poi_cost: float,
    cfg: CandidateGenConfig,
) -> list[tuple[str, str]]:
    """按通用入口类别分层挑选高后验入口，同时保护早期高置信外部入口。"""
    buckets: dict[str, list[tuple[float, float, str]]] = {
        "external_network": [],
        "process_root": [],
        "data_or_ipc": [],
        "sys_bin_exec": [],
        "readonly_sys_file": [],
    }
    for ent in entry_set:
        if ent not in cost_map:
            continue
        cat = classify_entry_node(dag, ent)
        tc = cost_map[ent] + poi_cost
        hp = hops_map[ent] + 1
        avg_c = tc / max(1, hp)
        bkey = cat if cat in buckets else "data_or_ipc"
        buckets[bkey].append((avg_c, tc, ent))

    for lst in buckets.values():
        lst.sort(key=lambda x: (x[0], x[1], x[2]))

    selected: list[tuple[str, str]] = []
    seen_sel: set[str] = set()

    ext_list = buckets["external_network"]
    half_ext = cfg.quota_external_network // 2
    for _, _, ent in ext_list[:half_ext]:
        if ent not in seen_sel:
            seen_sel.add(ent)
            selected.append((ent, "external_network"))

    # 另一半外网名额优先高后验区间内时间最早的外网入口（解决千级并发同端口请求截断）
    if ext_list:
        min_avg = ext_list[0][0]
        early_ents = _rank_early_external_entries(
            dag,
            [(ent, avg_c) for avg_c, _, ent in ext_list if avg_c <= min_avg + 0.55],
        )
        for ent in early_ents[: cfg.quota_external_network - half_ext]:
            if ent not in seen_sel:
                seen_sel.add(ent)
                selected.append((ent, "external_network"))
    for _, _, ent in ext_list:
        if len(selected) >= cfg.quota_external_network:
            break
        if ent not in seen_sel:
            seen_sel.add(ent)
            selected.append((ent, "external_network"))

    quotas = (
        ("process_root", cfg.quota_process_root),
        ("data_or_ipc", cfg.quota_data_or_ipc),
        ("sys_bin_exec", cfg.quota_sys_bin_exec),
        ("readonly_sys_file", cfg.quota_readonly_sys),
    )
    for bkey, q in quotas:
        added = 0
        for _, _, ent in buckets[bkey]:
            if added >= q:
                break
            if ent not in seen_sel:
                seen_sel.add(ent)
                selected.append((ent, classify_entry_node(dag, ent)))
                added += 1
    return selected


def _build_dag_cost_tables(
    dag: VersionedDAG,
    poi_edge_id: str,
    reach_nodes: set[str],
    cfg: CandidateGenConfig,
    bp_res: Optional[object],
) -> tuple[dict[str, float], dict[str, float], dict[str, float], dict[str, float], float]:
    """基于全图贝叶斯后验（或无参兜底代价）构建标准与数据流强化的边代价映射。"""
    edge_costs_a: dict[str, float] = {}
    edge_costs_df: dict[str, float] = {}
    op_post_map: dict[str, float] = {}
    carry_q_map: dict[str, float] = {}
    poi_edge = dag.edges[poi_edge_id]

    if bp_res is not None:
        poi_cost = -math.log(max(0.005, min(0.995, bp_res.op_posteriors.get(poi_edge_id, 0.99))))
    else:
        poi_cost = _op_edge_cost(dag, poi_edge, cfg)

    for eid, ed in dag.edges.items():
        if ed.src_node_id not in reach_nodes or ed.dst_node_id not in reach_nodes:
            continue
        if ed.edge_kind == "op":
            role = edge_file_role(dag, ed)
            if bp_res is not None:
                p_post = max(0.005, min(0.995, bp_res.op_posteriors.get(eid, 0.5)))
                op_post_map[eid] = p_post
                c = max(cfg.min_op_cost, -math.log(p_post))
                if ed.rel == "f2p" and role == "readonly_sys":
                    c += cfg.readonly_sys_file_penalty
            else:
                c = _op_edge_cost(dag, ed, cfg)
                op_post_map[eid] = math.exp(-min(5.0, c))
            edge_costs_a[eid] = c

            c_df = c
            if role in ("pipe_ipc", "data_file", "unix_sock"):
                c_df = max(cfg.min_op_cost, c * 0.45)
            edge_costs_df[eid] = c_df
        else:
            if bp_res is not None:
                qc = max(0.06, min(0.94, bp_res.carry_trans_probs.get(eid, 0.70)))
                carry_q_map[eid] = qc
                edge_costs_a[eid] = max(0.05, -math.log(qc))
                edge_costs_df[eid] = max(0.15, -math.log(qc) * 2.2)
            else:
                carry_q_map[eid] = 0.85
                edge_costs_a[eid] = cfg.state_carry_cost_a
                edge_costs_df[eid] = cfg.state_carry_cost_b
    return edge_costs_a, edge_costs_df, op_post_map, carry_q_map, poi_cost


def _build_bp_edge_rewards(
    dag: VersionedDAG,
    edge_ids: set[str] | dict[str, float],
    op_post_map: dict[str, float],
    carry_q_map: dict[str, float],
    ctx: Optional[DAGGraphContext],
    *,
    spec_idx: int,
    margin: float,
    step_pen: float,
    carry_mult: float,
) -> dict[str, float]:
    """基于统一贝叶斯对数几率收益公式构建单档全图 DP 边奖励表。"""
    edge_rew: dict[str, float] = {}
    pos_cap = 2.2 if step_pen > 0.0 else None
    for eid in edge_ids:
        ed = dag.edges[eid]
        if ed.edge_kind == "op":
            role = edge_file_role(dag, ed)
            if role == "pipe_ipc":
                df_boost = 1.15 if spec_idx >= 1 else 0.45
            elif role == "readonly_sys":
                df_boost = -2.60
            elif role == "data_file":
                df_boost = 0.55 if spec_idx >= 1 else 0.20
            else:
                df_boost = 0.0
            edge_rew[eid] = compute_bn_logit_reward(
                op_post_map[eid], margin=margin, step_pen=step_pen, df_boost=df_boost, pos_cap=pos_cap
            )
        else:
            qc = carry_q_map[eid]
            sn = dag.nodes.get(ed.src_node_id)
            tot_v = ctx.entity_versions.get(sn.entity_id, 1) if (ctx is not None and sn is not None) else 1
            base_carry_pen = 0.16 if tot_v > 25 else 0.02
            edge_rew[eid] = math.log(qc) * carry_mult - base_carry_pen
    return edge_rew


def _stitch_through_waypoint(
    dag: VersionedDAG,
    target_node: str,
    entry_set: set[str],
    wp_eid: str,
    fwd_prev: dict[str, str],
    bwd_next: dict[str, str],
) -> Optional[tuple[str, tuple[str, ...]]]:
    """沿正向与逆向 DP 指针将中间关键锚点边双向拼接为完整入口到 POI 前驱链。"""
    wp_ed = dag.edges[wp_eid]
    rev_prefix: list[str] = []
    cur = wp_ed.src_node_id
    guard = 0
    while cur not in entry_set and cur in fwd_prev and guard < 2000:
        peid = fwd_prev[cur]
        rev_prefix.append(peid)
        cur = dag.edges[peid].src_node_id
        guard += 1
    if cur not in entry_set:
        return None
    suffix: list[str] = []
    cur2 = wp_ed.dst_node_id
    guard = 0
    while cur2 != target_node and cur2 in bwd_next and guard < 2000:
        neid = bwd_next[cur2]
        suffix.append(neid)
        cur2 = dag.edges[neid].dst_node_id
        guard += 1
    if cur2 != target_node:
        return None
    return cur, tuple(reversed(rev_prefix)) + (wp_eid,) + tuple(suffix)


def _select_waypoint_edges(
    dag: VersionedDAG,
    entry_set: set[str],
    op_post_map: dict[str, float],
    poi_edge_id: str,
    anchor_fwd_prev: dict[str, str],
) -> list[str]:
    """选出全局高后验锚点、高后验管道流锚点与数据文件读写锚点。"""
    op_cands_wp = [
        (-op_post_map[eid], eid)
        for eid in op_post_map
        if eid != poi_edge_id
        and (dag.edges[eid].src_node_id in anchor_fwd_prev or dag.edges[eid].src_node_id in entry_set)
    ]
    op_cands_wp.sort()
    seen_wp_pairs: set[tuple[str, str]] = set()
    selected_wps: list[str] = []
    pipe_wps: list[str] = []
    file_wps: list[str] = []
    for _, eid in op_cands_wp:
        ed = dag.edges[eid]
        sn = dag.nodes.get(ed.src_node_id)
        dn = dag.nodes.get(ed.dst_node_id)
        pair = (sn.entity_id if sn else ed.src_node_id, dn.entity_id if dn else ed.dst_node_id)
        if pair in seen_wp_pairs:
            continue
        p_here = op_post_map[eid]
        role = edge_file_role(dag, ed)
        if len(selected_wps) < 65:
            seen_wp_pairs.add(pair)
            selected_wps.append(eid)
        elif role == "pipe_ipc" and p_here >= 0.45 and len(pipe_wps) < 15:
            seen_wp_pairs.add(pair)
            pipe_wps.append(eid)
        elif role == "data_file" and p_here >= 0.82 and len(file_wps) < 15:
            seen_wp_pairs.add(pair)
            file_wps.append(eid)
    return pipe_wps + file_wps + selected_wps


def _score_seed_bp_path(cand: ExtractedCandidatePath, op_post_map: dict[str, float]) -> float:
    """按全图贝叶斯后验快速评估种子路径质量，筛选待细化候选。"""
    ops_in = cand.op_edge_ids[:-1] if len(cand.op_edge_ids) > 1 else cand.op_edge_ids
    ps = [op_post_map.get(oid, 0.5) for oid in ops_in]
    if not ps:
        return -10.0
    ls = [math.log(max(0.005, min(0.995, p)) / (1.0 - max(0.005, min(0.995, p)))) for p in ps]
    pos_s = sum(max(0.0, lv - 0.45) for lv in ls)
    neg_s = sum(min(0.0, lv - 0.10) for lv in ls)
    return 2.0 * math.log1p(pos_s) + 0.6 * neg_s + 2.5 * (sum(ps) / len(ps)) - _entry_category_cost_bias(cand.entry_category)


def _exact_interval_max_bp_subpath(
    dag: VersionedDAG,
    topo_sub: list[str],
    reach_nodes: set[str],
    op_post_map: dict[str, float],
    ctx: Optional[DAGGraphContext],
    u_node: str,
    v_node: str,
    max_bfs_nodes: int = 500,
) -> Optional[tuple[str, ...]]:
    """在 u_node -> ... -> v_node 精确区间无环子图上运行拓扑最大后验收益 DP。"""
    fwd_vis: set[str] = {u_node}
    qf = deque([u_node])
    while qf and len(fwd_vis) < max_bfs_nodes:
        cn = qf.popleft()
        if cn == v_node:
            continue
        for oe in dag.out_edges.get(cn, ()):
            nxt = dag.edges[oe].dst_node_id
            if nxt in reach_nodes and nxt not in fwd_vis:
                fwd_vis.add(nxt)
                qf.append(nxt)
    if v_node not in fwd_vis:
        return None

    mid_nodes: set[str] = {v_node}
    qb = deque([v_node])
    while qb:
        cn = qb.popleft()
        if cn == u_node:
            continue
        for ie in dag.in_edges.get(cn, ()):
            prv = dag.edges[ie].src_node_id
            if prv in fwd_vis and prv not in mid_nodes:
                mid_nodes.add(prv)
                qb.append(prv)
    if u_node not in mid_nodes or len(mid_nodes) < 2:
        return None

    mid_topo = [n for n in topo_sub if n in mid_nodes]
    dp_any: dict[str, float] = {v_node: 0.0}
    nxt_any: dict[str, str] = {}
    dp_op: dict[str, float] = {}
    nxt_op: dict[str, str] = {}
    hops_op: dict[str, int] = {v_node: 0}

    for cn in reversed(mid_topo):
        if cn == v_node:
            continue
        ba = -math.inf
        ea = ""
        bo = -math.inf
        eo = ""
        ho = 0
        for oe in dag.out_edges.get(cn, ()):
            oed = dag.edges[oe]
            dn = oed.dst_node_id
            if dn not in mid_nodes:
                continue
            if oed.edge_kind == "op":
                pe = op_post_map.get(oe, 0.0)
                is_pipe = (edge_file_role(dag, oed) == "pipe_ipc")
                if pe < (0.45 if is_pipe else 0.72):
                    continue
                w_e = pe + (0.65 if is_pipe else 0.0) - 0.15
                if dn in dp_any and hops_op.get(dn, 0) < 5:
                    cand_o = w_e + dp_any[dn]
                    if cand_o > bo:
                        bo = cand_o
                        eo = oe
                        ho = hops_op.get(dn, 0) + 1
                    if cand_o > ba:
                        ba = cand_o
                        ea = oe
            else:
                sn_e = dag.nodes.get(oed.src_node_id)
                tv = ctx.entity_versions.get(sn_e.entity_id, 1) if (ctx is not None and sn_e is not None) else 1
                w_c = -0.005 if tv <= 25 else -0.08
                if dn in dp_any:
                    cand_a = w_c + dp_any[dn]
                    if cand_a > ba:
                        ba = cand_a
                        ea = oe
                if dn in dp_op:
                    cand_o2 = w_c + dp_op[dn]
                    if cand_o2 > bo:
                        bo = cand_o2
                        eo = oe
                        ho = hops_op.get(dn, 0)
        if ea:
            dp_any[cn] = ba
            nxt_any[cn] = ea
        if eo:
            dp_op[cn] = bo
            nxt_op[cn] = eo
            hops_op[cn] = ho

    if u_node not in nxt_op:
        return None
    res_seq: list[str] = []
    cur_n = u_node
    has_op = False
    guard = 0
    while cur_n != v_node and guard < 200:
        guard += 1
        if not has_op:
            eid = nxt_op.get(cur_n)
        else:
            eid = nxt_op.get(cur_n) if (cur_n in dp_op and dp_op[cur_n] >= dp_any.get(cur_n, -math.inf) - 1e-6) else nxt_any.get(cur_n)
        if not eid:
            return None
        res_seq.append(eid)
        if dag.edges[eid].edge_kind == "op":
            has_op = True
        cur_n = dag.edges[eid].dst_node_id
    return tuple(res_seq) if (cur_n == v_node and has_op) else None


def _shortest_bridge_edges(
    dag: VersionedDAG,
    reach_nodes: set[str],
    op_post_map: dict[str, float],
    src_n: str,
    dst_n: str,
    max_steps: int = 8,
) -> Optional[tuple[str, ...]]:
    """在可达子图内寻找 src_n -> dst_n 仅经过高后验操作边的最短桥接路径。"""
    if src_n == dst_n:
        return ()
    q_b = deque([(src_n, ())])
    vis_b = {src_n}
    while q_b:
        cn, seq = q_b.popleft()
        if len(seq) >= max_steps:
            continue
        for oe in dag.out_edges.get(cn, ()):
            oed = dag.edges[oe]
            nxt = oed.dst_node_id
            if nxt not in reach_nodes or nxt in vis_b:
                continue
            if oed.edge_kind == "op" and op_post_map.get(oe, 0.0) < 0.55:
                continue
            nseq = seq + (oe,)
            if nxt == dst_n:
                return nseq
            vis_b.add(nxt)
            q_b.append((nxt, nseq))
    return None


def _decode_bp_dp_and_waypoints(
    dag: VersionedDAG,
    topo_sub: list[str],
    target_node: str,
    poi_edge_id: str,
    entry_set: set[str],
    edge_costs_a: dict[str, float],
    op_post_map: dict[str, float],
    carry_q_map: dict[str, float],
    ctx: Optional[DAGGraphContext],
    cfg: CandidateGenConfig,
    pre_refine_cap: int,
    extracted: list[ExtractedCandidatePath],
    add_fn,
) -> tuple[list[tuple[dict[str, str], dict[str, str]]], list[str]]:
    """第一解码子阶段：4 档全图贝叶斯对数几率收益 DP + 早期外网入口保护 + 关键锚点双向拼接。"""
    reward_specs = (
        (1.40, 0.95, 1.35, 65),
        (0.75, 0.45, 2.00, 60),
        (0.10, 0.20, 2.40, 40),
        (0.55, 0.00, 1.35, 40),
    )
    dp_maps: list[tuple[dict[str, str], dict[str, str]]] = []

    for spec_idx, (margin, step_pen, carry_mult, quota_add) in enumerate(reward_specs):
        edge_rew = _build_bp_edge_rewards(
            dag, edge_costs_a, op_post_map, carry_q_map, ctx,
            spec_idx=spec_idx, margin=margin, step_pen=step_pen, carry_mult=carry_mult,
        )
        rew_bwd, _, next_bwd = _backward_dp_with_next(
            dag, topo_sub, target_node, edge_rew, cfg.max_op_hops, maximize=True
        )
        _, _, fwd_prev = _forward_max_reward_dp_with_prev(
            dag, topo_sub, entry_set, edge_rew, cfg.max_op_hops
        )
        dp_maps.append((fwd_prev, next_bwd))

        ent_rew_list = []
        for ent in entry_set:
            if ent not in rew_bwd:
                continue
            cat = classify_entry_node(dag, ent)
            ent_rew_list.append((rew_bwd[ent] - _entry_category_cost_bias(cat) * 1.5, ent, cat))
        ent_rew_list.sort(key=lambda x: (-x[0], x[1]))

        cap_here = min(pre_refine_cap, len(extracted) + quota_add)
        for _, ent, cat in ent_rew_list[:40]:
            if len(extracted) >= cap_here:
                break
            seq_r = _trace_next_seq(dag, ent, target_node, next_bwd)
            if seq_r is not None:
                add_fn(ent, cat, seq_r, hard_cap=cap_here)

        early_ext_ents = _rank_early_external_entries(
            dag,
            [(ent, -rv) for rv, ent, cat in ent_rew_list if cat == "external_network"],
            op_post_map=op_post_map,
            min_first_post=0.72,
        )
        for ent in early_ext_ents[:28]:
            if len(extracted) >= cap_here:
                break
            seq_r = _trace_next_seq(dag, ent, target_node, next_bwd)
            if seq_r is not None:
                add_fn(ent, "external_network", seq_r, hard_cap=cap_here)

    selected_wps = _select_waypoint_edges(dag, entry_set, op_post_map, poi_edge_id, dp_maps[1][0])
    wp_cap = min(pre_refine_cap, len(extracted) + 85)
    for wp_eid in selected_wps:
        if len(extracted) >= wp_cap:
            break
        for fp_map, bn_map in dp_maps:
            stitched = _stitch_through_waypoint(dag, target_node, entry_set, wp_eid, fp_map, bn_map)
            if stitched is not None:
                ent_id, seq = stitched
                add_fn(ent_id, classify_entry_node(dag, ent_id), seq, hard_cap=wp_cap)

    return dp_maps, selected_wps


def _expand_sibling_ext_entries(
    dag: VersionedDAG,
    seed_ops: tuple[str, ...],
    entry_set: set[str],
    op_post_map: dict[str, float],
    refine_cap: int,
    extracted: list[ExtractedCandidatePath],
    add_fn,
) -> int:
    """扩展外网种子路径首跳目标进程上的同时间窗高后验兄弟外网入边。"""
    first_dst = dag.edges[seed_ops[0]].dst_node_id
    second_ns = int(dag.edges[seed_ops[1]].start_ns)
    sib_nets: list[tuple[int, float, str]] = []
    for ie in dag.in_edges.get(first_dst, ()):
        if ie == seed_ops[0]:
            continue
        ied = dag.edges[ie]
        if ied.edge_kind == "op" and ied.rel == "n2p" and ied.src_node_id in entry_set:
            pe = op_post_map.get(ie, 0.0)
            if pe >= 0.80:
                sib_nets.append((max(0, second_ns - int(ied.start_ns)), -pe, ie))
    sib_nets.sort()
    added = 0
    for _, _, sib_ie in sib_nets[:4]:
        if len(extracted) >= refine_cap:
            break
        if add_fn(dag.edges[sib_ie].src_node_id, "external_network", (sib_ie,) + seed_ops[1:-1], hard_cap=refine_cap):
            added += 1
    return added


def _replace_early_file_reads(
    dag: VersionedDAG,
    seed_cand: ExtractedCandidatePath,
    op_post_map: dict[str, float],
    refine_cap: int,
    extracted: list[ExtractedCandidatePath],
    add_fn,
) -> int:
    """将管道或文件后续版本的读边替换为同一写入版本之后的更早高后验读边。"""
    s_ops = seed_cand.op_edge_ids
    added = 0
    for idx_r in range(1, len(s_ops) - 1):
        if len(extracted) >= refine_cap:
            break
        prev_op = dag.edges[s_ops[idx_r - 1]]
        cur_op = dag.edges[s_ops[idx_r]]
        nxt_op = dag.edges[s_ops[idx_r + 1]]
        if cur_op.rel != "f2p" or cur_op.primary_action not in ("read", "recv"):
            continue
        f_prev = dag.nodes.get(prev_op.dst_node_id)
        f_cur = dag.nodes.get(cur_op.src_node_id)
        cur_dst = dag.nodes.get(cur_op.dst_node_id)
        if (
            f_prev is None
            or f_cur is None
            or cur_dst is None
            or f_prev.kind != "File"
            or f_prev.entity_id != f_cur.entity_id
            or f_prev.version > f_cur.version
        ):
            continue
        dst_ent = cur_dst.entity_id
        min_p = 0.45 if is_pipe_ipc_key(f_prev.key) else 0.72
        out_cands = sorted(
            dag.out_edges.get(prev_op.dst_node_id, ()),
            key=lambda eid: (int(dag.edges[eid].start_ns), eid),
        )
        for oe in out_cands:
            oed = dag.edges[oe]
            if oed.edge_kind != "op" or oed.rel != "f2p" or oe == s_ops[idx_r]:
                continue
            dn_o = dag.nodes.get(oed.dst_node_id)
            nxt_src = dag.nodes.get(nxt_op.src_node_id)
            if dn_o is None or dn_o.entity_id != dst_ent or nxt_src is None or nxt_src.entity_id != dst_ent:
                continue
            if f_prev.version == f_cur.version and dn_o.version >= cur_dst.version:
                continue
            if dn_o.version <= nxt_src.version and op_post_map.get(oe, 0.0) >= min_p:
                if add_fn(seed_cand.entry_node_id, seed_cand.entry_category, s_ops[:idx_r] + (oe,) + s_ops[idx_r + 1 : -1], hard_cap=refine_cap):
                    added += 1
                    break
    return added


def _complete_ext_prefix(
    dag: VersionedDAG,
    seed_ops: tuple[str, ...],
    entry_set: set[str],
    fwd_maps: tuple[dict[str, str], ...],
    refine_cap: int,
    add_fn,
) -> int:
    """为非外网起点的种子路径向前追溯补全外网入口前驱链。"""
    start_vnode = dag.edges[seed_ops[0]].src_node_id
    for fp_map in fwd_maps:
        if start_vnode not in fp_map:
            continue
        rev_pre: list[str] = []
        cur_p = start_vnode
        guard_p = 0
        while cur_p not in entry_set and cur_p in fp_map and guard_p < 400:
            peid = fp_map[cur_p]
            rev_pre.append(peid)
            cur_p = dag.edges[peid].src_node_id
            guard_p += 1
        if cur_p in entry_set and classify_entry_node(dag, cur_p) == "external_network" and rev_pre:
            if add_fn(cur_p, "external_network", tuple(reversed(rev_pre)) + seed_ops[:-1], hard_cap=refine_cap):
                return 1
            break
    return 0


def _rewrite_exec_to_dataflow(
    dag: VersionedDAG,
    seed_cand: ExtractedCandidatePath,
    reach_nodes: set[str],
    op_post_map: dict[str, float],
    refine_cap: int,
    extracted: list[ExtractedCandidatePath],
    add_fn,
) -> int:
    """将配对的 p2p:exec 边展开为对应的负载文件 p2f:write -> f2p:exec 数据流闭环。"""
    s_ops = seed_cand.op_edge_ids
    added = 0
    for idx_e in range(len(s_ops) - 1):
        if len(extracted) >= refine_cap:
            break
        cur_op = dag.edges[s_ops[idx_e]]
        if cur_op.rel != "p2p" or cur_op.primary_action not in ("exec", "execve") or not cur_op.paired_kernel_event_ids:
            continue
        paired_set = set(cur_op.paired_kernel_event_ids)
        for sib_eid in dag.in_edges.get(cur_op.dst_node_id, ()):
            sib = dag.edges[sib_eid]
            if sib.edge_kind != "op" or sib.rel != "f2p" or sib.primary_action != "exec" or not (set(sib.kernel_event_ids) & paired_set):
                continue
            fnode = dag.nodes.get(sib.src_node_id)
            if fnode is None or fnode.kind != "File" or is_sys_bin_key(fnode.key) or is_readonly_sys_lib_key(fnode.key):
                continue
            w_edge = None
            f_cur = sib.src_node_id
            for _ in range(3):
                for fin in dag.in_edges.get(f_cur, ()):
                    fed = dag.edges[fin]
                    if fed.edge_kind == "op" and fed.rel == "p2f" and op_post_map.get(fin, 0.0) >= 0.72:
                        w_edge = fin
                        break
                if w_edge is not None:
                    break
                carries = [fin for fin in dag.in_edges.get(f_cur, ()) if dag.edges[fin].edge_kind != "op"]
                if not carries:
                    break
                f_cur = dag.edges[carries[0]].src_node_id
            if w_edge is None or idx_e <= 0:
                continue
            w_src = dag.edges[w_edge].src_node_id
            w_src_node = dag.nodes.get(w_src)
            matched_back = False
            for back_j in range(idx_e - 1, -1, -1):
                prev_dst = dag.edges[s_ops[back_j]].dst_node_id
                pn_prev = dag.nodes.get(prev_dst)
                if prev_dst == w_src or (pn_prev is not None and w_src_node is not None and pn_prev.entity_id == w_src_node.entity_id and pn_prev.version <= w_src_node.version):
                    if add_fn(seed_cand.entry_node_id, seed_cand.entry_category, s_ops[: back_j + 1] + (w_edge, sib_eid) + s_ops[idx_e + 1 : -1], hard_cap=refine_cap):
                        added += 1
                    matched_back = True
                    break
            if not matched_back:
                for back_j in range(idx_e - 1, max(-1, idx_e - 7), -1):
                    bridge = _shortest_bridge_edges(dag, reach_nodes, op_post_map, dag.edges[s_ops[back_j]].dst_node_id, w_src, max_steps=8)
                    if bridge is not None:
                        if add_fn(seed_cand.entry_node_id, seed_cand.entry_category, s_ops[: back_j + 1] + bridge + (w_edge, sib_eid) + s_ops[idx_e + 1 : -1], hard_cap=refine_cap):
                            added += 1
                        break
    return added


def _refine_seed_paths(
    dag: VersionedDAG,
    topo_sub: list[str],
    reach_nodes: set[str],
    entry_set: set[str],
    op_post_map: dict[str, float],
    ctx: Optional[DAGGraphContext],
    dp_maps: list[tuple[dict[str, str], dict[str, str]]],
    cfg: CandidateGenConfig,
    extracted: list[ExtractedCandidatePath],
    add_fn,
) -> None:
    """高后验种子路径确定性图细化：依次组合入口扩边、早读版本对齐、外网前驱回溯、执行转数据流与区间 DP 补全。"""
    fwd_maps = (dp_maps[3][0], dp_maps[1][0], dp_maps[0][0])
    refine_cap = min(cfg.max_candidates, len(extracted) + 55)
    for round_i in range(2):
        ranked_seeds = sorted(extracted, key=lambda c: _score_seed_bp_path(c, op_post_map), reverse=True)
        seed_slice = ranked_seeds[:45] if round_i == 0 else ranked_seeds[:25]
        added_this_round = 0
        for seed_idx, seed_cand in enumerate(seed_slice):
            if len(extracted) >= refine_cap:
                break
            s_ops = seed_cand.op_edge_ids
            if len(s_ops) < 2:
                continue
            if round_i == 0 and seed_idx < 30 and seed_cand.entry_category == "external_network":
                added_this_round += _expand_sibling_ext_entries(dag, s_ops, entry_set, op_post_map, refine_cap, extracted, add_fn)
            if round_i == 0 and seed_idx < 25:
                added_this_round += _replace_early_file_reads(dag, seed_cand, op_post_map, refine_cap, extracted, add_fn)
            if seed_cand.entry_category != "external_network":
                added_this_round += _complete_ext_prefix(dag, s_ops, entry_set, fwd_maps, refine_cap, add_fn)
            added_this_round += _rewrite_exec_to_dataflow(dag, seed_cand, reach_nodes, op_post_map, refine_cap, extracted, add_fn)
            for idx_k in range(len(s_ops) - 1):
                if len(extracted) >= refine_cap:
                    break
                u_node = dag.edges[s_ops[idx_k]].dst_node_id
                v_node = dag.edges[s_ops[idx_k + 1]].src_node_id
                if u_node != v_node:
                    sub_seq = _exact_interval_max_bp_subpath(dag, topo_sub, reach_nodes, op_post_map, ctx, u_node, v_node)
                    if sub_seq is not None and add_fn(seed_cand.entry_node_id, seed_cand.entry_category, s_ops[: idx_k + 1] + sub_seq + s_ops[idx_k + 1 : -1], hard_cap=refine_cap):
                        added_this_round += 1
        if added_this_round == 0:
            break


def generate_candidate_paths(
    dag: VersionedDAG,
    *,
    poi_event_id: Optional[int] = None,
    config: Optional[CandidateGenConfig] = None,
    params: Optional[object] = None,
) -> CandidateGenResult:
    """用全图静态贝叶斯网络后验驱动解码高覆盖候选路径并构建事件级因果无环图。"""
    cfg = config or CandidateGenConfig()
    poi_edge_id = select_terminal_poi_edge(dag, poi_event_id=poi_event_id)
    if poi_edge_id is None:
        empty_g = EventCausalGraph(dag.scenario, "", (), {}, {}, {}, True)
        return CandidateGenResult(dag.scenario, "", (), empty_g, {"reachable_nodes": 0, "candidates": 0})

    poi_edge = dag.edges[poi_edge_id]
    target_node = poi_edge.src_node_id
    reach_nodes = _backward_reachable_nodes(dag, target_node)
    topo_sub = [n for n in dag.topo_order if n in reach_nodes] or list(reach_nodes)
    entry_set = {n for n in dag.candidate_entry_ids if n in reach_nodes}

    bp_res = None
    ctx = None
    if params is not None:
        from attack_path.bn_inference import infer_full_dag_bn_posteriors
        ctx = DAGGraphContext(dag)
        bp_res = infer_full_dag_bn_posteriors(
            dag, poi_edge_id, params, ctx=ctx, reach_nodes=reach_nodes
        )

    edge_costs_a, edge_costs_df, op_post_map, carry_q_map, poi_cost = _build_dag_cost_tables(
        dag, poi_edge_id, reach_nodes, cfg, bp_res
    )

    extracted: list[ExtractedCandidatePath] = []
    seen_op_seqs: set[tuple[str, ...]] = set()
    per_entry_count: dict[str, int] = {}
    total_pops = 0

    def _try_add(ent_id: str, cat: str, raw_seq: tuple[str, ...], hard_cap: Optional[int] = None) -> bool:
        cap = cfg.max_candidates if hard_cap is None else min(cfg.max_candidates, hard_cap)
        if len(extracted) >= cap or per_entry_count.get(ent_id, 0) >= cfg.max_paths_per_entry:
            return False
        connected = _connect_candidate(dag, ent_id, (*raw_seq, poi_edge_id))
        if connected is None:
            return False
        op_ids, keids, step_gaps = _reconstruct_op_sequence(dag, connected[:-1], poi_edge_id)
        if not op_ids or len(op_ids) > cfg.max_op_hops or op_ids in seen_op_seqs:
            return False
        seen_op_seqs.add(op_ids)
        per_entry_count[ent_id] = per_entry_count.get(ent_id, 0) + 1
        total_c = sum(edge_costs_a[e] for e in connected[:-1]) + poi_cost
        ev_hits = sum(1 for oid in op_ids if has_positive_llm_verdict(dag.edges[oid]) or bool(dag.edges[oid].rag_rules))
        ev_dens = ev_hits / max(1, len(op_ids))
        avg_c = (total_c / max(1, len(op_ids))) + _entry_category_cost_bias(cat)
        extracted.append(
            ExtractedCandidatePath(
                candidate_id=f"cand_{len(extracted) + 1:03d}",
                prior_cost=round(total_c, 6),
                avg_op_cost=round(avg_c, 6),
                evidence_density=round(ev_dens, 6),
                entry_node_id=ent_id,
                entry_category=cat,
                op_edge_ids=op_ids,
                kernel_event_ids=keids,
                poi_edge_id=poi_edge_id,
                step_version_gaps=step_gaps,
            )
        )
        return True

    selected_wps: list[str] = []
    if bp_res is not None:
        pre_refine_cap = max(60, cfg.max_candidates - 55)
        dp_maps, selected_wps = _decode_bp_dp_and_waypoints(
            dag, topo_sub, target_node, poi_edge_id, entry_set,
            edge_costs_a, op_post_map, carry_q_map, ctx, cfg, pre_refine_cap, extracted, _try_add,
        )
        _refine_seed_paths(
            dag, topo_sub, reach_nodes, entry_set, op_post_map, ctx, dp_maps, cfg, extracted, _try_add,
        )

    # === 第二解码阶段：贝叶斯负对数代价 + 局部单边偏离多样化 A* ===
    cost_a, hops_a, _ = _backward_dp_with_next(dag, topo_sub, target_node, edge_costs_a, cfg.max_op_hops, maximize=False)
    cost_df, hops_df, _ = _backward_dp_with_next(dag, topo_sub, target_node, edge_costs_df, cfg.max_op_hops, maximize=False)
    entries_df = _select_stratified_entries(dag, entry_set, cost_df, hops_df, poi_cost, cfg)
    entries_a = _select_stratified_entries(dag, entry_set, cost_a, hops_a, poi_cost, cfg)

    for ent_list, e_costs, h_map, k_div in ((entries_df, edge_costs_df, cost_df, 3), (entries_a, edge_costs_a, cost_a, 2)):
        for ent, cat in ent_list:
            if len(extracted) >= cfg.max_candidates:
                break
            seqs, pops = _diverse_k_paths_from_entry(
                dag, ent, target_node, e_costs, h_map, k_div,
                cfg.diversity_edge_multiplier, cfg.max_op_hops, cfg.max_pops_per_search,
            )
            total_pops += pops
            for s in seqs:
                _try_add(ent, cat, s)

    extracted.sort(key=lambda c: (c.avg_op_cost, -c.evidence_density, c.prior_cost, c.op_edge_ids))
    final_cands = tuple(
        ExtractedCandidatePath(
            candidate_id=f"cand_{i:03d}",
            prior_cost=c.prior_cost,
            avg_op_cost=c.avg_op_cost,
            evidence_density=c.evidence_density,
            entry_node_id=c.entry_node_id,
            entry_category=c.entry_category,
            op_edge_ids=c.op_edge_ids,
            kernel_event_ids=c.kernel_event_ids,
            poi_edge_id=c.poi_edge_id,
            step_version_gaps=c.step_version_gaps,
        )
        for i, c in enumerate(extracted, start=1)
    )

    event_graph = build_event_causal_graph(dag, poi_edge_id, final_cands)
    stats = {
        "reachable_version_nodes": len(reach_nodes),
        "reachable_entries": len(entry_set),
        "candidates": len(final_cands),
        "waypoints_used": len(selected_wps),
        "forward_astar_pops": total_pops,
        "event_graph_nodes": len(event_graph.event_nodes),
        "event_graph_edges": len(event_graph.causal_edges),
        "event_graph_acyclic": int(event_graph.is_acyclic),
        "full_dag_bp_used": int(bp_res is not None),
    }
    return CandidateGenResult(
        scenario=dag.scenario,
        poi_edge_id=poi_edge_id,
        candidates=final_cands,
        event_graph=event_graph,
        stats=stats,
    )
