"""优化版实体版本有向无环图构建：
- 修复文件删除/截断断链（消费 file_reset_events）；
- 推广同分代多实体无新祖先因果等价折叠（压降场景 6/2 膨胀）；
- 分离 last_folded_ns 消除时间倒挂；
- 移除 folded_from_nodes 强制保留消除死端非 POI 节点；
- 合并键隔离 is_poi/report_status（不按大模型批次号 llm_bundle_id 拆分同节点平行边）并补齐第三阶段证据字段。
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import json
from typing import Any, Optional

from attack_path.loader import EntityAttr, RawEvent
from attack_path.preprocess import PreprocessedScenario

_REL_RANK: dict[str, int] = {
    "n2p": 0,
    "f2p": 1,
    "p2p": 2,
    "p2f": 3,
    "p2n": 4,
}

_COMPANION_FAMILY: dict[tuple[str, str], str] = {
    ("n2p", "accept"): "net_recv",
    ("n2p", "recv"): "net_recv",
    ("p2f", "create"): "file_write",
    ("p2f", "write"): "file_write",
    ("p2n", "connect"): "net_send",
    ("p2n", "send"): "net_send",
}

_FILE_RESET_ACTIONS = frozenset({"unlink", "truncate"})


@dataclass(frozen=True)
class DAGBuildConfig:
    """实体版本有向无环图构建配置。"""

    merge_parallel_edges: bool = True
    merge_companion_syscalls: bool = True
    fold_causal_equivalent_rounds: bool = True
    break_file_delete_carry: bool = True
    prune_after_breaks: bool = True
    verify_acyclic: bool = True


@dataclass(frozen=True)
class VersionNode:
    """实体状态版本节点。"""

    node_id: str
    entity_id: str
    kind: str
    key: str
    version: int
    first_ns: int
    last_ns: int
    is_poi_target: bool = False
    is_candidate_entry: bool = False
    entity_attr: Optional[EntityAttr] = None


@dataclass(frozen=True)
class LogicEdge:
    """压缩后的逻辑有向边（操作边 op 或同实体状态延续边 state_carry）。"""

    edge_id: str
    src_node_id: str
    dst_node_id: str
    edge_kind: str  # "op" | "state_carry"
    rel: str
    primary_action: str
    actions: tuple[str, ...]
    raw_event_ids: tuple[str, ...]
    kernel_event_ids: tuple[int, ...]
    paired_kernel_event_ids: tuple[int, ...]
    event_count: int
    start_ns: int
    end_ns: int
    last_folded_ns: int = 0
    is_poi: bool = False
    confirmed_count: int = 0
    unexcluded_count: int = 0
    verdicts: tuple[str, ...] = field(default_factory=tuple)
    bundle_triples: tuple[tuple[str, str, str], ...] = field(default_factory=tuple)
    decision_sources: tuple[str, ...] = field(default_factory=tuple)
    llm_verdicts: tuple[str, ...] = field(default_factory=tuple)
    llm_bundle_ids: tuple[str, ...] = field(default_factory=tuple)
    llm_bundle_levels: tuple[int, ...] = field(default_factory=tuple)
    llm_bundle_sizes: tuple[int, ...] = field(default_factory=tuple)
    rag_rules: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    syscalls: tuple[str, ...] = field(default_factory=tuple)
    effects: tuple[str, ...] = field(default_factory=tuple)
    total_bytes: int = 0


@dataclass(frozen=True)
class DAGStats:
    """实体版本图规模、压缩效果与校验统计。"""

    input_pruned_events: int
    retained_raw_events: int
    unique_entities_before_versioning: int
    version_nodes: int
    op_edges: int
    carry_edges: int
    total_edges: int
    poi_edges: int
    candidate_entries: int
    max_in_degree: int
    max_out_degree: int
    parallel_events_folded: int
    causal_rounds_folded: int
    companion_edges_merged: int
    paired_kernel_groups: int
    file_carry_breaks: int
    secondary_pruned_nodes: int
    secondary_pruned_edges: int
    is_acyclic: bool

    @property
    def event_compression_ratio(self) -> float:
        if self.input_pruned_events <= 0:
            return 0.0
        return 1.0 - (self.op_edges / self.input_pruned_events)


@dataclass(frozen=True)
class VersionedDAG:
    """第一阶段最终产出的实体版本有向无环图。"""

    scenario: str
    database: str
    nodes: dict[str, VersionNode]
    edges: dict[str, LogicEdge]
    in_edges: dict[str, tuple[str, ...]]
    out_edges: dict[str, tuple[str, ...]]
    poi_edge_ids: tuple[str, ...]
    poi_node_ids: tuple[str, ...]
    candidate_entry_ids: tuple[str, ...]
    topo_order: tuple[str, ...]
    stats: DAGStats


@dataclass(slots=True)
class _MutableNode:
    node_id: str
    entity_id: str
    kind: str
    key: str
    version: int
    epoch: int
    first_ns: int
    last_ns: int
    entity_attr: Optional[EntityAttr]
    reach_mask: int = 0
    input_gen: int = 0
    has_outgoing: bool = False


@dataclass(slots=True)
class _MutableEdge:
    edge_id: str
    src_node_id: str
    dst_node_id: str
    edge_kind: str
    rel: str
    primary_action: str
    actions: list[str]
    raw_event_ids: list[str]
    kernel_event_ids: list[int]
    start_ns: int
    end_ns: int
    last_folded_ns: int
    src_input_gen: int = 0
    dst_input_gen: int = 0
    is_poi: bool = False
    confirmed_count: int = 0
    unexcluded_count: int = 0
    verdicts: set[str] = field(default_factory=set)
    bundle_triples: set[tuple[str, str, str]] = field(default_factory=set)
    decision_sources: set[str] = field(default_factory=set)
    llm_verdicts: set[str] = field(default_factory=set)
    llm_bundle_ids: set[str] = field(default_factory=set)
    llm_bundle_levels: set[int] = field(default_factory=set)
    llm_bundle_sizes: set[int] = field(default_factory=set)
    rag_rules_map: dict[str, dict[str, Any]] = field(default_factory=dict)
    syscalls: set[str] = field(default_factory=set)
    effects: set[str] = field(default_factory=set)
    total_bytes: int = 0


def _event_sort_key(ev: RawEvent) -> tuple[int, int, int, str, str]:
    ts = ev.start_ns if ev.start_ns is not None else -1
    return (ts, ev.event_id, _REL_RANK.get(ev.rel, 9), ev.action, ev.id)


def _action_family(rel: str, action: str, *, merge_companion: bool) -> str:
    if merge_companion:
        fam = _COMPANION_FAMILY.get((rel, action))
        if fam is not None:
            return fam
    return action


def _kahn_topological_sort(
    node_ids: set[str],
    edges: dict[str, LogicEdge],
) -> tuple[str, ...]:
    in_deg: dict[str, int] = {nid: 0 for nid in node_ids}
    adj: dict[str, list[str]] = defaultdict(list)
    for edge in edges.values():
        adj[edge.src_node_id].append(edge.dst_node_id)
        in_deg[edge.dst_node_id] += 1

    ready = deque(sorted(nid for nid, deg in in_deg.items() if deg == 0))
    order: list[str] = []
    while ready:
        nid = ready.popleft()
        order.append(nid)
        for nxt in adj.get(nid, ()):
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                ready.append(nxt)

    if len(order) != len(node_ids):
        remaining = sorted(nid for nid, deg in in_deg.items() if deg > 0)
        raise RuntimeError(
            f"版本图拓扑校验失败：存在有向环（未消解节点数={len(remaining)}，示例={remaining[:5]}）"
        )
    return tuple(order)


def build_versioned_dag(
    preprocessed: PreprocessedScenario,
    *,
    config: Optional[DAGBuildConfig] = None,
) -> VersionedDAG:
    cfg = config or DAGBuildConfig()
    poi_set = set(preprocessed.poi_events)
    if not preprocessed.events:
        raise ValueError(f"场景 {preprocessed.scenario} 预处理后事件为空，无法构建有向无环图")

    reset_ids = {ev.id for ev in preprocessed.file_reset_events}
    all_events = sorted((*preprocessed.events, *preprocessed.file_reset_events), key=_event_sort_key)

    eid_counts = Counter(ev.event_id for ev in preprocessed.events)
    paired_eids = {eid for eid, cnt in eid_counts.items() if cnt > 1}

    nodes: dict[str, _MutableNode] = {}
    edges: dict[str, _MutableEdge] = {}
    edge_lookup: dict[tuple[Any, ...], _MutableEdge] = {}
    epoch_edge_history: dict[tuple[Any, ...], _MutableEdge] = {}

    entity_bits: dict[str, int] = {}
    cur_version: dict[str, int] = {}
    cur_epoch: dict[str, int] = {}
    file_reset_pending: dict[str, bool] = {}

    file_carry_breaks = 0
    causal_rounds_folded = 0
    edge_seq = 0

    def entity_bit(eid: str) -> int:
        bit = entity_bits.get(eid)
        if bit is None:
            bit = 1 << len(entity_bits)
            entity_bits[eid] = bit
        return bit

    def get_or_create_current(eid: str, kind: str, key: str, ts: int) -> _MutableNode:
        ver = cur_version.get(eid)
        if ver is None:
            ver = 0
            cur_version[eid] = ver
            cur_epoch[eid] = 0
            nid = f"{eid}@v{ver}"
            node = _MutableNode(
                node_id=nid,
                entity_id=eid,
                kind=kind,
                key=key,
                version=ver,
                epoch=0,
                first_ns=ts,
                last_ns=ts,
                entity_attr=preprocessed.entities.get(eid),
                reach_mask=entity_bit(eid),
            )
            nodes[nid] = node
            return node
        node = nodes[f"{eid}@v{ver}"]
        if ts < node.first_ns:
            node.first_ns = ts
        if ts > node.last_ns:
            node.last_ns = ts
        return node

    def advance_version(
        eid: str,
        kind: str,
        key: str,
        ts: int,
        *,
        connect_carry: bool,
    ) -> _MutableNode:
        nonlocal edge_seq
        old_ver = cur_version[eid]
        old_nid = f"{eid}@v{old_ver}"
        old_node = nodes[old_nid]
        new_ver = old_ver + 1
        cur_version[eid] = new_ver
        if connect_carry:
            new_epoch = cur_epoch[eid]
            init_mask = old_node.reach_mask | entity_bit(eid)
            init_input_gen = old_node.input_gen
        else:
            new_epoch = cur_epoch[eid] + 1
            cur_epoch[eid] = new_epoch
            init_mask = entity_bit(eid)
            init_input_gen = 0
        new_nid = f"{eid}@v{new_ver}"
        new_node = _MutableNode(
            node_id=new_nid,
            entity_id=eid,
            kind=kind,
            key=key,
            version=new_ver,
            epoch=new_epoch,
            first_ns=ts,
            last_ns=ts,
            entity_attr=old_node.entity_attr,
            reach_mask=init_mask,
            input_gen=init_input_gen,
        )
        nodes[new_nid] = new_node
        if connect_carry:
            carry_id = f"carry:{edge_seq}"
            edge_seq += 1
            edges[carry_id] = _MutableEdge(
                edge_id=carry_id,
                src_node_id=old_nid,
                dst_node_id=new_nid,
                edge_kind="state_carry",
                rel="carry",
                primary_action="state_carry",
                actions=["state_carry"],
                raw_event_ids=[],
                kernel_event_ids=[],
                start_ns=old_node.last_ns,
                end_ns=ts,
                last_folded_ns=ts,
            )
        return new_node

    def append_event_to_edge(
        target: _MutableEdge,
        ev: RawEvent,
        ts: int,
        end_ts: int,
        is_poi: bool,
        *,
        update_time_window: bool,
    ) -> None:
        target.raw_event_ids.append(ev.id)
        target.kernel_event_ids.append(ev.event_id)
        if ev.action not in target.actions:
            target.actions.append(ev.action)
        if update_time_window:
            if ts < target.start_ns:
                target.start_ns = ts
            if end_ts > target.end_ns:
                target.end_ns = end_ts
        if end_ts > target.last_folded_ns:
            target.last_folded_ns = end_ts
        if is_poi:
            target.is_poi = True
        if ev.report_status == "confirmed":
            target.confirmed_count += 1
        else:
            target.unexcluded_count += 1
        if ev.verdict:
            target.verdicts.add(ev.verdict)
        if any(ev.bundle_triple):
            target.bundle_triples.add(ev.bundle_triple)
        if ev.decision_source:
            target.decision_sources.add(ev.decision_source)
        if ev.llm_verdict:
            target.llm_verdicts.add(ev.llm_verdict)
        if ev.llm_bundle_id:
            target.llm_bundle_ids.add(ev.llm_bundle_id)
        if ev.llm_bundle_level is not None:
            target.llm_bundle_levels.add(ev.llm_bundle_level)
        if ev.llm_bundle_size is not None:
            target.llm_bundle_sizes.add(ev.llm_bundle_size)
        if ev.syscall:
            target.syscalls.add(ev.syscall)
        if ev.effect:
            target.effects.add(ev.effect)
        target.total_bytes += ev.bytes
        if ev.rag_rules:
            for r in ev.rag_rules:
                rkey = str(r.get("rule_id") or r.get("id") or json.dumps(r, sort_keys=True))
                if rkey not in target.rag_rules_map:
                    target.rag_rules_map[rkey] = r

    for ev in all_events:
        # 截断立即清空旧版本。删除保留现有句柄的状态，等后续目标写入时分代。
        if ev.id in reset_ids:
            if cfg.break_file_delete_carry and ev.dst_kind == "File" and ev.dst_entity_id in cur_version:
                if ev.action == "truncate":
                    assert ev.start_ns is not None
                    advance_version(ev.dst_entity_id, ev.dst_kind, ev.dst_key, ev.start_ns, connect_carry=False)
                    file_reset_pending[ev.dst_entity_id] = False
                    file_carry_breaks += 1
                else:
                    file_reset_pending[ev.dst_entity_id] = True
            continue

        ts = ev.start_ns if ev.start_ns is not None else 0
        end_ts = ev.end_ns if ev.end_ns is not None else ts
        src_eid = ev.src_entity_id
        dst_eid = ev.dst_entity_id
        is_poi = ev.id in poi_set
        fam = _action_family(ev.rel, ev.action, merge_companion=cfg.merge_companion_syscalls)

        src_node = get_or_create_current(src_eid, ev.src_kind, ev.src_key, ts)

        dst_exists = dst_eid in cur_version
        force_file_reset = False
        if dst_exists and ev.dst_kind == "File" and cfg.break_file_delete_carry:
            if file_reset_pending.get(dst_eid, False) or ev.action == "truncate":
                force_file_reset = True

        # 同分代多实体无新祖先因果等价折叠（禁止折叠 POI，禁止跨文件重置，隔离 report_status 与 llm_bundle_id）
        folded_edge: Optional[_MutableEdge] = None
        if (
            cfg.fold_causal_equivalent_rounds
            and cfg.merge_parallel_edges
            and dst_exists
            and not force_file_reset
            and not is_poi
            and src_eid != dst_eid
        ):
            cur_dst_node = nodes[f"{dst_eid}@v{cur_version[dst_eid]}"]
            hist_key = (
                src_eid,
                dst_eid,
                ev.rel,
                fam,
                src_node.epoch,
                cur_dst_node.epoch,
                ev.report_status,
                ev.llm_bundle_id,
            )
            prev_edge = epoch_edge_history.get(hist_key)
            if prev_edge is not None and (src_node.reach_mask & ~cur_dst_node.reach_mask) == 0:
                same_unfrozen = (
                    prev_edge.src_node_id == src_node.node_id
                    and prev_edge.dst_node_id == cur_dst_node.node_id
                    and not cur_dst_node.has_outgoing
                )
                no_new_inputs = (
                    src_node.input_gen == prev_edge.src_input_gen
                    and cur_dst_node.input_gen == prev_edge.dst_input_gen
                )
                if same_unfrozen or no_new_inputs:
                    folded_edge = prev_edge

        if folded_edge is not None:
            cur_dst_node = nodes[f"{dst_eid}@v{cur_version[dst_eid]}"]
            same_endpoints_unfrozen = (
                folded_edge.src_node_id == src_node.node_id
                and folded_edge.dst_node_id == cur_dst_node.node_id
                and not cur_dst_node.has_outgoing
            )
            append_event_to_edge(
                folded_edge,
                ev,
                ts,
                end_ts,
                is_poi,
                update_time_window=same_endpoints_unfrozen,
            )
            causal_rounds_folded += 1
            if ev.dst_kind == "File" and ev.action == "unlink" and cfg.break_file_delete_carry:
                file_reset_pending[dst_eid] = True
            continue

        # 正常建边与按需最小版本分裂
        src_node.has_outgoing = True

        if not dst_exists:
            dst_node = get_or_create_current(dst_eid, ev.dst_kind, ev.dst_key, ts)
        else:
            cur_dst = nodes[f"{dst_eid}@v{cur_version[dst_eid]}"]
            need_split = cur_dst.has_outgoing
            connect_carry = True

            if force_file_reset:
                need_split = True
                connect_carry = False
                file_carry_breaks += 1
                file_reset_pending[dst_eid] = False

            if src_node.node_id == cur_dst.node_id:
                need_split = True

            if need_split:
                dst_node = advance_version(dst_eid, ev.dst_kind, ev.dst_key, ts, connect_carry=connect_carry)
            else:
                dst_node = cur_dst
                if ts < dst_node.first_ns:
                    dst_node.first_ns = ts
                if end_ts > dst_node.last_ns:
                    dst_node.last_ns = end_ts

        if (src_node.reach_mask & ~dst_node.reach_mask) != 0:
            dst_node.input_gen += 1
        dst_node.reach_mask |= src_node.reach_mask

        if ev.dst_kind == "File" and ev.action == "unlink" and cfg.break_file_delete_carry:
            file_reset_pending[dst_eid] = True

        merge_key: tuple[Any, ...] = (
            (src_node.node_id, dst_node.node_id, ev.rel, fam, is_poi, ev.report_status)
            if cfg.merge_parallel_edges
            else (src_node.node_id, dst_node.node_id, ev.rel, ev.id)
        )

        existing = edge_lookup.get(merge_key)
        if existing is None:
            eid_str = f"op:{edge_seq}"
            edge_seq += 1
            rag_map = {}
            for r in ev.rag_rules:
                rkey = str(r.get("rule_id") or r.get("id") or json.dumps(r, sort_keys=True))
                if rkey not in rag_map:
                    rag_map[rkey] = r
            me = _MutableEdge(
                edge_id=eid_str,
                src_node_id=src_node.node_id,
                dst_node_id=dst_node.node_id,
                edge_kind="op",
                rel=ev.rel,
                primary_action=fam if cfg.merge_companion_syscalls else ev.action,
                actions=[ev.action],
                raw_event_ids=[ev.id],
                kernel_event_ids=[ev.event_id],
                start_ns=ts,
                end_ns=end_ts,
                last_folded_ns=end_ts,
                src_input_gen=src_node.input_gen,
                dst_input_gen=dst_node.input_gen,
                is_poi=is_poi,
                confirmed_count=1 if ev.report_status == "confirmed" else 0,
                unexcluded_count=0 if ev.report_status == "confirmed" else 1,
                verdicts={ev.verdict} if ev.verdict else set(),
                bundle_triples={ev.bundle_triple} if any(ev.bundle_triple) else set(),
                decision_sources={ev.decision_source} if ev.decision_source else set(),
                llm_verdicts={ev.llm_verdict} if ev.llm_verdict else set(),
                llm_bundle_ids={ev.llm_bundle_id} if ev.llm_bundle_id else set(),
                llm_bundle_levels={ev.llm_bundle_level} if ev.llm_bundle_level is not None else set(),
                llm_bundle_sizes={ev.llm_bundle_size} if ev.llm_bundle_size is not None else set(),
                rag_rules_map=rag_map,
                syscalls={ev.syscall} if ev.syscall else set(),
                effects={ev.effect} if ev.effect else set(),
                total_bytes=ev.bytes,
            )
            edges[eid_str] = me
            edge_lookup[merge_key] = me
            if cfg.fold_causal_equivalent_rounds and cfg.merge_parallel_edges and not is_poi and src_eid != dst_eid:
                hist_key = (
                    src_eid,
                    dst_eid,
                    ev.rel,
                    fam,
                    src_node.epoch,
                    dst_node.epoch,
                    ev.report_status,
                    ev.llm_bundle_id,
                )
                epoch_edge_history[hist_key] = me
        else:
            append_event_to_edge(existing, ev, ts, end_ts, is_poi, update_time_window=True)

    # 二次反向修剪：只保留实际能沿有向边到达 poi 的节点与边，消除死端非 POI 节点
    total_nodes_before = len(nodes)
    total_edges_before = len(edges)
    if cfg.prune_after_breaks:
        in_map: dict[str, list[str]] = defaultdict(list)
        for edge_id, me in edges.items():
            in_map[me.dst_node_id].append(edge_id)

        poi_edge_list = [eid for eid, me in edges.items() if me.is_poi]
        if not poi_edge_list:
            raise RuntimeError(f"场景 {preprocessed.scenario} 建图后缺失 poi 边")

        keep_edges: set[str] = set(poi_edge_list)
        keep_nodes: set[str] = set()
        queue: deque[str] = deque()
        for peid in poi_edge_list:
            me = edges[peid]
            keep_nodes.add(me.dst_node_id)
            if me.src_node_id not in keep_nodes:
                keep_nodes.add(me.src_node_id)
                queue.append(me.src_node_id)

        while queue:
            nid = queue.popleft()
            for in_eid in in_map.get(nid, ()):
                keep_edges.add(in_eid)
                src_nid = edges[in_eid].src_node_id
                if src_nid not in keep_nodes:
                    keep_nodes.add(src_nid)
                    queue.append(src_nid)

        nodes = {nid: mn for nid, mn in nodes.items() if nid in keep_nodes}
        edges = {eid: me for eid, me in edges.items() if eid in keep_edges}

    secondary_pruned_nodes = total_nodes_before - len(nodes)
    secondary_pruned_edges = total_edges_before - len(edges)

    in_adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    out_adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    frozen_edges: dict[str, LogicEdge] = {}
    poi_edge_ids: list[str] = []
    poi_node_set: set[str] = set()

    retained_raw_ids: set[str] = set()
    companion_edges_merged = 0
    op_edges_count = 0
    carry_edges_count = 0

    for eid, me in edges.items():
        in_adj[me.dst_node_id].append(eid)
        out_adj[me.src_node_id].append(eid)
        paired_in_edge = tuple(sorted({kid for kid in me.kernel_event_ids if kid in paired_eids}))
        if me.edge_kind == "op":
            op_edges_count += 1
            retained_raw_ids.update(me.raw_event_ids)
            if len(me.actions) > 1:
                companion_edges_merged += 1
        else:
            carry_edges_count += 1
        if me.is_poi:
            poi_edge_ids.append(eid)
            poi_node_set.add(me.dst_node_id)
        frozen_edges[eid] = LogicEdge(
            edge_id=me.edge_id,
            src_node_id=me.src_node_id,
            dst_node_id=me.dst_node_id,
            edge_kind=me.edge_kind,
            rel=me.rel,
            primary_action=me.primary_action,
            actions=tuple(me.actions),
            raw_event_ids=tuple(me.raw_event_ids),
            kernel_event_ids=tuple(me.kernel_event_ids),
            paired_kernel_event_ids=paired_in_edge,
            event_count=len(me.raw_event_ids),
            start_ns=me.start_ns,
            end_ns=me.end_ns,
            last_folded_ns=me.last_folded_ns,
            is_poi=me.is_poi,
            confirmed_count=me.confirmed_count,
            unexcluded_count=me.unexcluded_count,
            verdicts=tuple(sorted(me.verdicts)),
            bundle_triples=tuple(sorted(me.bundle_triples)),
            decision_sources=tuple(sorted(me.decision_sources)),
            llm_verdicts=tuple(sorted(me.llm_verdicts)),
            llm_bundle_ids=tuple(sorted(me.llm_bundle_ids)),
            llm_bundle_levels=tuple(sorted(me.llm_bundle_levels)),
            llm_bundle_sizes=tuple(sorted(me.llm_bundle_sizes)),
            rag_rules=tuple(me.rag_rules_map.values()),
            syscalls=tuple(sorted(me.syscalls)),
            effects=tuple(sorted(me.effects)),
            total_bytes=me.total_bytes,
        )

    missing_pois = sorted(poi_set - retained_raw_ids)
    if missing_pois:
        raise RuntimeError(f"场景 {preprocessed.scenario} 建图后告警终点丢失：{missing_pois[:5]}")

    candidate_entries = sorted(nid for nid in nodes if len(in_adj[nid]) == 0)
    candidate_entry_set = set(candidate_entries)

    frozen_nodes: dict[str, VersionNode] = {}
    for nid, mn in nodes.items():
        frozen_nodes[nid] = VersionNode(
            node_id=mn.node_id,
            entity_id=mn.entity_id,
            kind=mn.kind,
            key=mn.key,
            version=mn.version,
            first_ns=mn.first_ns,
            last_ns=mn.last_ns,
            is_poi_target=nid in poi_node_set,
            is_candidate_entry=nid in candidate_entry_set,
            entity_attr=mn.entity_attr,
        )

    topo_order: tuple[str, ...] = ()
    is_acyclic = True
    if cfg.verify_acyclic:
        topo_order = _kahn_topological_sort(set(frozen_nodes.keys()), frozen_edges)

    max_in = max((len(v) for v in in_adj.values()), default=0)
    max_out = max((len(v) for v in out_adj.values()), default=0)
    unique_entities = len({ev.src_entity_id for ev in preprocessed.events} | {ev.dst_entity_id for ev in preprocessed.events})
    retained_raw_count = len(retained_raw_ids)
    parallel_folded = max(0, retained_raw_count - op_edges_count)

    stats = DAGStats(
        input_pruned_events=len(preprocessed.events),
        retained_raw_events=retained_raw_count,
        unique_entities_before_versioning=unique_entities,
        version_nodes=len(frozen_nodes),
        op_edges=op_edges_count,
        carry_edges=carry_edges_count,
        total_edges=len(frozen_edges),
        poi_edges=len(poi_edge_ids),
        candidate_entries=len(candidate_entries),
        max_in_degree=max_in,
        max_out_degree=max_out,
        parallel_events_folded=parallel_folded,
        causal_rounds_folded=causal_rounds_folded,
        companion_edges_merged=companion_edges_merged,
        paired_kernel_groups=len(paired_eids),
        file_carry_breaks=file_carry_breaks,
        secondary_pruned_nodes=secondary_pruned_nodes,
        secondary_pruned_edges=secondary_pruned_edges,
        is_acyclic=is_acyclic,
    )

    return VersionedDAG(
        scenario=preprocessed.scenario,
        database=preprocessed.database,
        nodes=frozen_nodes,
        edges=frozen_edges,
        in_edges={k: tuple(v) for k, v in in_adj.items()},
        out_edges={k: tuple(v) for k, v in out_adj.items()},
        poi_edge_ids=tuple(sorted(poi_edge_ids)),
        poi_node_ids=tuple(sorted(poi_node_set)),
        candidate_entry_ids=tuple(candidate_entries),
        topo_order=topo_order,
        stats=stats,
    )
