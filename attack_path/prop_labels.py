"""研究点二边传播训练标签派生模块（问题 15，对应开题报告公式 2-19，原型）。

按开题报告式（2-16）与式（2-19），训练集合 D_prop 仅包含「上游节点处于攻击相关状态且传播标签已知」的
真实操作边。本模块将阶段一 VersionedDAG 上的每条逻辑边划分为五类：
- positive (label=1): 命中 PathGroundTruth 真实路径（主路径或辅助路径）的真实操作边；
- unknown_excluded (label=None): 未命中路径 GT、但属于子图 GT（含 must 与 possible 规则）的
  攻击旁支/侦察/并行恶意边，或与已确认攻击网络入口共享同一源 NetworkIn 节点的同连接附加包，
  剔除出负例集以防止假阴性噪声污染；
- confirmed_negative (label=0): 未命中路径 GT 与子图 GT、且上游版本节点处于攻击相关状态
  （含沿 state_carry 延续的同实体后续版本）的真实操作边；
- upstream_benign_excluded (label=None): 未命中路径 GT 与子图 GT、且上游版本节点不处于攻击相关状态
  （X_i=0）的背景操作边；按式（2-16）此时 P(Z_ij=1 | X_i=0) = 0 恒成立，不纳入 D_prop 负例集；
- state_carry_skipped (label=None): 内部状态延续边，不参与传播概率训练。
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Optional

from attack_path.dag import LogicEdge, VersionedDAG
from attack_path.loader import RawEvent, ScenarioEvents
from attack_path.path_gt import PathGroundTruth, PossibleRule
from attack_path.preprocess import canonicalize_file_key

BUCKET_POSITIVE = "positive"
BUCKET_CONFIRMED_NEGATIVE = "confirmed_negative"
BUCKET_UPSTREAM_BENIGN_EXCLUDED = "upstream_benign_excluded"
BUCKET_UNKNOWN_EXCLUDED = "unknown_excluded"
BUCKET_STATE_CARRY_SKIPPED = "state_carry_skipped"


@dataclass(frozen=True)
class EdgePropLabel:
    """单条 DAG 逻辑边的传播训练标签。"""

    edge_id: str
    bucket: str
    label: Optional[int]  # 1=positive, 0=confirmed_negative, None=excluded/skipped
    upstream_in_attack_state: bool = False
    matched_path_ids: tuple[str, ...] = ()
    matched_roles: tuple[str, ...] = ()
    matched_step_ids: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class ScenarioPropLabels:
    """单场景全量边传播标签汇总。"""

    scenario: str
    labels: dict[str, EdgePropLabel]
    positive_count: int
    primary_positive_count: int
    confirmed_negative_count: int
    upstream_benign_excluded_count: int
    unknown_excluded_count: int
    state_carry_skipped_count: int


def _norm_key(kind: str, key: str) -> str:
    if kind == "File":
        return canonicalize_file_key(key)
    return key


def _event_matches_possible_rule(ev: RawEvent, raw: ScenarioEvents, rule: PossibleRule) -> bool:
    if ev.rel_full != rule.rel_full:
        return False
    if rule.actions and ev.action not in rule.actions:
        return False
    if rule.start_ns_min is not None and int(ev.start_ns or 0) < rule.start_ns_min:
        return False
    if rule.start_ns_max is not None and int(ev.start_ns or 0) > rule.start_ns_max:
        return False
    src_norm = _norm_key(ev.src_kind, ev.src_key)
    dst_norm = _norm_key(ev.dst_kind, ev.dst_key)
    if rule.src_key_prefixes and not any(src_norm.startswith(p) or ev.src_key.startswith(p) for p in rule.src_key_prefixes):
        return False
    if rule.dst_key_prefixes and not any(dst_norm.startswith(p) or ev.dst_key.startswith(p) for p in rule.dst_key_prefixes):
        return False
    if rule.dst_key_suffixes and not any(dst_norm.endswith(s) or ev.dst_key.endswith(s) for s in rule.dst_key_suffixes):
        return False
    if rule.src_exepaths:
        sa = raw.entities.get(f"{ev.src_kind}:{ev.src_key}")
        sexe = str((sa.exe_path or sa.content) if sa else "")
        if sexe not in rule.src_exepaths:
            return False
    return True


def _match_subgraph_cond(kind_l: str, val: str, cond: dict[str, Any]) -> bool:
    if "all_of" in cond:
        return all(_match_subgraph_cond(kind_l, val, c) for c in cond["all_of"])
    if "any_of" in cond:
        return any(_match_subgraph_cond(kind_l, val, c) for c in cond["any_of"])
    if "none_of" in cond:
        return not any(_match_subgraph_cond(kind_l, val, c) for c in cond["none_of"])
    vtype = str(cond.get("vertex") or "").lower()
    if vtype and vtype != kind_l:
        return False
    mtype = str(cond.get("match") or "exact")
    if mtype == "exact":
        ok = val == str(cond.get("value") or "")
    elif mtype == "path_prefix":
        ok = val.startswith(str(cond.get("value") or ""))
    elif mtype == "path_suffix":
        ok = val.endswith(str(cond.get("value") or ""))
    elif mtype == "path_pattern":
        ok = bool(re.search(str(cond.get("value") or ""), val))
    elif mtype == "in":
        ok = val in set(str(x) for x in (cond.get("values") or ()))
    else:
        ok = False
    if ok and "none_of" in cond:
        if any(_match_subgraph_cond(kind_l, val, c) for c in cond["none_of"]):
            return False
    return ok


def _load_subgraph_gt_matcher(subgraph_gt_path: Optional[str | Path]) -> tuple[set[int], list[dict[str, Any]]]:
    if subgraph_gt_path is None or not Path(subgraph_gt_path).is_file():
        return set(), []
    sgt = json.loads(Path(subgraph_gt_path).read_text(encoding="utf-8"))
    must_eids: set[int] = set()
    rules: list[dict[str, Any]] = []
    for blk in sgt.get("attack_path") or ():
        for e in blk.get("edges") or ():
            parts = str(e.get("edge_key") or "").split(":")
            if len(parts) >= 2 and parts[1].isdigit():
                must_eids.add(int(parts[1]))
        for r in blk.get("rules") or ():
            rules.append(r)
    return must_eids, rules


def _event_matches_subgraph_rule(ev: RawEvent, raw: ScenarioEvents, rule: dict[str, Any]) -> bool:
    actions = set(str(x) for x in (rule.get("action") or ()))
    if actions and ev.action not in actions:
        return False
    sa = raw.entities.get(f"{ev.src_kind}:{ev.src_key}")
    da = raw.entities.get(f"{ev.dst_kind}:{ev.dst_key}")
    s_kind = ev.src_kind.lower()
    d_kind = ev.dst_kind.lower()
    s_val = str((sa.exe_path or sa.content) if (s_kind == "process" and sa) else _norm_key(ev.src_kind, ev.src_key))
    d_val = str((da.exe_path or da.content) if (d_kind == "process" and da) else _norm_key(ev.dst_kind, ev.dst_key))
    src_cond = rule.get("source")
    dst_cond = rule.get("target")
    if src_cond and not _match_subgraph_cond(s_kind, s_val, src_cond):
        return False
    if dst_cond and not _match_subgraph_cond(d_kind, d_val, dst_cond):
        return False
    return True


def _extract_numeric_eids(edge: LogicEdge) -> list[int]:
    if getattr(edge, "kernel_event_ids", None):
        return [int(x) for x in edge.kernel_event_ids]
    out: list[int] = []
    for raw_id in edge.raw_event_ids:
        if isinstance(raw_id, int):
            out.append(raw_id)
        else:
            s = str(raw_id)
            if s.isdigit():
                out.append(int(s))
            else:
                parts = s.split(":")
                if len(parts) >= 2 and parts[1].isdigit():
                    out.append(int(parts[1]))
    return out


def _node_kind(dag: VersionedDAG, node_id: str) -> str:
    node = dag.nodes.get(node_id)
    if node is not None:
        return node.kind
    return ""


def _compute_attack_tainted_nodes(
    dag: VersionedDAG,
    attack_edge_ids: set[str],
    positive_edge_ids: set[str],
) -> tuple[set[str], set[str]]:
    """计算处于攻击相关状态的实体版本节点集合与已涉攻网络入站节点集合。

    规则：
    1. 任意涉攻边（positive 或 subgraph_gt）的目标节点 dst_node_id 进入攻击相关状态；
    2. 涉攻边的源节点 src_node_id 若为 Process（如钓鱼终端/容器初始进程）则进入攻击相关状态；
       若为 File 且仅作为读取/执行源头（例如系统只读二进制 /usr/sbin/sshd、/usr/bin/cat），
       不因被攻击进程读取而标为攻击态（只有作为涉攻边写入/创建/重命名目标的文件才标为攻击态）；
    3. 涉攻边的源节点若为 NetworkIn，单独记录到 attack_net_in_nodes，
       同一攻击连接上的其余未标注收包边归入 unknown_excluded，不充当确认负例；
    4. 沿 state_carry 边将同一实体的攻击相关状态向后续版本传递。
    """
    tainted: set[str] = set()
    attack_net_in_nodes: set[str] = set()

    for eid_key in attack_edge_ids:
        edge = dag.edges[eid_key]
        tainted.add(edge.dst_node_id)
        src_kind = _node_kind(dag, edge.src_node_id)
        if src_kind == "NetworkIn" or edge.rel == "n2p":
            attack_net_in_nodes.add(edge.src_node_id)
        elif src_kind == "Process" or (not src_kind and edge.rel in ("p2p", "p2f", "p2n")):
            tainted.add(edge.src_node_id)
        elif eid_key in positive_edge_ids and src_kind != "File":
            tainted.add(edge.src_node_id)

    # 沿 state_carry 向同实体后续版本传递攻击状态
    q = deque(tainted)
    while q:
        nid = q.popleft()
        for out_eid in dag.out_edges.get(nid, ()):
            e = dag.edges[out_eid]
            if e.edge_kind == "state_carry" and e.dst_node_id not in tainted:
                tainted.add(e.dst_node_id)
                q.append(e.dst_node_id)

    # NetworkIn 节点沿 state_carry 传递（如有）
    qn = deque(attack_net_in_nodes)
    while qn:
        nid = qn.popleft()
        for out_eid in dag.out_edges.get(nid, ()):
            e = dag.edges[out_eid]
            if e.edge_kind == "state_carry" and e.dst_node_id not in attack_net_in_nodes:
                attack_net_in_nodes.add(e.dst_node_id)
                qn.append(e.dst_node_id)

    return tainted, attack_net_in_nodes


def derive_edge_prop_labels(
    dag: VersionedDAG,
    raw: ScenarioEvents,
    path_gt: PathGroundTruth,
    *,
    subgraph_gt_path: Optional[str | Path] = None,
) -> ScenarioPropLabels:
    """基于 PathGroundTruth 与可选子图 GT，为 VersionedDAG 的每条边派生传播训练标签。"""
    raw_by_eid: dict[int, list[RawEvent]] = {}
    for ev in raw.events:
        raw_by_eid.setdefault(int(ev.event_id), []).append(ev)

    # 预构建 Path GT 精确事件索引与 possible 规则列表
    exact_hits: dict[int, list[tuple[str, str, str]]] = {}
    possible_steps: list[tuple[str, str, str, PossibleRule]] = []
    for tp in path_gt.true_paths:
        for st in tp.steps:
            if st.match_mode == "exact":
                for eid in st.event_ids:
                    exact_hits.setdefault(int(eid), []).append((tp.path_id, tp.role, st.step_id))
            elif st.match_mode == "possible" and st.possible_rule is not None:
                possible_steps.append((tp.path_id, tp.role, st.step_id, st.possible_rule))
                for eid in st.possible_rule.matched_event_ids:
                    exact_hits.setdefault(int(eid), []).append((tp.path_id, tp.role, st.step_id))

    sgt_must_eids, sgt_rules = _load_subgraph_gt_matcher(subgraph_gt_path)

    # 第一遍：识别 state_carry、positive（命中路径 GT）与 subgraph_gt 旁支（unknown_excluded）
    prelim_labels: dict[str, EdgePropLabel] = {}
    positive_edge_ids: set[str] = set()
    attack_edge_ids: set[str] = set()
    remaining_op_edge_ids: list[str] = []

    for eid_key, edge in dag.edges.items():
        if edge.edge_kind != "op":
            prelim_labels[eid_key] = EdgePropLabel(
                edge_id=eid_key,
                bucket=BUCKET_STATE_CARRY_SKIPPED,
                label=None,
                upstream_in_attack_state=False,
                reason="state_carry_internal_edge",
            )
            continue

        num_eids = _extract_numeric_eids(edge)
        matched_paths: list[str] = []
        matched_roles: list[str] = []
        matched_steps: list[str] = []

        for ne in num_eids:
            for pid, role, sid in exact_hits.get(ne, ()):
                if pid not in matched_paths:
                    matched_paths.append(pid)
                if role not in matched_roles:
                    matched_roles.append(role)
                if f"{pid}.{sid}" not in matched_steps:
                    matched_steps.append(f"{pid}.{sid}")

        if not matched_paths and possible_steps:
            for ne in num_eids:
                for ev in raw_by_eid.get(ne, ()):
                    for pid, role, sid, rule in possible_steps:
                        if _event_matches_possible_rule(ev, raw, rule):
                            if pid not in matched_paths:
                                matched_paths.append(pid)
                            if role not in matched_roles:
                                matched_roles.append(role)
                            if f"{pid}.{sid}" not in matched_steps:
                                matched_steps.append(f"{pid}.{sid}")

        if matched_paths:
            prelim_labels[eid_key] = EdgePropLabel(
                edge_id=eid_key,
                bucket=BUCKET_POSITIVE,
                label=1,
                upstream_in_attack_state=True,
                matched_path_ids=tuple(matched_paths),
                matched_roles=tuple(matched_roles),
                matched_step_ids=tuple(matched_steps),
                reason="matched_path_gt",
            )
            positive_edge_ids.add(eid_key)
            attack_edge_ids.add(eid_key)
            continue

        in_subgraph_gt = any(ne in sgt_must_eids for ne in num_eids)
        if not in_subgraph_gt and sgt_rules:
            for ne in num_eids:
                for ev in raw_by_eid.get(ne, ()):
                    if any(_event_matches_subgraph_rule(ev, raw, r) for r in sgt_rules):
                        in_subgraph_gt = True
                        break
                if in_subgraph_gt:
                    break

        if in_subgraph_gt:
            prelim_labels[eid_key] = EdgePropLabel(
                edge_id=eid_key,
                bucket=BUCKET_UNKNOWN_EXCLUDED,
                label=None,
                upstream_in_attack_state=True,
                reason="in_subgraph_gt_non_path_branch",
            )
            attack_edge_ids.add(eid_key)
        else:
            remaining_op_edge_ids.append(eid_key)

    # 第二遍：计算处于攻击相关状态的上游版本节点，对剩余操作边做式（2-19）三向分流
    tainted_nodes, attack_net_in_nodes = _compute_attack_tainted_nodes(
        dag, attack_edge_ids, positive_edge_ids
    )

    for eid_key in remaining_op_edge_ids:
        edge = dag.edges[eid_key]
        if edge.src_node_id in attack_net_in_nodes:
            prelim_labels[eid_key] = EdgePropLabel(
                edge_id=eid_key,
                bucket=BUCKET_UNKNOWN_EXCLUDED,
                label=None,
                upstream_in_attack_state=True,
                reason="same_attacker_network_in_unlabeled_packet",
            )
        elif edge.src_node_id in tainted_nodes:
            prelim_labels[eid_key] = EdgePropLabel(
                edge_id=eid_key,
                bucket=BUCKET_CONFIRMED_NEGATIVE,
                label=0,
                upstream_in_attack_state=True,
                reason="upstream_attack_state_non_propagated",
            )
        else:
            prelim_labels[eid_key] = EdgePropLabel(
                edge_id=eid_key,
                bucket=BUCKET_UPSTREAM_BENIGN_EXCLUDED,
                label=None,
                upstream_in_attack_state=False,
                reason="upstream_not_in_attack_state",
            )

    pos_cnt = sum(1 for v in prelim_labels.values() if v.bucket == BUCKET_POSITIVE)
    prim_pos_cnt = sum(
        1 for v in prelim_labels.values()
        if v.bucket == BUCKET_POSITIVE and "primary" in v.matched_roles
    )
    neg_cnt = sum(1 for v in prelim_labels.values() if v.bucket == BUCKET_CONFIRMED_NEGATIVE)
    up_ben_cnt = sum(1 for v in prelim_labels.values() if v.bucket == BUCKET_UPSTREAM_BENIGN_EXCLUDED)
    unk_cnt = sum(1 for v in prelim_labels.values() if v.bucket == BUCKET_UNKNOWN_EXCLUDED)
    carry_cnt = sum(1 for v in prelim_labels.values() if v.bucket == BUCKET_STATE_CARRY_SKIPPED)

    return ScenarioPropLabels(
        scenario=path_gt.scenario,
        labels=prelim_labels,
        positive_count=pos_cnt,
        primary_positive_count=prim_pos_cnt,
        confirmed_negative_count=neg_cnt,
        upstream_benign_excluded_count=up_ben_cnt,
        unknown_excluded_count=unk_cnt,
        state_carry_skipped_count=carry_cnt,
    )
