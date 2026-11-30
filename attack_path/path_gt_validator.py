"""路径级标准答案 6 项自动质量门禁校验器（问题 14）。

直接零数据库校验：
1. 格式与完整性检查；
2. 引用 event_id 在 output/parser-v2/<scenario>.tsg 中 100% 存在且关系/动作/端点一致；
3. 相邻步骤实体因果衔接（同实体或共享实例，且处理同 event_id 成对双边）；
4. 时间严格递增无环（含同纳秒 event_id 与 f2p < p2f 优先级）；
5. 可达路径末步命中场景 poi；
6. possible 规则纯度与子图 GT 一致性核查。
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Optional, Protocol

from attack_path.preprocess import canonicalize_file_key
from attack_path.path_gt import (
    SUPPORTED_PATH_GT_VERSION,
    VALID_GRANULARITIES,
    VALID_MATCH_MODES,
    VALID_PATH_ROLES,
    PathGroundTruth,
    PathStep,
)

_REL_RANK = {
    "NetworkToProcess": 0,
    "FileToProcess": 1,
    "ProcessToProcess": 2,
    "ProcessToFile": 3,
    "ProcessToNetwork": 4,
}


@dataclass(frozen=True)
class EdgeRecord:
    """校验器所需的最小边属性视图（可由 TSGReader 或内存测试夹具提供）。"""

    event_id: int
    rel_full: str
    action: str
    src_kind: str
    src_key: str
    dst_kind: str
    dst_key: str
    start_ns: int
    end_ns: int
    src_exepath: str = ""
    dst_exepath: str = ""


class EventIndex(Protocol):
    def find_by_event_id(self, event_id: int) -> list[EdgeRecord]: ...


class TSGEventIndex:
    """基于单文件 .tsg（TSGReader）的只读事件索引实现。"""

    def __init__(self, tsg_path: str | Path) -> None:
        from parser.tsg_format import TSGReader

        self._reader = TSGReader(str(tsg_path))
        self._prop_cache: dict[int, dict[str, Any]] = {}

    def _props(self, vid: int) -> dict[str, Any]:
        p = self._prop_cache.get(vid)
        if p is None:
            p = self._reader.vertex_props(vid)
            self._prop_cache[vid] = p
        return p

    def find_by_event_id(self, event_id: int) -> list[EdgeRecord]:
        out: list[EdgeRecord] = []
        for e in self._reader.find_edges_by_event_id(event_id):
            sp = self._props(e.src_vid)
            dp = self._props(e.dst_vid)
            out.append(
                EdgeRecord(
                    event_id=int(e.event_id),
                    rel_full=str(e.rel_full),
                    action=str(e.action),
                    src_kind=str(e.src_kind),
                    src_key=str(e.src_key),
                    dst_kind=str(e.dst_kind),
                    dst_key=str(e.dst_key),
                    start_ns=int(e.start_ns or 0),
                    end_ns=int(e.end_ns or e.start_ns or 0),
                    src_exepath=str(sp.get("exepath") or sp.get("content") or ""),
                    dst_exepath=str(dp.get("exepath") or dp.get("content") or ""),
                )
            )
        return out

    def close(self) -> None:
        self._reader.close()


class EventsV2Index:
    """基于研究点一基线 events_v2（ScenarioEvents）的快速内存事件索引。"""

    def __init__(self, raw_scenario: Any) -> None:
        self._by_eid: dict[int, list[EdgeRecord]] = {}
        for e in raw_scenario.events:
            sa = raw_scenario.entities.get(f"{e.src_kind}:{e.src_key}")
            da = raw_scenario.entities.get(f"{e.dst_kind}:{e.dst_key}")
            rec = EdgeRecord(
                event_id=int(e.event_id),
                rel_full=str(e.rel_full),
                action=str(e.action),
                src_kind=str(e.src_kind),
                src_key=str(e.src_key),
                dst_kind=str(e.dst_kind),
                dst_key=str(e.dst_key),
                start_ns=int(e.start_ns or 0),
                end_ns=int(e.end_ns or e.start_ns or 0),
                src_exepath=str((sa.exe_path or sa.content) if sa else ""),
                dst_exepath=str((da.exe_path or da.content) if da else ""),
            )
            self._by_eid.setdefault(rec.event_id, []).append(rec)

    def find_by_event_id(self, event_id: int) -> list[EdgeRecord]:
        return self._by_eid.get(int(event_id), [])


@dataclass
class ValidationReport:
    scenario: str
    passed: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _norm_key(kind: str, key: str) -> str:
    if kind == "File":
        return canonicalize_file_key(key)
    return key


def _step_edges(step: PathStep, index: EventIndex, errors: list[str], prefix: str) -> list[EdgeRecord]:
    eids = step.event_ids if step.match_mode == "exact" else (
        step.possible_rule.matched_event_ids if step.possible_rule else ()
    )
    if not eids:
        errors.append(f"{prefix}: 步骤未提供任何 event_id")
        return []

    resolved: list[EdgeRecord] = []
    for eid in eids:
        cands = index.find_by_event_id(eid)
        if not cands:
            errors.append(f"{prefix}: event_id={eid} 在图索引中不存在")
            continue
        matched = cands
        if step.match_mode == "exact":
            if step.rel_full:
                matched = [c for c in matched if c.rel_full == step.rel_full]
            if step.actions:
                matched = [c for c in matched if c.action in step.actions]
            if step.src_key:
                matched = [c for c in matched if _norm_key(c.src_kind, c.src_key) == _norm_key(c.src_kind, step.src_key)]
            if step.dst_key:
                matched = [c for c in matched if _norm_key(c.dst_kind, c.dst_key) == _norm_key(c.dst_kind, step.dst_key)]
            if not matched:
                errors.append(
                    f"{prefix}: event_id={eid} 在图索引中存在，但与声明的 (rel={step.rel_full}, actions={step.actions}, "
                    f"src={step.src_key}, dst={step.dst_key}) 不一致"
                )
                continue
        else:
            rule = step.possible_rule
            assert rule is not None
            matched = [c for c in matched if c.rel_full == rule.rel_full and (not rule.actions or c.action in rule.actions)]
            if rule.src_key_prefixes:
                matched = [c for c in matched if any(c.src_key.startswith(p) for p in rule.src_key_prefixes)]
            if rule.src_exepaths:
                matched = [c for c in matched if c.src_exepath in rule.src_exepaths]
            if rule.dst_key_prefixes:
                matched = [c for c in matched if any(_norm_key(c.dst_kind, c.dst_key).startswith(p) for p in rule.dst_key_prefixes)]
            if rule.dst_key_suffixes:
                matched = [c for c in matched if any(c.dst_key.endswith(s) for s in rule.dst_key_suffixes)]
            if rule.start_ns_min is not None:
                matched = [c for c in matched if c.start_ns >= rule.start_ns_min]
            if rule.start_ns_max is not None:
                matched = [c for c in matched if c.start_ns <= rule.start_ns_max]
            if not matched:
                errors.append(f"{prefix}: possible 规则下 event_id={eid} 不满足规则过滤条件")
                continue
        resolved.extend(matched)
    return resolved


def _entities_connect(prev_edges: list[EdgeRecord], next_edges: list[EdgeRecord], granularity: str) -> bool:
    for pe in prev_edges:
        p_dst_norm = (pe.dst_kind, _norm_key(pe.dst_kind, pe.dst_key))
        for ne in next_edges:
            n_src_norm = (ne.src_kind, _norm_key(ne.src_kind, ne.src_key))
            if p_dst_norm == n_src_norm:
                return True
            if granularity == "program" and pe.dst_kind == "Process" and ne.src_kind == "Process":
                if pe.dst_exepath and pe.dst_exepath == ne.src_exepath:
                    return True
    return False


def _time_valid(prev_edges: list[EdgeRecord], next_edges: list[EdgeRecord]) -> bool:
    for pe in prev_edges:
        for ne in next_edges:
            if pe.start_ns < ne.start_ns:
                return True
            if pe.start_ns == ne.start_ns:
                if pe.event_id < ne.event_id:
                    return True
                if pe.event_id == ne.event_id:
                    if _REL_RANK.get(pe.rel_full, 9) < _REL_RANK.get(ne.rel_full, 9):
                        return True
                    if pe.rel_full == "ProcessToProcess" and ne.rel_full == "ProcessToProcess" and pe.action == "clone" and ne.action == "exec":
                        return True
    return False


def validate_path_gt(
    gt: PathGroundTruth,
    index: EventIndex,
    *,
    subgraph_gt_path: Optional[str | Path] = None,
) -> ValidationReport:
    errors: list[str] = []
    warnings: list[str] = []

    # 门禁 1：格式与完整性
    if gt.format_version != SUPPORTED_PATH_GT_VERSION:
        errors.append(f"format_version 不受支持：{gt.format_version}（期望 {SUPPORTED_PATH_GT_VERSION}）")
    if not gt.scenario:
        errors.append("缺少 scenario 场景名")
    if not gt.true_paths and not gt.physical_breaks:
        errors.append("true_paths 为空且未记录 physical_breaks 断链说明")

    # 门禁 2（POI 存在性）
    poi_cands = [
        c for c in index.find_by_event_id(gt.poi.event_id)
        if c.rel_full == gt.poi.rel_full and c.action == gt.poi.action
    ]
    if not poi_cands:
        errors.append(f"POI event_id={gt.poi.event_id} ({gt.poi.rel_full}:{gt.poi.action}) 在图索引中不存在")

    subgraph_eids: set[int] = set()
    if subgraph_gt_path is not None and Path(subgraph_gt_path).is_file():
        sgt = json.loads(Path(subgraph_gt_path).read_text(encoding="utf-8"))
        for blk in sgt.get("attack_path") or ():
            for e in blk.get("edges") or ():
                parts = str(e.get("edge_key") or "").split(":")
                if len(parts) >= 2 and parts[1].isdigit():
                    subgraph_eids.add(int(parts[1]))

    seen_path_ids: set[str] = set()
    for p in gt.true_paths:
        if p.path_id in seen_path_ids:
            errors.append(f"存在重复 path_id：{p.path_id}")
        seen_path_ids.add(p.path_id)
        if p.role not in VALID_PATH_ROLES:
            errors.append(f"[{p.path_id}] 非法路径角色：{p.role}")
        if not p.steps:
            errors.append(f"[{p.path_id}] steps 为空")
            continue

        step_edge_lists: list[tuple[PathStep, list[EdgeRecord]]] = []
        seen_step_ids: set[str] = set()
        for step in p.steps:
            pfx = f"[{p.path_id}.{step.step_id}]"
            if step.step_id in seen_step_ids:
                errors.append(f"{pfx}: 存在重复 step_id")
            seen_step_ids.add(step.step_id)
            if step.match_mode not in VALID_MATCH_MODES:
                errors.append(f"{pfx}: 非法 match_mode={step.match_mode}")
            if step.entity_granularity not in VALID_GRANULARITIES:
                errors.append(f"{pfx}: 非法 entity_granularity={step.entity_granularity}")
            if step.match_mode == "possible" and step.possible_rule is None:
                errors.append(f"{pfx}: match_mode=possible 时必须提供 possible_rule")

            resolved = _step_edges(step, index, errors, pfx)
            step_edge_lists.append((step, resolved))

            # 门禁 6：与子图 GT 对照提示（非 bridge 的 exact 步骤若全不在子图 GT 中给出告警提示人工复核）
            if subgraph_eids and step.match_mode == "exact" and not step.is_bridge:
                if step.event_ids and not (set(step.event_ids) & subgraph_eids):
                    warnings.append(f"{pfx}: exact 事件 {step.event_ids} 未出现在子图 GT 必选边中（若为必要桥接请标 is_bridge=True）")

        # 入口事件核查
        first_step, _ = step_edge_lists[0]
        first_eids = set(first_step.event_ids) if first_step.match_mode == "exact" else (
            set(first_step.possible_rule.matched_event_ids) if first_step.possible_rule else set()
        )
        if p.entry_event_id not in first_eids:
            errors.append(f"[{p.path_id}] entry_event_id={p.entry_event_id} 未包含在首步 {first_step.step_id} 中")

        # 门禁 5：终点对齐检查
        if p.reachable_in_phase1_dag:
            last_step, _ = step_edge_lists[-1]
            last_eids = set(last_step.event_ids) if last_step.match_mode == "exact" else (
                set(last_step.possible_rule.matched_event_ids) if last_step.possible_rule else set()
            )
            if gt.poi.event_id not in last_eids:
                errors.append(f"[{p.path_id}] 可达路径末步 {last_step.step_id} 未包含场景 POI event_id={gt.poi.event_id}")

        # 门禁 3 & 4：相邻步骤实体因果衔接与时间严格递增
        for idx in range(len(step_edge_lists) - 1):
            s_cur, e_cur = step_edge_lists[idx]
            s_nxt, e_nxt = step_edge_lists[idx + 1]
            if not e_cur or not e_nxt:
                continue
            gran = "program" if (s_cur.entity_granularity == "program" or s_nxt.entity_granularity == "program") else "instance"
            if not _entities_connect(e_cur, e_nxt, gran):
                errors.append(
                    f"[{p.path_id}] {s_cur.step_id} -> {s_nxt.step_id} 实体因果断开："
                    f"上步目标={(e_cur[0].dst_kind, e_cur[0].dst_key)} != 下步源={(e_nxt[0].src_kind, e_nxt[0].src_key)}"
                )
            if not _time_valid(e_cur, e_nxt):
                errors.append(
                    f"[{p.path_id}] {s_cur.step_id} -> {s_nxt.step_id} 时间倒挂："
                    f"上步 start_ns={min(e.start_ns for e in e_cur)} > 下步 start_ns={max(e.start_ns for e in e_nxt)}"
                )

    return ValidationReport(scenario=gt.scenario, passed=len(errors) == 0, errors=errors, warnings=warnings)
