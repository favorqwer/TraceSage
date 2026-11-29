"""研究点二两阶段路径评测模块（问题 16，原型）。

第一阶段：评测候选路径生成对真实攻击路径（主路径 / 全部真实路径）的覆盖率；
第二阶段：评测 Top-K 排序指标（Hit@1/3/5/10、MRR、FP@5/10、单场景推理耗时），
并输出 10 场景全量汇总与按「物理断链 / 阶段一 DAG 可达性」的分层汇总。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence

from attack_path.dag import VersionedDAG
from attack_path.loader import RawEvent, ScenarioEvents
from attack_path.path_gt import PathGroundTruth, PathStep, PoiSpec, TruePath
from attack_path.prop_labels import _event_matches_possible_rule, _norm_key


@dataclass(frozen=True)
class CandidatePath:
    """推理算法输出的有序候选攻击路径（按后验概率降序排列）。"""

    candidate_id: str
    score: float
    raw_event_ids: tuple[int, ...]
    edge_ids: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class PathMatchDetail:
    """单条候选路径与单条真实路径的匹配详情。"""

    true_path_id: str
    true_path_role: str
    matched_steps: int
    total_key_steps: int
    poi_matched: bool
    is_hit: bool
    step_recall: float


@dataclass(frozen=True)
class ScenarioEvalResult:
    """单场景两阶段路径评测结果。"""

    scenario: str
    has_physical_break: bool
    primary_reachable_in_phase1_dag: bool
    num_candidates: int
    num_primary_gt: int
    num_all_gt: int
    # 阶段一：候选生成覆盖率
    primary_covered: bool
    any_true_covered: bool
    primary_coverage_rate: float
    all_true_coverage_rate: float
    # 阶段二：Top-K 排序指标
    hit_at_1_primary: bool
    hit_at_3_primary: bool
    hit_at_5_primary: bool
    hit_at_10_primary: bool
    hit_at_1_any: bool
    hit_at_3_any: bool
    hit_at_5_any: bool
    hit_at_10_any: bool
    mrr_primary: float
    mrr_any: float
    fp_rate_at_5: float
    fp_rate_at_10: float
    first_primary_rank: Optional[int]
    first_any_rank: Optional[int]
    latency_s: float = 0.0
    candidate_hits: tuple[tuple[str, tuple[str, ...]], ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class AggregateEvalSummary:
    """多场景汇总评测指标。"""

    subset_name: str
    num_scenarios: int
    stage1_primary_covered_rate: float
    stage1_any_covered_rate: float
    hit_at_1_primary: float
    hit_at_3_primary: float
    hit_at_5_primary: float
    hit_at_10_primary: float
    hit_at_1_any: float
    hit_at_3_any: float
    hit_at_5_any: float
    hit_at_10_any: float
    mrr_primary: float
    mrr_any: float
    mean_fp_rate_at_5: float
    mean_fp_rate_at_10: float
    mean_latency_s: float


def _matches_relation(ev: RawEvent, rel: str, actions: tuple[str, ...], src: str, dst: str) -> bool:
    return (
        (not rel or ev.rel_full == rel)
        and (not actions or ev.action in actions)
        and (not src or _norm_key(ev.src_kind, ev.src_key) == _norm_key(ev.src_kind, src))
        and (not dst or _norm_key(ev.dst_kind, ev.dst_key) == _norm_key(ev.dst_kind, dst))
    )


def _matches_step(step: PathStep, eid: int, records: Sequence[RawEvent], raw: Optional[ScenarioEvents]) -> bool:
    if step.match_mode == "exact":
        return eid in step.event_ids and (
            not (step.rel_full or step.actions or step.src_key or step.dst_key)
            or any(_matches_relation(ev, step.rel_full, step.actions, step.src_key, step.dst_key) for ev in records)
        )
    rule = step.possible_rule
    if step.match_mode != "possible" or rule is None or raw is None:
        return False
    return any(_event_matches_possible_rule(ev, raw, rule) for ev in records)


def match_candidate_to_true_path(
    cand: CandidatePath,
    tp: TruePath,
    poi_event_id: int | PoiSpec,
    *,
    raw_by_eid: Optional[dict[int, list[RawEvent]]] = None,
    raw: Optional[ScenarioEvents] = None,
    min_key_step_recall: float = 1.0,
    operation_records: Optional[Sequence[Sequence[RawEvent]]] = None,
) -> PathMatchDetail:
    """判定单条候选路径是否命中指定真实路径。

    口径：
    - 重点核查真实路径中的所有非桥接关键步骤（is_bridge=False）；若某条路径全为桥接步，则核查全部步骤。
    - 可达路径（reachable_in_phase1_dag=True）还必须命中场景 poi_event_id。
    - 当关键步骤覆盖率 >= min_key_step_recall（默认 1.0，即全部关键步骤完整命中）且 POI 对齐时，判定 is_hit=True。
    """
    key_steps = [s for s in tp.steps if not s.is_bridge]
    if not key_steps:
        key_steps = list(tp.steps)

    if operation_records is None:
        positions = [(int(eid), (raw_by_eid or {}).get(int(eid), ())) for eid in cand.raw_event_ids]
        terminal = positions[-1:]
    else:
        positions = [(ev.event_id, (ev,)) for records in operation_records for ev in records]
        terminal = [(ev.event_id, (ev,)) for ev in operation_records[-1]] if operation_records else []

    # Longest ordered match also counts partial coverage without reusing a relation record.
    previous = [0] * (len(positions) + 1)
    for step in key_steps:
        current = [0]
        for i, (eid, records) in enumerate(positions, start=1):
            best = max(current[-1], previous[i])
            if _matches_step(step, eid, records, raw):
                best = max(best, previous[i - 1] + 1)
            current.append(best)
        previous = current
    matched = previous[-1]
    total = len(key_steps)
    recall = (matched / total) if total > 0 else 0.0
    poi = poi_event_id
    if not tp.reachable_in_phase1_dag:
        poi_ok = True
    elif isinstance(poi, PoiSpec):
        poi_ok = any(eid == poi.event_id and any(
            _matches_relation(ev, poi.rel_full, (poi.action,) if poi.action else (), poi.src_key, poi.dst_key)
            and (not poi.syscall or ev.syscall == poi.syscall)
            for ev in records
        ) for eid, records in terminal)
    else:
        poi_ok = any(eid == poi for eid, _ in terminal)
    is_hit = poi_ok and (recall >= min_key_step_recall - 1e-12)

    return PathMatchDetail(
        true_path_id=tp.path_id,
        true_path_role=tp.role,
        matched_steps=matched,
        total_key_steps=total,
        poi_matched=poi_ok,
        is_hit=is_hit,
        step_recall=recall,
    )


def evaluate_scenario_paths(
    path_gt: PathGroundTruth,
    candidates: Sequence[CandidatePath],
    *,
    raw: Optional[ScenarioEvents] = None,
    dag: Optional[VersionedDAG] = None,
    latency_s: float = 0.0,
    min_key_step_recall: float = 1.0,
) -> ScenarioEvalResult:
    """对单个场景的候选路径排序列表执行两阶段评测。"""
    raw_by_eid: Optional[dict[int, list[RawEvent]]] = None
    raw_by_id: dict[str, RawEvent] = {}
    if dag is not None and raw is None:
        raise ValueError("按操作边评分需要原始关系记录")
    if raw is not None:
        raw_by_eid = {}
        for ev in raw.events:
            raw_by_eid.setdefault(int(ev.event_id), []).append(ev)
            raw_by_id[ev.id] = ev

    sorted_cands = sorted(candidates, key=lambda c: c.score, reverse=True)
    primary_paths = [tp for tp in path_gt.true_paths if tp.role == "primary"]
    primary_ids = {tp.path_id for tp in primary_paths}
    all_ids = {tp.path_id for tp in path_gt.true_paths}
    primary_reachable = any(tp.reachable_in_phase1_dag for tp in primary_paths)

    covered_primary: set[str] = set()
    covered_all: set[str] = set()
    first_primary_rank: Optional[int] = None
    first_any_rank: Optional[int] = None
    cand_hit_records: list[tuple[str, tuple[str, ...]]] = []

    for rank, cand in enumerate(sorted_cands, start=1):
        operations = (
            [tuple(raw_by_id[rid] for rid in dag.edges[eid].raw_event_ids) for eid in cand.edge_ids]
            if dag is not None else None
        )
        hits_here: list[str] = []
        hits_primary_here = False
        for tp in path_gt.true_paths:
            md = match_candidate_to_true_path(
                cand,
                tp,
                path_gt.poi if raw is not None else path_gt.poi.event_id,
                raw_by_eid=raw_by_eid,
                raw=raw,
                min_key_step_recall=min_key_step_recall,
                operation_records=operations,
            )
            if md.is_hit:
                hits_here.append(tp.path_id)
                covered_all.add(tp.path_id)
                if tp.role == "primary":
                    covered_primary.add(tp.path_id)
                    hits_primary_here = True
        if hits_here and first_any_rank is None:
            first_any_rank = rank
        if hits_primary_here and first_primary_rank is None:
            first_primary_rank = rank
        cand_hit_records.append((cand.candidate_id, tuple(hits_here)))

    top5 = cand_hit_records[:5]
    fp_in_top5 = sum(1 for _, h in top5 if not h)
    fp_rate_at_5 = (fp_in_top5 / len(top5)) if top5 else 0.0

    top10 = cand_hit_records[:10]
    fp_in_top10 = sum(1 for _, h in top10 if not h)
    fp_rate_at_10 = (fp_in_top10 / len(top10)) if top10 else 0.0

    return ScenarioEvalResult(
        scenario=path_gt.scenario,
        has_physical_break=len(path_gt.physical_breaks) > 0,
        primary_reachable_in_phase1_dag=primary_reachable,
        num_candidates=len(sorted_cands),
        num_primary_gt=len(primary_ids),
        num_all_gt=len(all_ids),
        primary_covered=len(covered_primary) > 0,
        any_true_covered=len(covered_all) > 0,
        primary_coverage_rate=(len(covered_primary) / len(primary_ids)) if primary_ids else 0.0,
        all_true_coverage_rate=(len(covered_all) / len(all_ids)) if all_ids else 0.0,
        hit_at_1_primary=(first_primary_rank is not None and first_primary_rank <= 1),
        hit_at_3_primary=(first_primary_rank is not None and first_primary_rank <= 3),
        hit_at_5_primary=(first_primary_rank is not None and first_primary_rank <= 5),
        hit_at_10_primary=(first_primary_rank is not None and first_primary_rank <= 10),
        hit_at_1_any=(first_any_rank is not None and first_any_rank <= 1),
        hit_at_3_any=(first_any_rank is not None and first_any_rank <= 3),
        hit_at_5_any=(first_any_rank is not None and first_any_rank <= 5),
        hit_at_10_any=(first_any_rank is not None and first_any_rank <= 10),
        mrr_primary=(1.0 / first_primary_rank) if first_primary_rank is not None else 0.0,
        mrr_any=(1.0 / first_any_rank) if first_any_rank is not None else 0.0,
        fp_rate_at_5=fp_rate_at_5,
        fp_rate_at_10=fp_rate_at_10,
        first_primary_rank=first_primary_rank,
        first_any_rank=first_any_rank,
        latency_s=float(latency_s),
        candidate_hits=tuple(cand_hit_records),
    )


def summarize_eval_results(results: Sequence[ScenarioEvalResult], subset_name: str = "all") -> AggregateEvalSummary:
    n = len(results)
    if n == 0:
        return AggregateEvalSummary(
            subset_name, 0, 0.0, 0.0,
            0.0, 0.0, 0.0, 0.0,
            0.0, 0.0, 0.0, 0.0,
            0.0, 0.0, 0.0, 0.0, 0.0,
        )
    return AggregateEvalSummary(
        subset_name=subset_name,
        num_scenarios=n,
        stage1_primary_covered_rate=sum(1 for r in results if r.primary_covered) / n,
        stage1_any_covered_rate=sum(1 for r in results if r.any_true_covered) / n,
        hit_at_1_primary=sum(1 for r in results if r.hit_at_1_primary) / n,
        hit_at_3_primary=sum(1 for r in results if r.hit_at_3_primary) / n,
        hit_at_5_primary=sum(1 for r in results if r.hit_at_5_primary) / n,
        hit_at_10_primary=sum(1 for r in results if r.hit_at_10_primary) / n,
        hit_at_1_any=sum(1 for r in results if r.hit_at_1_any) / n,
        hit_at_3_any=sum(1 for r in results if r.hit_at_3_any) / n,
        hit_at_5_any=sum(1 for r in results if r.hit_at_5_any) / n,
        hit_at_10_any=sum(1 for r in results if r.hit_at_10_any) / n,
        mrr_primary=sum(r.mrr_primary for r in results) / n,
        mrr_any=sum(r.mrr_any for r in results) / n,
        mean_fp_rate_at_5=sum(r.fp_rate_at_5 for r in results) / n,
        mean_fp_rate_at_10=sum(r.fp_rate_at_10 for r in results) / n,
        mean_latency_s=sum(r.latency_s for r in results) / n,
    )


def summarize_with_break_stratification(results: Sequence[ScenarioEvalResult]) -> dict[str, AggregateEvalSummary]:
    """按物理断链与阶段一 DAG 可达性输出分层汇总。

    子集定义：
    - all: 全部场景；
    - complete_no_break: 无物理断链且主路径在阶段一 DAG 可达的完整场景；
    - with_physical_break: 存在显式物理断链的场景；
    - unreachable_in_phase1_dag: 主路径在当前阶段一 DAG 中不可达的场景；
    - restricted_or_broken: 存在物理断链或阶段一 DAG 不可达的受限场景合集（与 complete_no_break 互补）。
    """
    complete = [r for r in results if (not r.has_physical_break) and r.primary_reachable_in_phase1_dag]
    broken = [r for r in results if r.has_physical_break]
    unreachable = [r for r in results if not r.primary_reachable_in_phase1_dag]
    restricted = [r for r in results if r.has_physical_break or (not r.primary_reachable_in_phase1_dag)]
    return {
        "all": summarize_eval_results(results, "all"),
        "complete_no_break": summarize_eval_results(complete, "complete_no_break"),
        "with_physical_break": summarize_eval_results(broken, "with_physical_break"),
        "unreachable_in_phase1_dag": summarize_eval_results(unreachable, "unreachable_in_phase1_dag"),
        "restricted_or_broken": summarize_eval_results(restricted, "restricted_or_broken"),
    }
