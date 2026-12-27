"""模块四统一入口：精确因果闭合、碎片与残余精炼及双向单事件时序剪枝。

将原后置因果补全、碎片与残余过滤、精确单事件双向时序剪枝收口为单一高内聚精炼接口：
- 复用候选池单次计算的只读写入文件集（`pool.facts.written_files`）；
- 通过只读安全良性边键集合（`safe_benign_keys`）与模块二解耦；
- 返回统一的精炼结果容器 `RefinementOutcome`。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from models import CandidatePool, PipelineContext
from causal.debris import run_post_pruning
from causal.heal import run_causal_heal
from causal.evidence import certify_healing
from causal.temporal import run_bidirectional


@dataclass
class RefinementOutcome:
    """模块四统一精炼阶段的不可变结构化输出。"""

    confirmed_map: dict[tuple[Any, ...], dict[str, Any]]
    unexcluded: list[dict[str, Any]]
    excluded: list[dict[str, Any]]
    debris_pruned: list[dict[str, Any]]
    temporal_stats: dict[str, Any]


def run_causal_refinement(
    ctx: PipelineContext,
    *,
    deps: Any,
    llm_confirmed: list[dict[str, Any]],
    anchor_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    pool: CandidatePool,
    clean_unexcluded: list[dict[str, Any]],
    pruned_background: list[dict[str, Any]],
    remaining_ambiguous: list[dict[str, Any]],
    excluded_edges: list[dict[str, Any]],
    rule_fastpath_excluded: list[dict[str, Any]],
    anchor_keys: set[tuple[Any, ...]],
    safe_benign_keys: frozenset[tuple[Any, ...]] = frozenset(),
) -> RefinementOutcome:
    """执行统一的后置因果精炼：受控因果闭合 → 碎片与残余裁决 → 精确双向单事件时序剪枝。"""
    written_files = pool.facts.written_files
    purified_confirmed, unpromoted_ambiguous = run_causal_heal(
        llm_confirmed,
        anchor_confirmed,
        clean_unexcluded,
        excluded_edges + rule_fastpath_excluded,
        anchor_keys,
        safe_benign_keys=safe_benign_keys,
        written_paths=written_files,
    )
    events = getattr(deps.record, "closure_events", None) or []
    previous = excluded_edges + rule_fastpath_excluded
    unpromoted_ambiguous.extend(certify_healing(purified_confirmed, events, previous, remaining_ambiguous))
    final_confirmed_map, debris_pruned, final_unexcluded, final_excluded = run_post_pruning(
        ctx,
        purified_confirmed,
        pool,
        unpromoted_ambiguous,
        pruned_background,
        remaining_ambiguous,
        excluded_edges,
        rule_fastpath_excluded=rule_fastpath_excluded,
    )
    final_confirmed_map, final_unexcluded, temporal_removed, temporal_stats = run_bidirectional(
        deps, final_confirmed_map, final_unexcluded
    )
    final_excluded.extend(temporal_removed)
    # 直接依据本身被碎片或时序剪枝移除后，不能再用来证明补全。
    # 第二次核验的上一阶段依据需同时包含本次已降级与已时序剪枝的边，避免审计记录缺阶段信息。
    prior_for_recheck = previous + unpromoted_ambiguous + temporal_removed
    final_excluded.extend(certify_healing(final_confirmed_map, events, prior_for_recheck, final_unexcluded))
    return RefinementOutcome(
        confirmed_map=final_confirmed_map,
        unexcluded=final_unexcluded,
        excluded=final_excluded,
        debris_pruned=debris_pruned,
        temporal_stats=temporal_stats,
    )
