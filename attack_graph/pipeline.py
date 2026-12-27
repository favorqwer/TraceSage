"""端到端溯源图调查流水线编排器（串联 causal → rule_engine → bundle_judge → reporting）。"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import time
from typing import Any

import config_loader as cfg
from models import CandidatePool, PipelineContext, TopologyFacts, edge_key
from causal.builder import extract_raw_closure, process_parents
from causal.debris import run_prefilter
from causal.refiner import run_causal_refinement
from causal.relationships import collect_relations
from rule_engine.controller import EvidenceIndex, NeuroSymbolicRuleController
from bundle_judge.judge import run_decision
from bundle_judge.client import TraceReplay
from reporting import run_reporting


@dataclass
class PreparedArtifacts:
    """调查前处理阶段产物（显式具名结构，替代位置易错的多元素裸元组）。"""

    deps: Any
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]]
    anchor_keys: set[tuple[Any, ...]]
    pool: CandidatePool
    tf: TopologyFacts
    controller: NeuroSymbolicRuleController
    evidence_index: EvidenceIndex
    clean_unexcluded: list[dict[str, Any]]
    pruned_background: list[dict[str, Any]]
    rule_fastpath_excluded: list[dict[str, Any]]
    ambiguous_candidates: list[dict[str, Any]]


class InvestigationRunner:
    """端到端溯源图调查执行器（无全局状态，数据流全部显式流转）。"""

    def prepare(self, ctx: PipelineContext) -> PreparedArtifacts:
        """执行阶段 1～3.5：初始化规则控制器、抽取因果闭包、静态初筛与前置良性快剪。"""
        kb_path = Path(ctx.kb_path) if ctx.kb_path else cfg.rule_kb_path()
        controller = NeuroSymbolicRuleController(
            enabled=ctx.config.rules_enabled,
            kb_path=kb_path,
            kb_mode=ctx.config.kb_mode,
            scenario=ctx.scenario,
        )
        ctx.rule_controller = controller

        raw_edges, closure_stats, deps = extract_raw_closure(
            ctx.scenario, return_deps=True, log=lambda s: None
        )
        anchor_triples = [tuple(t) for t in closure_stats.get("anchor_triples") or []]
        anchor_keys = {tuple(t) for t in closure_stats.get("anchor_keys", anchor_triples)}

        final_confirmed: dict[tuple[Any, ...], dict[str, Any]] = {}
        for e in raw_edges:
            k = edge_key(e)
            if k in anchor_keys:
                rec = dict(e)
                rec["origin"] = "confirmed"
                rec["class"] = "anchor"
                rec["decision_source"] = "anchor"
                rec["reason"] = "告警事实锚点 (POI)"
                final_confirmed[k] = rec
        if anchor_keys != final_confirmed.keys():
            raise RuntimeError("告警原始端点无法回配到候选边")

        pool = CandidatePool(raw_edges)
        tf = pool.facts
        ctx.anchor_triples = anchor_triples
        ctx.anchor_keys = anchor_keys

        anchor_processes = {
            str(row[side]) for row in deps.record.poi_rows
            for side in ("process_id", "other_process_id") if row.get(side)
        }
        clean_unexcluded, pruned_background = run_prefilter(raw_edges, anchor_keys, tf, anchor_processes)

        evidence_index = controller.analyze_pool(
            pool.raw, ctx.anchor_keys,
            written_files=tf.written_files, consumed_files=tf.consumed_files,
        )
        if controller.enabled:
            controller.relations = collect_relations(deps.record.closure_events, deps.record.edges, anchor_keys)
        ctx.parent_map = process_parents(deps.record.closure_events)

        ambiguous_raw = [e for e in clean_unexcluded if edge_key(e) not in final_confirmed]
        ambiguous_candidates, rule_fastpath_excluded = controller.filter_benign_fastpath(ambiguous_raw)
        ctx.rule_fastpath_excluded = rule_fastpath_excluded
        if controller.enabled and rule_fastpath_excluded:
            print(
                f"[规则引擎·控制点1] 边级前置良性快通道排除 {len(rule_fastpath_excluded)}/{len(ambiguous_raw)} 条候选边，"
                f"剩余 {len(ambiguous_candidates)} 条进入三级分束",
                flush=True,
            )

        return PreparedArtifacts(
            deps=deps,
            final_confirmed=final_confirmed,
            anchor_keys=anchor_keys,
            pool=pool,
            tf=tf,
            controller=controller,
            evidence_index=evidence_index,
            clean_unexcluded=clean_unexcluded,
            pruned_background=pruned_background,
            rule_fastpath_excluded=rule_fastpath_excluded,
            ambiguous_candidates=ambiguous_candidates,
        )

    def run(self, ctx: PipelineContext) -> dict[str, Any]:
        """执行完整端到端溯源图调查并返回汇总指标。"""
        ctx.t0 = time.time()
        print(f"\n[{time.strftime('%H:%M:%S')}] >>> 开始执行场景: {ctx.scenario}")
        prep = self.prepare(ctx)

        llm_confirmed, excluded_edges, remaining_ambiguous = run_decision(
            ctx, prep.ambiguous_candidates, prep.tf, prep.deps
        )

        return self.finish(ctx, prep, llm_confirmed, excluded_edges, remaining_ambiguous)

    @staticmethod
    def finish(
        ctx: PipelineContext, prep: PreparedArtifacts, llm_confirmed: list[dict[str, Any]],
        excluded_edges: list[dict[str, Any]], remaining_ambiguous: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """全部判定模式共享候选事实、因果精炼、事件导出和评分。"""
        refined = run_causal_refinement(
            ctx,
            deps=prep.deps,
            llm_confirmed=llm_confirmed,
            anchor_confirmed=prep.final_confirmed,
            pool=prep.pool,
            clean_unexcluded=prep.clean_unexcluded,
            pruned_background=prep.pruned_background,
            remaining_ambiguous=remaining_ambiguous,
            excluded_edges=excluded_edges,
            rule_fastpath_excluded=prep.rule_fastpath_excluded,
            anchor_keys=prep.anchor_keys,
            safe_benign_keys=prep.evidence_index.safe_benign_keys,
        )

        audit_dict = prep.controller.audit_summary()
        model = getattr(prep.deps, "model", None)
        if isinstance(model, TraceReplay):
            audit_dict.update(
                replayed_guard_stats=dict(model.replayed_guard_stats),
                replayed_guard_batches=model.replayed_guard_batches,
                missing_guard_batches=model.missing_guard_batches,
            )
        ctx.audit = audit_dict
        print("RULE_ENGINE_STATS " + json.dumps(audit_dict, ensure_ascii=False), flush=True)

        return run_reporting(
            ctx,
            final_confirmed_map=refined.confirmed_map,
            final_unexcluded=refined.unexcluded,
            final_excluded=refined.excluded,
            pruned_background=prep.pruned_background,
            ambiguous_candidates=prep.ambiguous_candidates,
            llm_confirmed=llm_confirmed,
            debris_pruned=refined.debris_pruned,
            audit_dict=audit_dict,
            temporal_stats=refined.temporal_stats,
            deps=prep.deps,
        )
