"""模块 1：因果图抽取（.tsg 取数、反向/前向闭包、折叠）与物理纯化（因果闭合、碎片过滤、双向时序裁剪）。"""
from __future__ import annotations

from causal.builder import (
    CollapsedEdge,
    Deps,
    Prepared,
    build_deps,
    event_to_raw_dict,
    extract_raw_closure,
    finish,
    fold,
    fold_records,
    intake,
    list_scenarios,
    prepare,
    process_parents,
    seed_events,
)
from causal.debris import DebrisPrune, PreFilter, run_post_pruning, run_prefilter
from causal.heal import (
    collect_written_paths,
    heal_and_purify_causal_closure,
    is_passive_kernel_runtime_edge,
    run_causal_heal,
)
from causal.refiner import RefinementOutcome, run_causal_refinement
from causal.ruling import event_ruling, is_startup_dependency, object_ruling
from causal.temporal import protect, reachable, run_bidirectional
from causal.traversal import Event, run_causal_closure
from causal.tsg_source import TSGSource, open_source, open_tsg_source

__all__ = [
    "CollapsedEdge",
    "DebrisPrune",
    "Deps",
    "Event",
    "PreFilter",
    "Prepared",
    "RefinementOutcome",
    "TSGSource",
    "build_deps",
    "collect_written_paths",
    "event_ruling",
    "event_to_raw_dict",
    "extract_raw_closure",
    "finish",
    "fold",
    "fold_records",
    "heal_and_purify_causal_closure",
    "intake",
    "is_passive_kernel_runtime_edge",
    "is_startup_dependency",
    "list_scenarios",
    "object_ruling",
    "open_source",
    "open_tsg_source",
    "prepare",
    "process_parents",
    "protect",
    "reachable",
    "run_bidirectional",
    "run_causal_closure",
    "run_causal_heal",
    "run_causal_refinement",
    "run_post_pruning",
    "run_prefilter",
    "seed_events",
]
