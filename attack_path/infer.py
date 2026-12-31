"""独立查路径（推理）入口：直接加载已保存模型与事件日志，输出排序后的候选攻击路径。

严格隔离边界：
- 不在内部重新训练任何参数；
- 不读取任何标准答案文件（groundtruth/）。

示例：
    python -m attack_path.infer --model tmp/rp2_runs/demo_9_model.json --scenario 9_Site_Defacement
    python -m attack_path.infer --model tmp/rp2_runs/demo_9_model.json --events output/archives/attack-graph-baseline-legacy/events_v2/9_Site_Defacement.events.json.gz --top-k 5
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
import time
from typing import Any

_THREAD_ENV_KEYS = (
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "BLIS_NUM_THREADS",
)


def _apply_thread_env(threads: int) -> None:
    val = str(max(1, int(threads)))
    for key in _THREAD_ENV_KEYS:
        os.environ[key] = val


def _preparse_threads(argv: list[str]) -> int:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--threads", type=int, default=1)
    known, _ = pre.parse_known_args(argv)
    return int(known.threads)


if __name__ == "__main__":
    _apply_thread_env(_preparse_threads(sys.argv[1:]))

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path._bridge import baseline_events_path  # noqa: E402
from attack_path.bn_inference import BNInferenceConfig, BNInferenceResult, ScoredCandidatePath, run_bn_inference  # noqa: E402
from attack_path.candidate_paths import CandidateGenConfig, generate_candidate_paths  # noqa: E402
from attack_path.dag import VersionedDAG, build_versioned_dag  # noqa: E402
from attack_path.loader import ScenarioEvents, load_scenario_events  # noqa: E402
from attack_path.params import load_bn_params  # noqa: E402
from attack_path.preprocess import preprocess_scenario  # noqa: E402


def _override_poi_events(raw: ScenarioEvents, poi_events: list[str] | None) -> ScenarioEvents:
    if not poi_events:
        if not raw.poi_events:
            raise ValueError("事件文件中没有内嵌 poi_events，请通过 --poi-event 指定至少一个可疑终点事件 ID")
        return raw
    existing_ids = {ev.id for ev in raw.events}
    missing = [pid for pid in poi_events if pid not in existing_ids]
    if missing:
        raise ValueError(f"指定的 --poi-event 在事件日志中不存在：{missing}")
    return replace(raw, poi_events=tuple(poi_events))


def _serialize_scored_path(dag: VersionedDAG, sp: ScoredCandidatePath) -> dict[str, Any]:
    cand = sp.candidate
    steps = []
    for eid in cand.op_edge_ids:
        ed = dag.edges[eid]
        src_node = dag.nodes.get(ed.src_node_id)
        dst_node = dag.nodes.get(ed.dst_node_id)
        steps.append(
            {
                "op_edge_id": eid,
                "rel": ed.rel,
                "action": ed.primary_action,
                "src": src_node.key if src_node else ed.src_node_id,
                "dst": dst_node.key if dst_node else ed.dst_node_id,
                "start_ns": ed.start_ns,
                "end_ns": ed.end_ns,
                "kernel_event_ids": list(ed.kernel_event_ids),
            }
        )
    return {
        "rank": sp.rank,
        "candidate_id": cand.candidate_id,
        "entry_category": cand.entry_category,
        "entry_node_id": cand.entry_node_id,
        "composite_score": sp.composite_score,
        "posterior_prob": sp.posterior_prob,
        "log_posterior_proxy": sp.log_posterior_proxy,
        "scoring_mode": sp.scoring_mode,
        "hop_count": len(cand.op_edge_ids),
        "op_edge_ids": list(cand.op_edge_ids),
        "kernel_event_ids": list(cand.kernel_event_ids),
        "steps": steps,
    }


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
        tmp_path = Path(tmp.name)
        try:
            tmp.write(text)
            tmp.flush()
            tmp.close()
            tmp_path.replace(path)
        finally:
            tmp_path.unlink(missing_ok=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="加载已保存模型与事件日志，直接查询并排序候选攻击路径")
    parser.add_argument("--model", type=Path, required=True, help="已保存的模型文件路径（.json 或 .json.gz）")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--scenario", type=str, help="场景名（自动读取默认 events_v2/<场景名>.events.json.gz）")
    src.add_argument("--events", type=Path, help="直接指定待调查事件明细文件路径（.events.json 或 .events.json.gz）")
    parser.add_argument(
        "--poi-event",
        nargs="+",
        default=None,
        help="可选：显式指定上游可疑终点事件 ID（不传则使用事件文件内嵌的 poi_events）",
    )
    parser.add_argument("--top-k", type=int, default=10, help="终端打印前 K 条候选路径（默认 10）")
    parser.add_argument("--output", type=Path, default=None, help="可选：将完整候选路径结果写入 JSON 文件")
    parser.add_argument("--threads", type=int, default=1, help="数值计算线程数（默认 1）")
    parser.add_argument("--max-candidates", type=int, default=360, help="候选生成上限（默认 360）")
    parser.add_argument("--max-op-hops", type=int, default=45, help="最大操作边跳数（默认 45）")
    parser.add_argument(
        "--scoring-mode",
        choices=("bn_posterior", "strict_product"),
        default="bn_posterior",
        help="路径排序模式（默认 bn_posterior）",
    )
    parser.add_argument(
        "--method",
        choices=("auto", "exact", "importance_sampling", "collapsed_gibbs"),
        default="auto",
        help="贝叶斯推理引擎模式（默认 auto）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    _apply_thread_env(args.threads)
    t0 = time.perf_counter()

    tl = time.perf_counter()
    params = load_bn_params(args.model)
    load_model_s = time.perf_counter() - tl
    trained_scenarios = params.metadata.get("training_scenarios", [])
    print(
        f"已加载模型：{args.model}（耗时 {load_model_s:.3f}s | 训练场景：{trained_scenarios} | 未重新训练）",
        flush=True,
    )

    events_path = args.events if args.events is not None else baseline_events_path(args.scenario)
    te = time.perf_counter()
    raw = _override_poi_events(load_scenario_events(events_path), args.poi_event)
    dag = build_versioned_dag(preprocess_scenario(raw))
    prep_s = time.perf_counter() - te
    print(
        f"已加载事件并构图：{raw.scenario}（耗时 {prep_s:.3f}s | POI={list(raw.poi_events)} | OpE={dag.stats.op_edges}）",
        flush=True,
    )

    tg = time.perf_counter()
    generated = generate_candidate_paths(
        dag,
        config=CandidateGenConfig(max_candidates=args.max_candidates, max_op_hops=args.max_op_hops),
        params=params,
    )
    gen_s = time.perf_counter() - tg

    ti = time.perf_counter()
    inferred: BNInferenceResult = run_bn_inference(
        dag,
        generated.event_graph,
        generated.candidates,
        params,
        config=BNInferenceConfig(
            method=args.method,
            scoring_mode=args.scoring_mode,
            clamp_poi=True,
            use_rich_obs=True,
            use_bn_marginals=True,
            bundle_dedup=True,
        ),
    )
    infer_s = time.perf_counter() - ti
    print(
        f"推理完成（生成 {gen_s:.3f}s + 推理 {infer_s:.3f}s | 引擎={inferred.method_used} | 共 {len(inferred.scored_paths)} 条候选路径）：",
        flush=True,
    )

    top_n = max(1, int(args.top_k))
    for sp in inferred.scored_paths[:top_n]:
        cand = sp.candidate
        first_ed = dag.edges[cand.op_edge_ids[0]]
        last_ed = dag.edges[cand.op_edge_ids[-1]]
        first_src = dag.nodes[first_ed.src_node_id].key
        last_dst = dag.nodes[last_ed.dst_node_id].key
        print(
            f"  #{sp.rank:<3d} score={sp.composite_score:8.4f} post={sp.posterior_prob:.3e} "
            f"hops={len(cand.op_edge_ids):2d} [{cand.entry_category}] {first_src} -> ... -> {last_dst}",
            flush=True,
        )

    if args.output is not None:
        payload = {
            "model_path": str(args.model),
            "model_metadata": params.metadata,
            "scenario": raw.scenario,
            "events_path": str(events_path),
            "poi_events": list(raw.poi_events),
            "method_used": inferred.method_used,
            "scoring_mode": args.scoring_mode,
            "timings_seconds": {
                "load_model": round(load_model_s, 4),
                "load_and_build_dag": round(prep_s, 4),
                "generate_candidates": round(gen_s, 4),
                "bn_inference": round(infer_s, 4),
                "total": round(time.perf_counter() - t0, 4),
            },
            "candidate_count": len(inferred.scored_paths),
            "ranked_paths": [_serialize_scored_path(dag, sp) for sp in inferred.scored_paths],
        }
        _write_json_atomic(args.output, payload)
        print(f"完整路径结果已保存：{args.output}", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
