"""配对比较普通读取传播先验，先用同一主干复核历史全量拟合结果。"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import gc
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread
import time

import numpy
import scipy

from attack_path._bridge import REPO_ROOT, available_scenarios, baseline_events_path
from attack_path.eval_paths import evaluate_scenario_paths, summarize_with_break_stratification
from attack_path.params import EXPERT_OP_TYPE_PRIORS, fit_bn_parameters
from attack_path.run_phase3 import _fingerprint, _load_phase1_inputs, run_full_bn


READ_OP = "f2p:read"
ARMS = {"baseline": None, "read_prior_050": {READ_OP: 0.0}}


def run_scoring(scene, params):
    raw, dag, truth, _ = scene
    generated, inferred, gen_s, bn_s = run_full_bn(dag, params)
    candidates = sorted((p.to_eval_candidate() for p in inferred.scored_paths), key=lambda p: -p.score)
    result = evaluate_scenario_paths(truth, candidates, raw=raw, dag=dag, latency_s=gen_s + bn_s)
    ranking = [
        {"rank": rank, "edge_ids": candidate.edge_ids, "event_ids": candidate.raw_event_ids,
         "truth_paths": truth_paths, "score": candidate.score}
        for rank, (candidate, (_, truth_paths)) in enumerate(zip(candidates, result.candidate_hits, strict=True), 1)
    ]
    details = {"generated_candidates": len(generated.candidates), "inference_method": inferred.method_used,
               "event_nodes": len(generated.event_graph.event_nodes), "event_edges": len(generated.event_graph.causal_edges),
               "gen_seconds": gen_s, "bn_seconds": bn_s, "ranking": ranking}
    return result, details


def rank_changes(before, after):
    old = {row["edge_ids"]: row for row in reversed(before)}
    new = {row["edge_ids"]: row for row in reversed(after)}
    changes = []
    for key in dict.fromkeys([*old, *new]):
        left, right = old.get(key), new.get(key)
        left_rank = left["rank"] if left else None
        right_rank = right["rank"] if right else None
        if left_rank != right_rank:
            changes.append({"baseline_rank": left_rank, "adjusted_rank": right_rank,
                            "edge_ids": key, "event_ids": (left or right)["event_ids"],
                            "truth_paths": (left or right)["truth_paths"]})
    return changes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    if args.output.exists() or args.timeout <= 0:
        parser.error("需要尚不存在的输出路径和正数超时")

    started = time.perf_counter()
    completed = Event()
    stage = "检查输入"

    def heartbeat():
        while not completed.wait(15):
            elapsed = time.perf_counter() - started
            print(f"[{elapsed:.0f}s] {stage}", flush=True)
            if elapsed >= args.timeout:
                print(f"超过 {args.timeout}s，终止实验。", file=sys.stderr, flush=True)
                os._exit(124)

    Thread(target=heartbeat, daemon=True).start()
    inputs = {
        name: (baseline_events_path(name), REPO_ROOT / "groundtruth" / f"{name}.path_gt.json",
               REPO_ROOT / "groundtruth" / f"{name}.groundtruth.json")
        for name in available_scenarios()
    }
    with args.reference.open(encoding="utf-8") as stream:
        reference = json.load(stream)
    if reference["mode"] != "full_10_scenario_fit_verification":
        raise RuntimeError("历史参考并非十场景全量拟合结果")
    expected = {row["scenario"]: row for row in reference["scenarios"]}
    if len(inputs) != 10 or inputs.keys() != expected.keys():
        raise RuntimeError("现有场景与历史参考不匹配")
    input_id = {name: _fingerprint(paths) for name, paths in inputs.items()}
    sources = [*REPO_ROOT.glob("attack_path/*.py"), *REPO_ROOT.glob("attack_graph/**/*.py"),
               *REPO_ROOT.glob("attack_graph/config/*.*")]
    code_id = _fingerprint(path for path in sources if path.is_file())
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
    with args.reference.open("rb") as stream:
        reference_sha = hashlib.file_digest(stream, "sha256").hexdigest()

    scenes = {}
    for name, paths in inputs.items():
        stage = f"重建场景 {len(scenes) + 1}/10 {name}"
        print(stage, flush=True)
        scenes[name], _ = _load_phase1_inputs(*paths, None, "")
        gc.collect()

    stage = "历史结果复核，全量拟合参数"
    print(stage, flush=True)
    params = fit_bn_parameters([(dag, labels) for _, dag, _, labels in scenes.values()])
    fit_differences = {key: (reference["fit_stats"][key], value) for key, value in params.fit_stats.items()
                       if value != reference["fit_stats"][key]}
    prior_difference = max(abs(round(value, 4) - reference["theta_by_op"][key])
                           for key, value in params.theta_by_op.items())
    weight_difference = max(abs(round(value, 4) - old)
                            for value, old in zip(params.beta, reference["beta"], strict=True))
    print(f"历史拟合复核差异（历史值，当前值）{fit_differences}，"
          f"操作截距最大差 {prior_difference:.4g}，特征权重最大差 {weight_difference:.4g}", flush=True)
    replay = []
    for name, scene in scenes.items():
        stage = f"历史结果复核 {len(replay) + 1}/10 {name}"
        current, details = run_scoring(scene, params)
        ref = expected[name]
        actual = (current.first_primary_rank, current.first_any_rank, current.primary_covered, current.any_true_covered)
        wanted = (ref["bn_full_first_primary_rank"], ref["bn_full_first_any_rank"],
                  ref["primary_covered"], ref["any_true_covered"])
        if actual != wanted or details["generated_candidates"] != ref["candidates"]:
            raise RuntimeError(f"历史结果漂移 {name}: 实测 {actual}, 候选 {details['generated_candidates']}; "
                               f"参考 {wanted}, 候选 {ref['candidates']}；"
                               f"事件图实测 {details['event_nodes']} 节点、{details['event_edges']} 边，"
                               f"参考 {ref['event_nodes']} 节点、{ref['event_edges']} 边")
        replay.append(asdict(current) | {"generated_candidates": details["generated_candidates"]})
        print(f"{stage} 通过，首个主路径名次 {actual[0]}", flush=True)

    folds = []
    scores = {arm: [] for arm in ARMS}
    for index, (name, scene) in enumerate(scenes.items(), 1):
        training = {other: (dag, labels) for other, (_, dag, _, labels) in scenes.items() if other != name}
        fold = {"scenario": name, "training_scenarios": list(training), "arms": {}}
        for arm, prior in ARMS.items():
            stage = f"第 {index}/10 折 {name} {arm} 拟合"
            print(stage, flush=True)
            fit_start = time.perf_counter()
            params = fit_bn_parameters(list(training.values()), op_prior_overrides=prior)
            fit_s = time.perf_counter() - fit_start
            stage = f"第 {index}/10 折 {name} {arm} 生成候选并推理"
            result, details = run_scoring(scene, params)
            scores[arm].append(result)
            fold["arms"][arm] = {"metrics": asdict(result), **details, "fit_seconds": fit_s,
                                 "fit_stats": params.fit_stats, "fitted_read_logit": params.theta_by_op[READ_OP]}
            print(f"第 {index}/10 折 {arm} 主路径名次 {result.first_primary_rank}，"
                  f"FP@5 {result.fp_rate_at_5:.2f}，拟合 {fit_s:.1f}s，推理 {result.latency_s:.1f}s", flush=True)
        before, after = (fold["arms"][arm] for arm in ARMS)
        fold["rank_changes"] = rank_changes(before["ranking"], after["ranking"])
        fold["deltas"] = {metric: after["metrics"][metric] - before["metrics"][metric]
                          for metric in ("mrr_primary", "mrr_any", "fp_rate_at_5", "fp_rate_at_10")}
        folds.append(fold)

    stage = "复核输入指纹并保存结果"
    if input_id != {name: _fingerprint(paths) for name, paths in inputs.items()}:
        raise RuntimeError("运行期间输入发生变化")
    if code_id != _fingerprint(path for path in sources if path.is_file()):
        raise RuntimeError("运行期间代码发生变化")
    baseline_prior = EXPERT_OP_TYPE_PRIORS[READ_OP]
    output = {
        "mode": "paired_leave_one_scenario_out", "scoring": "ordered operation edges, all key steps and exact POI",
        "op_type": READ_OP, "prior_baseline": 1 / (1 + math.exp(-baseline_prior)), "prior_adjusted": 0.5,
        "source_revision": revision, "source_fingerprint": code_id,
        "inputs": {name: {"sha256": input_id[name], "paths": [str(p.relative_to(REPO_ROOT)) for p in paths]}
                   for name, paths in inputs.items()},
        "reference_path": str(args.reference), "reference_sha256": reference_sha,
        "python": sys.version, "numpy": numpy.__version__, "scipy": scipy.__version__,
        "runtime_settings": {key: os.getenv(key) for key in
                             ("PYTHONHASHSEED", "OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS")},
        "baseline_replay": replay,
        "summary": {arm: {name: asdict(result) for name, result in summarize_with_break_stratification(rows).items()}
                    for arm, rows in scores.items()},
        "folds": folds, "total_seconds": time.perf_counter() - started,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(output, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")
    completed.set()
    print(f"结果写入 {args.output}，耗时 {output['total_seconds']:.1f}s", flush=True)


if __name__ == "__main__":
    main()
