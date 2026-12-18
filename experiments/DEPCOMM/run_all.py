#!/usr/bin/env python3
"""Batch runner & triplet-v1 evaluator for DEPCOMM on TraceSage `.tsg` graphs.

Usage:
    python3 experiments/DEPCOMM/run_all.py --out-dir output/depcomm-runs/run1
    python3 experiments/DEPCOMM/run_all.py --scenario 8_FTP_WeakCreds_WebShell_Exfiltration --out-dir output/depcomm-runs/test_s8
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from experiments.DEPCOMM.graph_builder import list_scenarios  # noqa: E402
from experiments.DEPCOMM.pipeline import DepcommConfig, run_depcomm_scenario  # noqa: E402
import score_report_product as scorer  # noqa: E402


def _eval_mode(scenarios: List[str], report_dir: Path, gt_dir: Path) -> Dict[str, Any]:
    per_scenario: Dict[str, Dict[str, Any]] = {}
    tot_steps_hit = 0
    tot_steps = 0
    tot_correct_edges = 0
    tot_reported_edges = 0

    for sc in scenarios:
        rep = report_dir / f"{sc}.json"
        gt = gt_dir / f"{sc}.groundtruth.json"
        res = scorer.evaluate(str(rep), str(gt), sc)
        # Extract canonical triplet-v1 counters
        steps_hit = int(res["steps_hit"])
        steps_total = int(res["steps_total"])
        correct_edges = int(res["correct_edges"])
        reported_edges = int(res["reported_triples"])
        recall = steps_hit / steps_total if steps_total else 0.0
        precision = correct_edges / reported_edges if reported_edges else 0.0

        per_scenario[sc] = {
            "steps_hit": steps_hit,
            "steps_total": steps_total,
            "recall": round(recall, 6),
            "correct_edges": correct_edges,
            "reported_triples": reported_edges,
            "precision": round(precision, 6),
        }
        tot_steps_hit += steps_hit
        tot_steps += steps_total
        tot_correct_edges += correct_edges
        tot_reported_edges += reported_edges

    recalls = [v["recall"] for v in per_scenario.values()]
    precs = [v["precision"] for v in per_scenario.values()]
    merged_recall = tot_steps_hit / tot_steps if tot_steps else 0.0
    merged_precision = tot_correct_edges / tot_reported_edges if tot_reported_edges else 0.0

    return {
        "scoring_protocol": "triplet-v1",
        "scenarios": per_scenario,
        "merged": {
            "steps_hit": tot_steps_hit,
            "steps_total": tot_steps,
            "recall": round(merged_recall, 6),
            "correct_edges": tot_correct_edges,
            "reported_triples": tot_reported_edges,
            "precision": round(merged_precision, 6),
        },
        "distribution": {
            "recall_min": round(min(recalls), 6) if recalls else 0.0,
            "recall_median": round(statistics.median(recalls), 6) if recalls else 0.0,
            "recall_max": round(max(recalls), 6) if recalls else 0.0,
            "precision_min": round(min(precs), 6) if precs else 0.0,
            "precision_median": round(statistics.median(precs), 6) if precs else 0.0,
            "precision_max": round(max(precs), 6) if precs else 0.0,
        },
    }


def _write_overview(
    out_dir: Path,
    scenarios: List[str],
    metas: Dict[str, Dict[str, Any]],
    eval_a: Dict[str, Any],
    eval_b: Dict[str, Any],
) -> None:
    lines: List[str] = []
    lines.append("# DEPCOMM (IEEE S&P 2022) on TraceSage `.tsg` 实测汇总\n")
    lines.append("- 评测口径：`triplet-v1`（`tools/score_report_product.py`，召回按步骤、查准按去重三元组，禁止合成 F1）。")
    lines.append("- 口径 A（`mode_a_poi_connected`）：POI 所在社区及沿跨社区依赖反向可达的全部社区边。")
    lines.append("- 口径 B（`mode_b_infopaths_top3`）：全部社区 Top-3 InfoPaths 边并集。\n")

    lines.append("## 一、口径 A（POI 因果连通社区）与口径 B（Top-3 InfoPaths）`triplet-v1` 指标\n")
    lines.append("| 场景 | 口径A 召回 | 口径A 查准 | 口径A 三元组 | 口径B 召回 | 口径B 查准 | 口径B 三元组 | 社区数 | 耗时(s) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for sc in scenarios:
        a = eval_a["scenarios"][sc]
        b = eval_b["scenarios"][sc]
        m = metas[sc]
        lines.append(
            f"| {sc} | {a['recall']*100:.2f}% ({a['steps_hit']}/{a['steps_total']}) "
            f"| {a['precision']*100:.2f}% | {a['reported_triples']} "
            f"| {b['recall']*100:.2f}% ({b['steps_hit']}/{b['steps_total']}) "
            f"| {b['precision']*100:.2f}% | {b['reported_triples']} "
            f"| {m['communities']['count']} | {m['timings']['total_s']:.2f} |"
        )
    ma = eval_a["merged"]
    mb = eval_b["merged"]
    tot_t = sum(metas[sc]["timings"]["total_s"] for sc in scenarios)
    avg_c = sum(metas[sc]["communities"]["count"] for sc in scenarios) / max(1, len(scenarios))
    lines.append(
        f"| **合并平均** | **{ma['recall']*100:.2f}% ({ma['steps_hit']}/{ma['steps_total']})** "
        f"| **{ma['precision']*100:.2f}%** | **{ma['reported_triples']}** "
        f"| **{mb['recall']*100:.2f}% ({mb['steps_hit']}/{mb['steps_total']})** "
        f"| **{mb['precision']*100:.2f}%** | **{mb['reported_triples']}** "
        f"| **{avg_c:.1f}** | **{tot_t:.2f}** |"
    )

    lines.append("\n## 二、DEPCOMM 原论文图摘要指标\n")
    lines.append("| 场景 | 原始图 V/E | 预处理后 V/E | 社区数 | 社区均节点/边 | 边压缩率 | Top-1/2/3 InfoPath三元组 | 总耗时(s) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for sc in scenarios:
        p = metas[sc]["preprocess"]
        c = metas[sc]["communities"]
        t = metas[sc]["timings"]["total_s"]
        lines.append(
            f"| {sc} | {p['raw_nodes']}/{p['raw_edges']} | {p['final_nodes']}/{p['final_edges']} "
            f"| {c['count']} | {c['avg_post_nodes']}/{c['avg_post_edges']} "
            f"| {c['avg_edge_compression_rate']*100:.1f}% "
            f"| {c['infopath_top1_triples']}/{c['infopath_top2_triples']}/{c['infopath_top3_triples']} "
            f"| {t:.2f} |"
        )

    (out_dir / "OVERVIEW.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run DEPCOMM reproduction on TraceSage .tsg graphs")
    ap.add_argument("--scenario", default=None, help="Run a single scenario (default: all 10)")
    ap.add_argument("--out-dir", required=True, help="Output directory (e.g. output/depcomm-runs/run1)")
    ap.add_argument("--walk-length", type=int, default=200)
    ap.add_argument("--walks-per-process", type=int, default=8)
    ap.add_argument("--dim", type=int, default=20)
    ap.add_argument("--window", type=int, default=20)
    ap.add_argument("--max-clusters", type=int, default=30)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    scenarios = [args.scenario] if args.scenario else list_scenarios()
    cfg = DepcommConfig(
        walk_length=args.walk_length,
        walks_per_process=args.walks_per_process,
        dim=args.dim,
        window=args.window,
        max_clusters=args.max_clusters,
        seed=args.seed,
    )

    metas: Dict[str, Dict[str, Any]] = {}
    for sc in scenarios:
        print(f"[DEPCOMM] Running {sc} ...", flush=True)
        meta = run_depcomm_scenario(sc, out_dir=out_dir, config=cfg)
        metas[sc] = meta
        print(
            f"[DEPCOMM] Done {sc}: raw_E={meta['preprocess']['raw_edges']} -> pre_E={meta['preprocess']['final_edges']}, "
            f"|C|={meta['communities']['count']}, modeA_triples={meta['communities']['mode_a_poi_connected_triples']}, "
            f"modeB_triples={meta['communities']['infopath_top3_triples']}, time={meta['timings']['total_s']}s",
            flush=True,
        )

    gt_dir = REPO_ROOT / "groundtruth" / "sysdig" / "subgraph"
    eval_a = _eval_mode(scenarios, out_dir / "mode_a_poi_connected", gt_dir)
    eval_b = _eval_mode(scenarios, out_dir / "mode_b_infopaths_top3", gt_dir)

    summary = {
        "scenarios_order": scenarios,
        "meta": metas,
        "eval_mode_a_poi_connected": eval_a,
        "eval_mode_b_infopaths_top3": eval_b,
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    _write_overview(out_dir, scenarios, metas, eval_a, eval_b)

    ma = eval_a["merged"]
    mb = eval_b["merged"]
    print(
        f"\n[DEPCOMM MERGED] Mode A (POI-connected): R={ma['steps_hit']}/{ma['steps_total']} ({ma['recall']*100:.2f}%), "
        f"P={ma['correct_edges']}/{ma['reported_triples']} ({ma['precision']*100:.2f}%)"
    )
    print(
        f"[DEPCOMM MERGED] Mode B (Top-3 InfoPaths): R={mb['steps_hit']}/{mb['steps_total']} ({mb['recall']*100:.2f}%), "
        f"P={mb['correct_edges']}/{mb['reported_triples']} ({mb['precision']*100:.2f}%)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
