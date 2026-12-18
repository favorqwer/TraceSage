#!/usr/bin/env python3
"""Standalone runner for POI Backward Causal Closure baseline on `.tsg` graphs.

Usage:
    python3 experiments/DEPCOMM/run_backward_closure.py --out-dir output/backward-closure-runs/tsg_v1
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from experiments.DEPCOMM.graph_builder import extract_backward_dependency_graph, list_scenarios  # noqa: E402
from experiments.DEPCOMM.pipeline import _edges_to_report_rows  # noqa: E402
import score_report_product as scorer  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Run POI Backward Causal Closure baseline on TraceSage .tsg graphs")
    ap.add_argument("--scenario", default=None, help="Run a single scenario (default: all 10)")
    ap.add_argument("--out-dir", required=True, help="Output directory (e.g. output/backward-closure-runs/tsg_v1)")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    rep_dir = out_dir / "reports"
    rep_dir.mkdir(parents=True, exist_ok=True)
    gt_dir = REPO_ROOT / "groundtruth" / "sysdig" / "subgraph"

    scenarios = [args.scenario] if args.scenario else list_scenarios()
    results = {}
    tot_steps_hit = 0
    tot_steps = 0
    tot_correct = 0
    tot_reported = 0
    tot_raw_events = 0
    tot_time = 0.0

    for sc in scenarios:
        t0 = time.perf_counter()
        g = extract_backward_dependency_graph(sc)
        rows = _edges_to_report_rows(g.edges, g)
        elapsed = round(time.perf_counter() - t0, 4)

        rep_path = rep_dir / f"{sc}.json"
        rep_path.write_text(
            json.dumps({"scenario": sc, "mode": "poi_backward_closure", "edges": rows}, ensure_ascii=False),
            encoding="utf-8",
        )
        res = scorer.evaluate(str(rep_path), str(gt_dir / f"{sc}.groundtruth.json"), sc)
        sh = int(res["steps_hit"])
        st = int(res["steps_total"])
        ce = int(res["correct_edges"])
        rt = int(res["reported_triples"])
        r = sh / st if st else 0.0
        p = ce / rt if rt else 0.0

        results[sc] = {
            "raw_nodes": len(g.nodes),
            "raw_events": g.raw_event_count,
            "steps_hit": sh,
            "steps_total": st,
            "recall": round(r, 6),
            "correct_edges": ce,
            "reported_triples": rt,
            "precision": round(p, 6),
            "elapsed_s": elapsed,
        }
        tot_steps_hit += sh
        tot_steps += st
        tot_correct += ce
        tot_reported += rt
        tot_raw_events += g.raw_event_count
        tot_time += elapsed
        print(
            f"{sc:40s} | raw_V={len(g.nodes):5d} raw_E={g.raw_event_count:7d} | "
            f"R={r*100:6.2f}% ({sh:3d}/{st:3d}) P={p*100:6.2f}% ({ce:5d}/{rt:6d}) | {elapsed:5.2f}s",
            flush=True,
        )

    recalls = [v["recall"] for v in results.values()]
    precs = [v["precision"] for v in results.values()]
    summary = {
        "scoring_protocol": "triplet-v1",
        "method": "POI Backward Causal Closure (e1.st <= e2.et on .tsg)",
        "scenarios": results,
        "merged": {
            "raw_events": tot_raw_events,
            "steps_hit": tot_steps_hit,
            "steps_total": tot_steps,
            "recall": round(tot_steps_hit / tot_steps, 6) if tot_steps else 0.0,
            "correct_edges": tot_correct,
            "reported_triples": tot_reported,
            "precision": round(tot_correct / tot_reported, 6) if tot_reported else 0.0,
            "total_elapsed_s": round(tot_time, 4),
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
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    m = summary["merged"]
    print(
        f"\nMERGED: R={m['recall']*100:.2f}% ({m['steps_hit']}/{m['steps_total']}), "
        f"P={m['precision']*100:.2f}% ({m['correct_edges']}/{m['reported_triples']}), "
        f"raw_E={m['raw_events']}, time={m['total_elapsed_s']:.2f}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
