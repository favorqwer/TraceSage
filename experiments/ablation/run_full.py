#!/usr/bin/env python3
"""消融组 C（完整 TraceSage：多级束聚合 + 双向神经符号规则引擎）。

完整系统统一采用 `--kb-mode full`，启用通用规则并加载经验知识库。
支持 `--workers N` 并发运行多场景，及 `--skip-existing` 断点续跑。
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import statistics
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import score_report_product as scorer  # noqa: E402

SCENARIOS_FILE = REPO_ROOT / "attack_graph" / "config" / "scenarios.json"
DEFAULT_OUT_DIR = REPO_ROOT / "output" / "runs" / "ablation" / "full"


def load_all_scenarios() -> List[str]:
    data = json.loads(SCENARIOS_FILE.read_text(encoding="utf-8"))
    return list((data.get("scenarios") or {}).keys())


def _safe_stats(report_path: Path) -> Dict[str, Any]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    stats = data.get("stats") or {}
    re_stats = stats.get("rule_engine") or data.get("rules_library") or {}
    kb = re_stats.get("kb") or {}
    if not re_stats.get("enabled") or re_stats.get("kb_mode") != "full" or kb.get("kb_mode") != "full":
        raise ValueError(f"完整系统要求启用规则引擎并加载 full 知识库，请使用独立输出目录：{report_path}")
    if not (kb.get("attack_motifs_2hop_count") or kb.get("benign_patterns_1hop_count")):
        raise ValueError(f"报告缺少有效的经验规则加载记录：{report_path}")
    tin = int(stats.get("llm_tokens_in") or 0)
    tout = int(stats.get("llm_tokens_out") or 0)
    return {
        "kb_mode": kb["kb_mode"],
        "kb_in_sample_warning": bool(kb.get("in_sample_warning")),
        "llm_calls": int(stats.get("llm_calls") or 0),
        "llm_request_attempts": int(stats.get("llm_request_attempts") or 0),
        "llm_tokens_in": tin,
        "llm_tokens_out": tout,
        "llm_tokens_total": tin + tout,
        "elapsed_seconds": round(float(stats.get("elapsed_seconds") or 0.0), 3),
        "confirmed_count": int(stats.get("confirmed_count") or 0),
        "unexcluded_count": int(stats.get("unexcluded_count") or 0),
        "retained_count": int(stats.get("retained_count") or len(data.get("edges") or [])),
        "excluded_count": int(stats.get("excluded_count") or len(data.get("excluded") or [])),
        "fastpath_benign_pruned": int(re_stats.get("fastpath_benign_pruned") or 0),
        "guard_recall_downgraded": int(re_stats.get("guard_recall_downgraded") or 0),
        "guard_precision_downgraded": int(re_stats.get("guard_precision_downgraded") or 0),
        "residual_unconfirmed_pruned": int(re_stats.get("residual_unconfirmed_pruned") or 0),
        "variant": str((data.get("rules_library") or {}).get("variant") or ""),
    }


def _aggregate(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    steps_hit = sum(r["steps_hit"] for r in rows)
    steps_total = sum(r["steps_total"] for r in rows)
    correct_edges = sum(r["correct_edges"] for r in rows)
    reported_triples = sum(r["reported_triples"] for r in rows)
    recalls = [r["recall"] for r in rows]
    precs = [r["precision"] for r in rows]
    return {
        "scenarios": len(rows),
        "steps_hit": steps_hit,
        "steps_total": steps_total,
        "recall": (steps_hit / steps_total) if steps_total else 0.0,
        "correct_edges": correct_edges,
        "reported_triples": reported_triples,
        "precision": (correct_edges / reported_triples) if reported_triples else 0.0,
        "llm_calls": sum(r["llm_calls"] for r in rows),
        "llm_request_attempts": sum(r["llm_request_attempts"] for r in rows),
        "llm_tokens_in": sum(r["llm_tokens_in"] for r in rows),
        "llm_tokens_out": sum(r["llm_tokens_out"] for r in rows),
        "llm_tokens_total": sum(r["llm_tokens_total"] for r in rows),
        "total_elapsed_seconds": round(sum(r["elapsed_seconds"] for r in rows), 3),
        "fastpath_benign_pruned": sum(int(r.get("fastpath_benign_pruned") or 0) for r in rows),
        "guard_recall_downgraded": sum(int(r.get("guard_recall_downgraded") or 0) for r in rows),
        "guard_precision_downgraded": sum(int(r.get("guard_precision_downgraded") or 0) for r in rows),
        "residual_unconfirmed_pruned": sum(int(r.get("residual_unconfirmed_pruned") or 0) for r in rows),
        "distributions": {
            "recall_min": min(recalls) if recalls else 0.0,
            "recall_median": statistics.median(recalls) if recalls else 0.0,
            "recall_max": max(recalls) if recalls else 0.0,
            "precision_min": min(precs) if precs else 0.0,
            "precision_median": statistics.median(precs) if precs else 0.0,
            "precision_max": max(precs) if precs else 0.0,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenario",
        action="append",
        dest="scenarios",
        help="指定场景名（可重复传入）；省略则运行全部 10 个 Sysdig 场景",
    )
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument(
        "--kb-mode",
        choices=("full",),
        default="full",
        help="完整系统使用 full，加载通用规则和统一经验知识库",
    )
    parser.add_argument("--workers", type=int, default=1, help="多场景并发进程数（默认 1，建议 2～3）")
    parser.add_argument("--skip-existing", action="store_true", help="仅复用规则库加载核验通过的完整报告")
    parser.add_argument("--request-limit", type=int, default=None, help="可选单场景模型请求上限（默认不限）")
    parser.add_argument("--preflight", action="store_true", help="零 LLM 调用预检：输出各场景快剪数与待判批次数")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers 必须 >= 1")

    all_scenarios = load_all_scenarios()
    scenarios = args.scenarios or all_scenarios
    unknown = [s for s in scenarios if s not in all_scenarios]
    if unknown:
        raise SystemExit(f"未知场景名：{unknown}")

    if args.preflight:
        for sc in scenarios:
            cmd = [
                sys.executable,
                str(REPO_ROOT / "attack_graph" / "main.py"),
                "--scenario",
                sc,
                "--kb-mode",
                args.kb_mode,
                "--preflight",
            ]
            subprocess.run(cmd, cwd=str(REPO_ROOT), check=True)
        return 0

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    order_index = {sc: i for i, sc in enumerate(scenarios)}
    lock = threading.Lock()
    done_rows: Dict[str, Dict[str, Any]] = {}

    if args.skip_existing:
        # 先核对所有待复用的报告，避免发出新请求后才发现旧结果缺少经验库。
        for sc in scenarios:
            existing = out_dir / sc / "report.json"
            if existing.is_file():
                _safe_stats(existing)

    def _run_one(idx: int, sc: str) -> Dict[str, Any]:
        sc_dir = out_dir / sc
        report_path = sc_dir / "report.json"
        if report_path.is_file() and args.skip_existing:
            print(f"[{idx}/{len(scenarios)}] 跳过已有结果：{sc}", flush=True)
        else:
            if report_path.exists() or report_path.with_suffix(".trace.jsonl").exists():
                raise FileExistsError(
                    f"目标输出已存在（如需复用请加 --skip-existing，或更换 --out-dir）：{report_path}"
                )
            sc_dir.mkdir(parents=True, exist_ok=True)
            cmd = [
                sys.executable,
                str(REPO_ROOT / "attack_graph" / "main.py"),
                "--scenario",
                sc,
                "--kb-mode",
                args.kb_mode,
                "--output",
                str(report_path),
            ]
            if args.request_limit is not None:
                cmd.extend(["--request-limit", str(args.request_limit)])
            print(f"[{idx}/{len(scenarios)}] 开始执行完整系统 ({args.kb_mode})：{sc}", flush=True)
            subprocess.run(cmd, cwd=str(REPO_ROOT), check=True)

        gt_path = REPO_ROOT / "groundtruth" / "sysdig" / "subgraph" / f"{sc}.groundtruth.json"
        st = _safe_stats(report_path)
        ev = scorer.evaluate(str(report_path), str(gt_path), scenario=sc)
        row = {
            "scenario": sc,
            "report_path": str(report_path),
            "steps_hit": int(ev["steps_hit"]),
            "steps_total": int(ev["steps_total"]),
            "recall": float(ev["recall"]),
            "correct_edges": int(ev["correct_edges"]),
            "reported_triples": int(ev["reported_triples"]),
            "precision": float(ev["precision"]),
            **st,
        }
        with lock:
            done_rows[sc] = row
            ordered = [done_rows[s] for s in sorted(done_rows, key=order_index.__getitem__)]
            summary = {
                "variant": "full",
                "kb_mode": args.kb_mode,
                "scoring_protocol": scorer.rm.SCORING_PROTOCOL,
                "results": ordered,
                "micro": _aggregate(ordered),
            }
            (out_dir / "summary.json").write_text(
                json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        return row

    if args.workers == 1:
        for idx, sc in enumerate(scenarios, 1):
            _run_one(idx, sc)
    else:
        with ThreadPoolExecutor(max_workers=min(args.workers, len(scenarios))) as pool:
            futs = [pool.submit(_run_one, idx, sc) for idx, sc in enumerate(scenarios, 1)]
            for fut in as_completed(futs):
                fut.result()

    ordered = [done_rows[s] for s in scenarios if s in done_rows]
    micro = _aggregate(ordered)
    print(
        f"\n[full ({args.kb_mode}) 汇总] 场景={micro['scenarios']} | "
        f"召回={micro['recall']*100:.2f}% ({micro['steps_hit']}/{micro['steps_total']}) | "
        f"查准={micro['precision']*100:.2f}% ({micro['correct_edges']}/{micro['reported_triples']}) | "
        f"快剪={micro['fastpath_benign_pruned']:,} | 调用={micro['llm_calls']} | "
        f"Token={micro['llm_tokens_total']:,} | 耗时={micro['total_elapsed_seconds']:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
