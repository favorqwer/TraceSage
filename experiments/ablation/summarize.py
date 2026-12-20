#!/usr/bin/env python3
"""汇总 Sysdig 三行消融对比表（w/o 多级聚合 → w/o 规则模块 → 完整 TraceSage）。

支持自动按共同场景集合对齐汇总口径（若只跑了部分场景子集，完整基线同步按同一子集重算合并平均）。
严格遵循 docs/agents/evaluation-protocol.md：合并平均（微平均）+ 最小/中位/最大分布 + 逐场景配对差值，不合成 F1。
"""
from __future__ import annotations

import argparse
import gzip
import json
import statistics
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE_DIR = REPO_ROOT / "output" / "attack-graph-baseline"
ABLATION_ROOT = REPO_ROOT / "output" / "ablation-runs"


def _load_baseline_rows() -> Dict[str, Dict[str, Any]]:
    summary = json.loads((BASELINE_DIR / "summary_v2.json").read_text(encoding="utf-8"))
    out: Dict[str, Dict[str, Any]] = {}
    for row in summary.get("results") or []:
        sc = str(row["scenario"])
        gz_path = BASELINE_DIR / str(row["gzip"])
        tin = tout = 0
        if gz_path.is_file():
            with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
                st = json.load(fh).get("stats") or {}
            tin = int(st.get("llm_tokens_in") or 0)
            tout = int(st.get("llm_tokens_out") or 0)
        out[sc] = {
            "scenario": sc,
            "steps_hit": int(row["steps_hit"]),
            "steps_total": int(row["steps_total"]),
            "recall": float(row["recall"]),
            "correct_edges": int(row["correct_edges"]),
            "reported_triples": int(row["reported_triples"]),
            "precision": float(row["precision"]),
            "llm_calls": int(row["llm_calls"]),
            "llm_tokens_in": tin,
            "llm_tokens_out": tout,
            "llm_tokens_total": tin + tout,
            "elapsed_seconds": round(float(row["elapsed_seconds"]), 3),
        }
    return out


def _load_ablation_rows(path: Path) -> Optional[Dict[str, Dict[str, Any]]]:
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(r["scenario"]): r for r in (data.get("results") or [])}


def _micro(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    steps_hit = sum(int(r["steps_hit"]) for r in rows)
    steps_total = sum(int(r["steps_total"]) for r in rows)
    correct_edges = sum(int(r["correct_edges"]) for r in rows)
    reported_triples = sum(int(r["reported_triples"]) for r in rows)
    recalls = [float(r["recall"]) for r in rows]
    precs = [float(r["precision"]) for r in rows]
    return {
        "scenarios": len(rows),
        "steps_hit": steps_hit,
        "steps_total": steps_total,
        "recall": (steps_hit / steps_total) if steps_total else 0.0,
        "correct_edges": correct_edges,
        "reported_triples": reported_triples,
        "precision": (correct_edges / reported_triples) if reported_triples else 0.0,
        "llm_calls": sum(int(r["llm_calls"]) for r in rows),
        "llm_tokens_in": sum(int(r.get("llm_tokens_in") or 0) for r in rows),
        "llm_tokens_out": sum(int(r.get("llm_tokens_out") or 0) for r in rows),
        "llm_tokens_total": sum(int(r.get("llm_tokens_total") or 0) for r in rows),
        "elapsed_seconds": round(sum(float(r["elapsed_seconds"]) for r in rows), 2),
        "recall_min": min(recalls) if recalls else 0.0,
        "recall_median": statistics.median(recalls) if recalls else 0.0,
        "recall_max": max(recalls) if recalls else 0.0,
        "precision_min": min(precs) if precs else 0.0,
        "precision_median": statistics.median(precs) if precs else 0.0,
        "precision_max": max(precs) if precs else 0.0,
    }


def _pct(v: float) -> str:
    return f"{v * 100:.2f}%"


def _fmt_row(label: str, m: Dict[str, Any]) -> str:
    return (
        f"| {label} | {_pct(m['recall'])} ({m['steps_hit']}/{m['steps_total']}) "
        f"| {_pct(m['precision'])} ({m['correct_edges']:,}/{m['reported_triples']:,}) "
        f"| {m['reported_triples']:,} | {m['llm_calls']:,} "
        f"| {m['llm_tokens_total']:,} | {m['elapsed_seconds']:.1f} |"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wo-bundling", type=Path, default=ABLATION_ROOT / "wo_bundling" / "summary.json")
    parser.add_argument("--wo-rules", type=Path, default=ABLATION_ROOT / "wo_rules" / "summary.json")
    parser.add_argument("--out-md", type=Path, default=ABLATION_ROOT / "OVERVIEW.md")
    parser.add_argument("--out-json", type=Path, default=ABLATION_ROOT / "summary.json")
    parser.add_argument("--scenario", action="append", dest="scenarios", help="可选：只汇总指定场景子集")
    args = parser.parse_args()

    full_map = _load_baseline_rows()
    wo_rules_map = _load_ablation_rows(args.wo_rules)
    wo_bundling_map = _load_ablation_rows(args.wo_bundling)

    available_sets = [set(full_map.keys())]
    if wo_rules_map:
        available_sets.append(set(wo_rules_map.keys()))
    if wo_bundling_map:
        available_sets.append(set(wo_bundling_map.keys()))

    if args.scenarios:
        common = [s for s in args.scenarios if all(s in st for st in available_sets)]
    else:
        common_set = set.intersection(*available_sets)
        common = [s for s in full_map.keys() if s in common_set]

    if not common:
        raise SystemExit("没有共同已完成的场景可供汇总。")

    variants: List[tuple[str, str, Dict[str, Dict[str, Any]]]] = []
    if wo_bundling_map:
        variants.append(("wo_bundling", "w/o 多级聚合（纯边分批判定）", wo_bundling_map))
    if wo_rules_map:
        variants.append(("wo_rules", "w/o 规则模块（仅多级聚合）", wo_rules_map))
    variants.append(("full", "TraceSage（完整系统）", full_map))

    summary_json: Dict[str, Any] = {
        "scoring_protocol": "triplet-v1",
        "scenarios": common,
        "variants": {},
    }

    lines = [
        f"# Sysdig 消融实验汇总（{len(common)} 个共同场景，triplet-v1 合并平均）",
        "",
        "## 一、总体对比表",
        "",
        "| 系统配置 | 合并召回率 | 合并查准率 | 输出边数 | LLM 调用数 | 总 Token | 总耗时(s) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]

    for key, label, rmap in variants:
        m = _micro([rmap[s] for s in common])
        summary_json["variants"][key] = {
            "label": label,
            "micro": m,
            "per_scenario": {s: rmap[s] for s in common},
        }
        lines.append(_fmt_row(label, m))

    lines.extend([
        "",
        "## 二、逐场景分布（最小 / 中位 / 最大）",
        "",
        "| 系统配置 | 召回分布（最小 / 中位 / 最大） | 查准分布（最小 / 中位 / 最大） |",
        "|---|---|---|",
    ])
    for key, label, _ in variants:
        m = summary_json["variants"][key]["micro"]
        lines.append(
            f"| {label} | {_pct(m['recall_min'])} / {_pct(m['recall_median'])} / {_pct(m['recall_max'])} "
            f"| {_pct(m['precision_min'])} / {_pct(m['precision_median'])} / {_pct(m['precision_max'])} |"
        )

    lines.extend([
        "",
        "## 三、逐场景明细与配对差值",
        "",
    ])
    header_cols = ["场景"] + [f"{lbl}（召回 / 查准 / 调用 / Token）" for _, lbl, _ in variants]
    lines.append("| " + " | ".join(header_cols) + " |")
    lines.append("|" + "|".join(["---"] * len(header_cols)) + "|")
    for sc in common:
        cells = [sc]
        for _, _, rmap in variants:
            r = rmap[sc]
            cells.append(
                f"{_pct(r['recall'])} / {_pct(r['precision'])} / {r['llm_calls']} / {r.get('llm_tokens_total', 0):,}"
            )
        lines.append("| " + " | ".join(cells) + " |")

    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    args.out_json.write_text(
        json.dumps(summary_json, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"已写入汇总：{args.out_md} 与 {args.out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
