#!/usr/bin/env python3
"""汇总 Sysdig 三行递进消融对比表：
  Base：单边直判（无聚合、无规则） → +多级束聚合（w/o 规则模块） → +双向规则引擎（完整 TraceSage）。

默认从 --full（output/runs/ablation/full/summary.json 或同目录下各场景 report.json）读取新跑出来的
完整系统结果，不再隐式混用重构前的冻结历史基线；仅在显式传入 --use-frozen-baseline 时才读取旧基线。
严格遵循 docs/agents/evaluation-protocol.md：合并平均（微平均）+ 最小/中位/最大分布 + 逐场景配对差值；不把 F1 作为总成绩（召回、查准分开报，F1 仅在论文表格按需辅助展示）。
"""
from __future__ import annotations

import argparse
import gzip
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import score_report_product as scorer  # noqa: E402

BASELINE_DIR = REPO_ROOT / "output" / "archives" / "attack-graph-baseline-legacy"
ABLATION_ROOT = REPO_ROOT / "output" / "runs" / "ablation"
SCENARIOS_FILE = REPO_ROOT / "attack_graph" / "config" / "scenarios.json"


def _scenario_order() -> List[str]:
    if not SCENARIOS_FILE.is_file():
        return []
    data = json.loads(SCENARIOS_FILE.read_text(encoding="utf-8"))
    return list((data.get("scenarios") or {}).keys())


def _extract_rule_stats(report_data: Dict[str, Any]) -> Dict[str, Any]:
    stats_block = report_data.get("stats") or {}
    src = (
        stats_block.get("rule_engine")
        or report_data.get("rules_library")
        or report_data.get("audit")
        or {}
    )
    replayed = src.get("replayed_guard_stats")
    replayed = replayed if isinstance(replayed, dict) else {}
    return {
        "kb_mode": src.get("kb_mode"),
        "fastpath_benign_pruned": int(src.get("fastpath_benign_pruned") or 0),
        "guard_recall_downgraded": (
            int(src.get("guard_recall_downgraded") or 0)
            + int(replayed.get("guard_recall_downgraded") or 0)
        ),
        "guard_precision_downgraded": (
            int(src.get("guard_precision_downgraded") or 0)
            + int(replayed.get("guard_precision_downgraded") or 0)
        ),
        "residual_unconfirmed_pruned": int(src.get("residual_unconfirmed_pruned") or 0),
        "replayed_guard_batches": int(src.get("replayed_guard_batches") or 0),
        "missing_guard_batches": int(src.get("missing_guard_batches") or 0),
    }


def _load_frozen_baseline_rows() -> Dict[str, Dict[str, Any]]:
    summary = json.loads((BASELINE_DIR / "summary_v2.json").read_text(encoding="utf-8"))
    out: Dict[str, Dict[str, Any]] = {}
    for row in summary.get("results") or []:
        sc = str(row["scenario"])
        gz_path = BASELINE_DIR / str(row["gzip"])
        tin = tout = 0
        rule_stats = {
            "fastpath_benign_pruned": 0,
            "guard_recall_downgraded": 0,
            "guard_precision_downgraded": 0,
            "residual_unconfirmed_pruned": 0,
        }
        if gz_path.is_file():
            with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
                rep = json.load(fh)
            st = rep.get("stats") or {}
            tin = int(st.get("llm_tokens_in") or 0)
            tout = int(st.get("llm_tokens_out") or 0)
            rule_stats = _extract_rule_stats(rep)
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
            **rule_stats,
        }
    return out


def _gt_path_for(scenario: str) -> Optional[Path]:
    for rel in (
        f"groundtruth/sysdig/subgraph/{scenario}.groundtruth.json",
        f"groundtruth/darpa-e3/{scenario}.groundtruth.json",
        f"groundtruth/darpa-e3/{scenario}.json",
        f"groundtruth/darpa-e5/{scenario}.groundtruth.json",
        f"groundtruth/darpa-e5/{scenario}.json",
    ):
        p = REPO_ROOT / rel
        if p.is_file():
            return p
    return None


def _row_from_report(scenario: str, report_path: Path) -> Optional[Dict[str, Any]]:
    gt_path = _gt_path_for(scenario)
    if gt_path is None:
        return None
    ev = scorer.evaluate(str(report_path), str(gt_path), scenario=scenario)
    if report_path.suffix == ".gz":
        with gzip.open(report_path, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    st = data.get("stats") or {}
    tin = int(st.get("llm_tokens_in") or 0)
    tout = int(st.get("llm_tokens_out") or 0)
    return {
        "scenario": scenario,
        "report_path": str(report_path),
        "steps_hit": int(ev["steps_hit"]),
        "steps_total": int(ev["steps_total"]),
        "recall": float(ev["recall"]),
        "correct_edges": int(ev["correct_edges"]),
        "reported_triples": int(ev["reported_triples"]),
        "precision": float(ev["precision"]),
        "llm_calls": int(st.get("llm_calls") or 0),
        "llm_tokens_in": tin,
        "llm_tokens_out": tout,
        "llm_tokens_total": tin + tout,
        "elapsed_seconds": round(float(st.get("elapsed_seconds") or 0.0), 3),
        **_extract_rule_stats(data),
    }


def _enrich_row_with_rule_stats(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    if "fastpath_benign_pruned" in out and "kb_mode" in out:
        return out
    rp = out.get("report_path")
    if rp and Path(rp).is_file():
        try:
            rep = json.loads(Path(rp).read_text(encoding="utf-8"))
            out.update(_extract_rule_stats(rep))
            return out
        except Exception:
            pass
    out.setdefault("fastpath_benign_pruned", 0)
    out.setdefault("guard_recall_downgraded", 0)
    out.setdefault("guard_precision_downgraded", 0)
    out.setdefault("residual_unconfirmed_pruned", 0)
    return out


def _load_ablation_rows(path: Path) -> Optional[Dict[str, Dict[str, Any]]]:
    """支持直接传入 summary.json，或传入包含 <场景>/report.json（或 <场景>.json）的目录。"""
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = {}
        for row in data.get("results") or []:
            enriched = _enrich_row_with_rule_stats(row)
            if data.get("kb_mode") and enriched.get("kb_mode") and enriched["kb_mode"] != data["kb_mode"]:
                raise ValueError(f"汇总与场景的知识库模式不一致：{row['scenario']}")
            enriched.setdefault("kb_mode", data.get("kb_mode"))
            rows[str(row["scenario"])] = enriched
        return rows
    search_dir = path if path.is_dir() else (path.parent if path.name == "summary.json" and path.parent.is_dir() else None)
    if search_dir is None:
        return None
    out: Dict[str, Dict[str, Any]] = {}
    for sub in sorted(search_dir.iterdir()):
        if sub.is_dir():
            rep = sub / "report.json"
            if rep.is_file():
                row = _row_from_report(sub.name, rep)
                if row is not None:
                    out[sub.name] = row
        elif sub.is_file() and sub.name.endswith((".json", ".json.gz")) and sub.name != "summary.json":
            sc = sub.name.replace(".json.gz", "").replace(".json", "")
            row = _row_from_report(sc, sub)
            if row is not None:
                out[sc] = row
    return out or None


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
        "fastpath_benign_pruned": sum(int(r.get("fastpath_benign_pruned") or 0) for r in rows),
        "guard_recall_downgraded": sum(int(r.get("guard_recall_downgraded") or 0) for r in rows),
        "guard_precision_downgraded": sum(int(r.get("guard_precision_downgraded") or 0) for r in rows),
        "residual_unconfirmed_pruned": sum(int(r.get("residual_unconfirmed_pruned") or 0) for r in rows),
        "replayed_guard_batches": sum(int(r.get("replayed_guard_batches") or 0) for r in rows),
        "missing_guard_batches": sum(int(r.get("missing_guard_batches") or 0) for r in rows),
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
    guard_str = f"{m['guard_recall_downgraded']}/{m['guard_precision_downgraded']}"
    notes = []
    if m.get("replayed_guard_batches"):
        notes.append(f"重放复用{m['replayed_guard_batches']}批")
    if m.get("missing_guard_batches"):
        notes.append(f"缺历史核验{m['missing_guard_batches']}批")
    if notes:
        guard_str += "（" + "，".join(notes) + "）"
    return (
        f"| {label} | {_pct(m['recall'])} ({m['steps_hit']}/{m['steps_total']}) "
        f"| {_pct(m['precision'])} ({m['correct_edges']:,}/{m['reported_triples']:,}) "
        f"| {m['reported_triples']:,} | {m['fastpath_benign_pruned']:,} | {guard_str} "
        f"| {m['llm_calls']:,} | {m['llm_tokens_total']:,} | {m['elapsed_seconds']:.1f} |"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wo-bundling", type=Path, default=ABLATION_ROOT / "wo_bundling" / "summary.json")
    parser.add_argument("--wo-rules", type=Path, default=ABLATION_ROOT / "wo_rules" / "summary.json")
    parser.add_argument(
        "--full",
        type=Path,
        default=ABLATION_ROOT / "full" / "summary.json",
        help="新规则引擎完整系统结果路径（支持 summary.json 或包含 <场景>/report.json 的目录）",
    )
    parser.add_argument(
        "--use-frozen-baseline",
        action="store_true",
        help="显式改用 output/archives/attack-graph-baseline-legacy/summary_v2.json 历史冻结基线作为 full 组（默认禁用以防新旧混拼）",
    )
    parser.add_argument("--out-md", type=Path, default=ABLATION_ROOT / "OVERVIEW.md")
    parser.add_argument("--out-json", type=Path, default=ABLATION_ROOT / "summary.json")
    parser.add_argument("--scenario", action="append", dest="scenarios", help="可选：只汇总指定场景子集")
    args = parser.parse_args()

    if args.use_frozen_baseline:
        full_map = _load_frozen_baseline_rows()
        full_label = "TraceSage（历史冻结基线）"
        full_source = str(BASELINE_DIR / "summary_v2.json")
    else:
        full_map = _load_ablation_rows(args.full)
        for scenario, row in (full_map or {}).items():
            if row.get("kb_mode") != "full":
                raise SystemExit(f"完整系统汇总要求 kb_mode=full，请核对 {scenario} 的报告或汇总目录。")
        full_label = "+双向规则引擎（完整 TraceSage）"
        full_source = str(args.full)
        if not full_map:
            raise SystemExit(
                f"未找到新版完整系统结果：{args.full}。\n"
                f"请先运行完整系统并将输出放到该目录（或通过 --full 指定路径）；"
                f"如确需与旧版冻结基线对比，请显式传入 --use-frozen-baseline。"
            )

    wo_rules_map = _load_ablation_rows(args.wo_rules)
    wo_bundling_map = _load_ablation_rows(args.wo_bundling)

    available_sets = [set(full_map.keys())]
    if wo_rules_map:
        available_sets.append(set(wo_rules_map.keys()))
    if wo_bundling_map:
        available_sets.append(set(wo_bundling_map.keys()))

    order = _scenario_order()
    if args.scenarios:
        common = [s for s in args.scenarios if all(s in st for st in available_sets)]
    else:
        common_set = set.intersection(*available_sets)
        common = [s for s in order if s in common_set] + sorted(s for s in common_set if s not in order)

    if not common:
        raise SystemExit("没有共同已完成的场景可供汇总。")

    variants: List[tuple[str, str, Dict[str, Dict[str, Any]]]] = []
    if wo_bundling_map:
        variants.append(("wo_bundling", "Base：单边直判（无聚合、无规则）", wo_bundling_map))
    if wo_rules_map:
        variants.append(("wo_rules", "+多级束聚合（w/o 规则模块）", wo_rules_map))
    variants.append(("full", full_label, full_map))

    summary_json: Dict[str, Any] = {
        "scoring_protocol": "triplet-v1",
        "full_source": full_source,
        "scenarios": common,
        "variants": {},
    }

    lines = [
        f"# 消融实验汇总（{len(common)} 个共同场景，triplet-v1 合并平均）",
        "",
        f"- 完整系统数据来源：`{full_source}`",
        "",
        "## 一、总体对比表",
        "",
        "| 系统配置 | 合并召回率 | 合并查准率 | 输出边数 | 规则直剪边数 | 守卫改判(召回/查准) | LLM 调用数 | 总 Token | 总耗时(s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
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
