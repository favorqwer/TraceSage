#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""研究点一实验数据包生成脚本。

读取 output/experiment-runs/final-v1/ 的正式汇总、各场 score.json、
attack_graph/config/scenarios*.json 与 output/parser-v2/*.tsg 文件头，
输出到 paper/research_1/3_实验/数据表/。
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from parser.tsg_format import TSGReader  # noqa: E402

RUN_ROOT = REPO_ROOT / "output" / "experiment-runs" / "final-v1"
TSG_DIR = REPO_ROOT / "output" / "parser-v2"
OUT_DIR = REPO_ROOT / "paper" / "research_1" / "3_实验" / "数据表"

DATASETS = [("sysdig", "Sysdig"), ("darpa-e3", "DARPA E3"), ("darpa-e5", "DARPA E5")]
FULL_SUBDIR = {"sysdig": "sysdig-full", "darpa-e3": "darpa-e3-full", "darpa-e5": "darpa-e5-full"}
SCENE6 = "6_Web_SQLi_Data_Exfiltration"

ABLATION_VARIANTS = [
    ("wo_bundling", "base", "Base：单边直判"),
    ("wo_rules", "bundling", "+ 多级束聚合（无规则）"),
    ("full", "rules", "+ 双向规则引擎（完整系统）"),
]
ABLATION_SCENES = [
    "1_Web_Exploit_Ransomware",
    "2_SSH_Spray_Lateral_Exfiltration",
    "5_Exposed_Service_Pivot",
    "6_Web_SQLi_Data_Exfiltration",
    "7_DB_Bruteforce_Datawipe",
]


def f1(recall: float, precision: float) -> float:
    return 0.0 if recall + precision == 0 else 2 * recall * precision / (recall + precision)


def write_csv(path: Path, header: list[str], rows: list[list[object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for r in rows:
            w.writerow(r)


def load_main() -> list[dict]:
    rows: list[dict] = []
    for ds, _ in DATASETS:
        sub = FULL_SUBDIR[ds]
        data = json.loads((RUN_ROOT / sub / "summary.json").read_text(encoding="utf-8"))
        for r in data["results"]:
            calls = r["llm_calls"]
            requests = r.get("llm_request_attempts", calls)
            tokens_in = r["llm_tokens_in"]
            tokens_out = r["llm_tokens_out"]
            tokens = r["llm_tokens_total"]
            seconds = r["elapsed_seconds"]
            if r["scenario"] == SCENE6 and r.get("online_reference"):
                online = r["online_reference"]
                calls = online["llm_calls"]
                requests = online.get("llm_request_attempts", calls)
                tokens_in = online["llm_tokens_in"]
                tokens_out = online["llm_tokens_out"]
                tokens = online["llm_tokens_total"]
                seconds = online["elapsed_seconds"]
            rows.append({
                "dataset": ds,
                "scenario": r["scenario"],
                "steps_hit": r["steps_hit"],
                "steps_total": r["steps_total"],
                "recall_pct": round(r["recall"] * 100, 2),
                "correct_triples": r["correct_edges"],
                "reported_triples": r["reported_triples"],
                "precision_pct": round(r["precision"] * 100, 2),
                "f1_pct": round(f1(r["recall"], r["precision"]) * 100, 2),
                "confirmed_edges": r["confirmed_count"],
                "unexcluded_edges": r["unexcluded_count"],
                "retained_edges": r["retained_count"],
                "excluded_edges": r["excluded_count"],
                "rule_pruned_edges": r["fastpath_benign_pruned"],
                "guard_recall_downgraded": r["guard_recall_downgraded"],
                "guard_precision_downgraded": r["guard_precision_downgraded"],
                "residual_pruned_edges": r["residual_unconfirmed_pruned"],
                "llm_calls": calls,
                "llm_requests": requests,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "tokens": tokens,
                "seconds": round(seconds, 3),
                "source_path": f"output/experiment-runs/final-v1/{sub}/{r['scenario']}/score.json",
            })
    return rows


def load_ablation() -> list[dict]:
    data = json.loads((RUN_ROOT / "ablation-summary" / "summary.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    for key, code, label in ABLATION_VARIANTS:
        for sc in ABLATION_SCENES:
            r = data["variants"][key]["per_scenario"][sc]
            rows.append({
                "scenario": sc,
                "variant": code,
                "variant_label": label,
                "recall_pct": round(r["recall"] * 100, 2),
                "precision_pct": round(r["precision"] * 100, 2),
                "f1_pct": round(f1(r["recall"], r["precision"]) * 100, 2),
                "steps_hit": r["steps_hit"],
                "steps_total": r["steps_total"],
                "correct_triples": r["correct_edges"],
                "reported_triples": r["reported_triples"],
                "rule_pruned_edges": r["fastpath_benign_pruned"],
                "guard_recall_downgraded": r["guard_recall_downgraded"],
                "guard_precision_downgraded": r["guard_precision_downgraded"],
                "residual_pruned_edges": r["residual_unconfirmed_pruned"],
                "llm_calls": r["llm_calls"],
                "tokens_in": r["llm_tokens_in"],
                "tokens_out": r["llm_tokens_out"],
                "tokens": r["llm_tokens_total"],
                "seconds": round(r["elapsed_seconds"], 3),
                "source_path": "output/experiment-runs/final-v1/ablation-summary/summary.json",
            })
    return rows


def load_comparison(main: list[dict]) -> list[dict]:
    imp = json.loads((RUN_ROOT / "depimpact-baseline" / "summary.json").read_text(encoding="utf-8"))
    com = json.loads((RUN_ROOT / "depcomm-baseline" / "summary.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    for m in main:
        sc = m["scenario"]
        i = imp["scenarios"][sc]
        c = com["scenarios"][sc]["mode_a"]
        b = com["scenarios"][sc]["mode_b"]
        ts_recall = m["steps_hit"] / m["steps_total"]
        ts_precision = m["correct_triples"] / m["reported_triples"]
        rows.append({
            "dataset": m["dataset"],
            "scenario": sc,
            "ts_recall_pct": m["recall_pct"], "ts_precision_pct": m["precision_pct"],
            "ts_steps_hit": m["steps_hit"], "ts_steps_total": m["steps_total"],
            "ts_correct_triples": m["correct_triples"], "ts_reported_triples": m["reported_triples"],
            "depimpact_recall_pct": round(i["recall"] * 100, 2), "depimpact_precision_pct": round(i["precision"] * 100, 2),
            "depimpact_steps_hit": i["steps_hit"], "depimpact_steps_total": i["steps_total"],
            "depimpact_correct_triples": i["correct_edges"], "depimpact_reported_triples": i["reported_triples"],
            "depcomm_recall_pct": round(c["recall_steps"] * 100, 2), "depcomm_precision_pct": round(c["precision_edges"] * 100, 2),
            "depcomm_steps_hit": c["steps_hit"], "depcomm_steps_total": c["steps_total"],
            "depcomm_correct_triples": c["correct_edges"], "depcomm_reported_triples": c["reported_triples"],
            "depcomm_b_recall_pct": round(b["recall_steps"] * 100, 2), "depcomm_b_precision_pct": round(b["precision_edges"] * 100, 2),
            "depcomm_b_steps_hit": b["steps_hit"], "depcomm_b_steps_total": b["steps_total"],
            "depcomm_b_correct_triples": b["correct_edges"], "depcomm_b_reported_triples": b["reported_triples"],
            "d_recall_vs_depimpact_pp": round((ts_recall - i["recall"]) * 100, 2),
            "d_precision_vs_depimpact_pp": round((ts_precision - i["precision"]) * 100, 2),
            "d_recall_vs_depcomm_pp": round((ts_recall - c["recall_steps"]) * 100, 2),
            "d_precision_vs_depcomm_pp": round((ts_precision - c["precision_edges"]) * 100, 2),
            "source_path": "output/experiment-runs/final-v1/depimpact-baseline/summary.json; output/experiment-runs/final-v1/depcomm-baseline/summary.json",
        })
    return rows


def load_dataset_info(main: list[dict]) -> list[dict]:
    poi_map: dict[str, str] = {}
    for cfg_name in ("scenarios.json", "scenarios_darpa.json"):
        cfg = json.loads((REPO_ROOT / "attack_graph" / "config" / cfg_name).read_text(encoding="utf-8"))
        for scenario, entry in cfg["scenarios"].items():
            poi = entry["poi"]
            key = poi.get("file_id") or poi.get("network_id") or poi.get("key")
            text = f"{poi['kind'].lower()}:{key} ({poi['syscall']})"
            if poi.get("event_id") is not None:
                text += f" @{poi['event_id']}"
            poi_map[scenario] = text
    rows = []
    for m in main:
        sc = m["scenario"]
        with TSGReader(TSG_DIR / f"{sc}.tsg") as rd:
            vertices, edges = rd.vertex_count, rd.edge_count
        score = None
        for sub in FULL_SUBDIR.values():
            p = RUN_ROOT / sub / sc / "score.json"
            if p.is_file():
                score = json.loads(p.read_text(encoding="utf-8"))["scenarios"][0]
                break
        assert score is not None, sc
        rows.append({
            "dataset": m["dataset"],
            "scenario": sc,
            "poi": poi_map[sc],
            "vertices": vertices,
            "edges": edges,
            "steps_total": score["steps_total"],
            "gt_rules": score["rules_total"],
        })
    return rows


def ratio(num: float, den: float) -> float:
    return num / den if den else 0.0


def agg(hits: int, total: int, correct: int, reported: int, recalls: list[float], precisions: list[float]) -> dict:
    recall = ratio(hits, total)
    precision = ratio(correct, reported)
    return {
        "n_scenarios": len(recalls),
        "recall_pct": round(recall * 100, 2),
        "precision_pct": round(precision * 100, 2),
        "f1_pct": round(f1(recall, precision) * 100, 2),
        "recall_min_pct": round(min(recalls) * 100, 2),
        "recall_median_pct": round(statistics.median(recalls) * 100, 2),
        "recall_max_pct": round(max(recalls) * 100, 2),
        "precision_min_pct": round(min(precisions) * 100, 2),
        "precision_median_pct": round(statistics.median(precisions) * 100, 2),
        "precision_max_pct": round(max(precisions) * 100, 2),
    }


def build_summary_rows(main: list[dict], ablation: list[dict], comparison: list[dict]) -> list[dict]:
    rows: list[dict] = []

    def main_agg(subset: str, items: list[dict]) -> dict:
        base = agg(sum(x["steps_hit"] for x in items), sum(x["steps_total"] for x in items),
                   sum(x["correct_triples"] for x in items), sum(x["reported_triples"] for x in items),
                   [x["steps_hit"] / x["steps_total"] for x in items],
                   [x["correct_triples"] / x["reported_triples"] for x in items])
        base.update({
            "section": "main", "subset": subset,
            "rule_pruned_edges": sum(x["rule_pruned_edges"] for x in items),
            "guard_recall_downgraded": sum(x["guard_recall_downgraded"] for x in items),
            "guard_precision_downgraded": sum(x["guard_precision_downgraded"] for x in items),
            "residual_pruned_edges": sum(x["residual_pruned_edges"] for x in items),
            "llm_calls": sum(x["llm_calls"] for x in items),
            "llm_requests": sum(x["llm_requests"] for x in items),
            "tokens_in": sum(x["tokens_in"] for x in items),
            "tokens_out": sum(x["tokens_out"] for x in items),
            "tokens": sum(x["tokens"] for x in items),
            "seconds": round(sum(x["seconds"] for x in items), 3),
            "source_path": "数据表/主实验_逐场.csv",
        })
        return base

    for ds, name in DATASETS:
        rows.append(main_agg(name, [x for x in main if x["dataset"] == ds]))
    rows.append(main_agg("合计 19 场", main))

    for key, code, label in ABLATION_VARIANTS:
        items = [x for x in ablation if x["variant"] == code]
        base = agg(sum(x["steps_hit"] for x in items), sum(x["steps_total"] for x in items),
                   sum(x["correct_triples"] for x in items), sum(x["reported_triples"] for x in items),
                   [x["steps_hit"] / x["steps_total"] for x in items],
                   [x["correct_triples"] / x["reported_triples"] for x in items])
        base.update({
            "section": "ablation", "subset": label,
            "rule_pruned_edges": sum(x["rule_pruned_edges"] for x in items),
            "guard_recall_downgraded": sum(x["guard_recall_downgraded"] for x in items),
            "guard_precision_downgraded": sum(x["guard_precision_downgraded"] for x in items),
            "residual_pruned_edges": sum(x["residual_pruned_edges"] for x in items),
            "llm_calls": sum(x["llm_calls"] for x in items),
            "llm_requests": "",
            "tokens_in": sum(x["tokens_in"] for x in items),
            "tokens_out": sum(x["tokens_out"] for x in items),
            "tokens": sum(x["tokens"] for x in items),
            "seconds": round(sum(x["seconds"] for x in items), 3),
            "source_path": "数据表/消融实验_逐场.csv",
        })
        rows.append(base)

    for ds, name in DATASETS + [("total", "合计 19 场")]:
        items = comparison if ds == "total" else [x for x in comparison if x["dataset"] == ds]
        for label, prefix in [("TraceSage", "ts"), ("DEPIMPACT", "depimpact"), ("DEPCOMM", "depcomm"), ("DEPCOMM (mode B)", "depcomm_b")]:
            hits = sum(x[f"{prefix}_steps_hit"] for x in items)
            total = sum(x[f"{prefix}_steps_total"] for x in items)
            correct = sum(x[f"{prefix}_correct_triples"] for x in items)
            reported = sum(x[f"{prefix}_reported_triples"] for x in items)
            base = agg(hits, total, correct, reported,
                       [ratio(x[f"{prefix}_steps_hit"], x[f"{prefix}_steps_total"]) for x in items],
                       [ratio(x[f"{prefix}_correct_triples"], x[f"{prefix}_reported_triples"]) for x in items])
            base.update({
                "section": "comparison", "subset": f"{name} / {label}",
                "rule_pruned_edges": "", "guard_recall_downgraded": "", "guard_precision_downgraded": "",
                "residual_pruned_edges": "", "llm_calls": "", "llm_requests": "",
                "tokens_in": "", "tokens_out": "", "tokens": "", "seconds": "",
                "source_path": "数据表/对比实验_逐场.csv",
            })
            rows.append(base)

    return rows


MAIN_HEADER = ["dataset", "scenario", "steps_hit", "steps_total", "recall_pct", "correct_triples", "reported_triples",
               "precision_pct", "f1_pct", "confirmed_edges", "unexcluded_edges", "retained_edges", "excluded_edges",
               "rule_pruned_edges", "guard_recall_downgraded", "guard_precision_downgraded", "residual_pruned_edges",
               "llm_calls", "llm_requests", "tokens_in", "tokens_out", "tokens", "seconds", "source_path"]

CMP_HEADER = ["dataset", "scenario",
              "ts_recall_pct", "ts_precision_pct", "ts_steps_hit", "ts_steps_total",
              "ts_correct_triples", "ts_reported_triples",
              "depimpact_recall_pct", "depimpact_precision_pct", "depimpact_steps_hit", "depimpact_steps_total",
              "depimpact_correct_triples", "depimpact_reported_triples",
              "depcomm_recall_pct", "depcomm_precision_pct", "depcomm_steps_hit", "depcomm_steps_total",
              "depcomm_correct_triples", "depcomm_reported_triples",
              "depcomm_b_recall_pct", "depcomm_b_precision_pct", "depcomm_b_steps_hit", "depcomm_b_steps_total",
              "depcomm_b_correct_triples", "depcomm_b_reported_triples",
              "d_recall_vs_depimpact_pp", "d_precision_vs_depimpact_pp",
              "d_recall_vs_depcomm_pp", "d_precision_vs_depcomm_pp", "source_path"]

ABL_HEADER = ["scenario", "variant", "variant_label", "recall_pct", "precision_pct", "f1_pct", "steps_hit", "steps_total",
              "correct_triples", "reported_triples", "rule_pruned_edges", "guard_recall_downgraded",
              "guard_precision_downgraded", "residual_pruned_edges", "llm_calls", "tokens_in", "tokens_out", "tokens",
              "seconds", "source_path"]

DATASET_HEADER = ["dataset", "scenario", "poi", "vertices", "edges", "steps_total", "gt_rules"]

SUMMARY_HEADER = ["section", "subset", "n_scenarios", "recall_pct", "precision_pct", "f1_pct",
                  "recall_min_pct", "recall_median_pct", "recall_max_pct",
                  "precision_min_pct", "precision_median_pct", "precision_max_pct",
                  "rule_pruned_edges", "guard_recall_downgraded", "guard_precision_downgraded", "residual_pruned_edges",
                  "llm_calls", "llm_requests", "tokens_in", "tokens_out", "tokens", "seconds", "source_path"]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    main_rows = load_main()
    ablation_rows = load_ablation()
    comparison_rows = load_comparison(main_rows)
    dataset_rows = load_dataset_info(main_rows)

    assert len(main_rows) == 19
    assert len(ablation_rows) == 15
    assert len(comparison_rows) == 19
    assert len(dataset_rows) == 19

    # 一致性校验
    for ds, _ in DATASETS:
        sub = FULL_SUBDIR[ds]
        micro = json.loads((RUN_ROOT / sub / "summary.json").read_text(encoding="utf-8"))["micro"]
        items = [x for x in main_rows if x["dataset"] == ds]
        assert sum(x["steps_hit"] for x in items) == micro["steps_hit"]
        assert sum(x["steps_total"] for x in items) == micro["steps_total"]
        assert sum(x["correct_triples"] for x in items) == micro["correct_edges"]
        assert sum(x["reported_triples"] for x in items) == micro["reported_triples"]
        assert sum(x["rule_pruned_edges"] for x in items) == micro["fastpath_benign_pruned"]
    assert sum(x["steps_hit"] for x in main_rows) == 897
    assert sum(x["correct_triples"] for x in main_rows) == 80406
    assert sum(x["reported_triples"] for x in main_rows) == 96319

    ablation_full = [x for x in ablation_rows if x["variant"] == "rules"]
    assert sum(x["rule_pruned_edges"] for x in ablation_full) == 147
    assert sum(x["guard_recall_downgraded"] for x in ablation_full) == 10
    assert sum(x["guard_precision_downgraded"] for x in ablation_full) == 11

    write_csv(OUT_DIR / "主实验_逐场.csv", MAIN_HEADER, [[r[h] for h in MAIN_HEADER] for r in main_rows])
    write_csv(OUT_DIR / "对比实验_逐场.csv", CMP_HEADER, [[r[h] for h in CMP_HEADER] for r in comparison_rows])
    write_csv(OUT_DIR / "消融实验_逐场.csv", ABL_HEADER, [[r[h] for h in ABL_HEADER] for r in ablation_rows])
    write_csv(OUT_DIR / "数据集_场景.csv", DATASET_HEADER, [[r[h] for h in DATASET_HEADER] for r in dataset_rows])

    summary_rows = build_summary_rows(main_rows, ablation_rows, comparison_rows)
    lookup = {(r["section"], r["subset"]): r for r in summary_rows}
    assert lookup[("main", "合计 19 场")]["recall_pct"] == 97.08
    assert lookup[("main", "合计 19 场")]["precision_pct"] == 83.48
    assert lookup[("comparison", "合计 19 场 / DEPIMPACT")]["recall_pct"] == 72.40
    assert lookup[("comparison", "合计 19 场 / DEPIMPACT")]["precision_pct"] == 15.71
    assert lookup[("comparison", "合计 19 场 / DEPCOMM")]["recall_pct"] == 79.65
    assert lookup[("comparison", "合计 19 场 / DEPCOMM")]["precision_pct"] == 10.59
    assert lookup[("comparison", "合计 19 场 / DEPCOMM (mode B)")]["recall_pct"] == 8.44
    assert lookup[("comparison", "合计 19 场 / DEPCOMM (mode B)")]["precision_pct"] == 3.53
    assert lookup[("ablation", "Base：单边直判")]["recall_pct"] == 95.42
    assert lookup[("ablation", "+ 多级束聚合（无规则）")]["recall_pct"] == 79.63
    assert lookup[("ablation", "+ 双向规则引擎（完整系统）")]["recall_pct"] == 96.80
    assert lookup[("ablation", "+ 双向规则引擎（完整系统）")]["precision_pct"] == 69.28
    assert lookup[("ablation", "+ 双向规则引擎（完整系统）")]["rule_pruned_edges"] == 147
    assert lookup[("ablation", "+ 双向规则引擎（完整系统）")]["guard_recall_downgraded"] == 10
    assert lookup[("ablation", "+ 双向规则引擎（完整系统）")]["guard_precision_downgraded"] == 11

    write_csv(OUT_DIR / "汇总指标.csv", SUMMARY_HEADER, [[r.get(h, "") for h in SUMMARY_HEADER] for r in summary_rows])

    payload = {
        "generated_at": date.today().isoformat(),
        "scoring_protocol": "triplet-v1",
        "units": {
            "pct": "百分数，已乘 100",
            "pp": "百分点（两个百分数相减）",
            "seconds": "秒",
            "tokens": "模型输入与输出 token 合计，tokens_in / tokens_out 为分项",
        },
        "datasets": dataset_rows,
        "main": {"per_scenario": main_rows, "merged": [r for r in summary_rows if r["section"] == "main"]},
        "comparison": {"per_scenario": comparison_rows, "merged": [r for r in summary_rows if r["section"] == "comparison"]},
        "ablation": {"per_scenario": ablation_rows, "merged": [r for r in summary_rows if r["section"] == "ablation"]},
    }
    (OUT_DIR / "全部数据.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[ok] 数据包已生成：{OUT_DIR}")


if __name__ == "__main__":
    main()
