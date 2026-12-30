#!/usr/bin/env python
"""Agent 溯源报告 vs GT：召回/查准评估。

用法:
    # 单个场景
    python tools/score_report_product.py --report <results/场景.json> \
        --gt groundtruth/sysdig/subgraph/<场景>.groundtruth.json
    # 整个结果目录
    python tools/score_report_product.py --all --results-dir <dir> \
        --gt-dir groundtruth/sysdig/subgraph [--json-out output/.../agent-metrics.json]

输入:
    - agent 报告 JSON：`{"scenario":..., "edges":[{"src","syscall","dst"}, ...]}`；
      `edges` 也可以直接放在顶层数组（此时用 --scenario 指定场景名）。
    - GT：groundtruth/sysdig/subgraph/<场景>.groundtruth.json（attack_path：必须集合 edges + 可能集合 rules）

口径（与 score_graph_product.py 完全一致）:
    - 边 = (源内容, syscall, 目标内容) 精确三元组，同类边多实例去重后只算一条；
    - 召回（按步骤）= (命中的必须条目数 + 命中的规则数) / (必须条目数 + 规则数)；
    - 查准（按边）= (报告里命中必须条目的边数 + 满足某条规则的边数) / 报告去重后的内容三元组数；
    - 规则 action 允许写动作名（send/recv/create/mmap_exec…）或 syscall 名，动作名按
      rules_match.ACTION_TO_SYSCALLS 展开后判定；数值属性缺失时披露 edge_attrs_skipped；
    - 规则条件里的端点种类（process/file/network）从场景库（-v2）的顶点标签判定；
    - 缺 syscall 的边无法比对，计入 skipped 并在报告末尾提示（不计入分母）。
"""

import argparse
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "attack_graph"))
import score_graph_product as eg  # noqa: E402
import rules_match as rm  # noqa: E402
from report_merge import record_attributes  # noqa: E402


def report_syscall(edge):
    """报告边 -> 参与比对用的 syscall 名。

    标准报告直接带 `syscall`（-v2 图的边属性）。只带 `action` 的旧式报告按
    rules_match.ACTION_TO_SYSCALLS 反推；反推不唯一（如 send -> sendto/sendfile）
    就返回 None，由调用方计 skipped——宁可排除，不靠猜。
    """
    syscall = edge.get("syscall")
    if syscall:
        return syscall
    action = edge.get("action")
    if not action:
        return None
    candidates = rm.ACTION_TO_SYSCALLS.get(action)
    if not candidates:
        return action
    return next(iter(candidates)) if len(candidates) == 1 else None


def _endpoint_content(edge, side):
    """报告端点内容；进程路径缺失写成 <NA> 时，回退到唯一身份键（如进程实例编号）。"""
    value = eg.strip_endpoint_key(edge.get(side))
    if value and value != "<NA>":
        return value
    identities = {
        eg.strip_endpoint_key(str(pair[1]))
        for pair in (edge.get(side + "_identities") or [])
        if isinstance(pair, (list, tuple)) and len(pair) >= 2 and pair[1]
    }
    identities.discard("")
    if len(identities) == 1:
        return next(iter(identities))
    return value


def load_agent_report(path, scenario=None, *, include_event_ids=False):
    """读取场景、带原记录属性的三元组行，以及缺字段的记录数。"""
    path = Path(path)
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            data = json.load(stream)
    else:
        data = json.loads(path.read_text(encoding="utf-8"))
    fallback_scenario = path.name.removesuffix(".gz").removesuffix(".json")
    if isinstance(data, list):
        edges = data
        scenario = scenario or fallback_scenario
    else:
        edges = data.get("edges") or []
        scenario = scenario or data.get("scenario") or fallback_scenario
    rows = []
    skipped = 0
    event_ids = {}
    for edge in edges:
        src = _endpoint_content(edge, "src")
        dst = _endpoint_content(edge, "dst")
        syscall = report_syscall(edge)
        if not src or not dst or not syscall or syscall == "<NA>":
            skipped += 1
            continue
        if include_event_ids:
            event_ids.setdefault((src, syscall, dst), set()).update(edge.get("event_ids") or ())
        attributes = edge.get("record_attributes")
        for attrs in attributes or [record_attributes(edge)]:
            rows.append((src, syscall, dst, attrs))
    return (scenario, rows, skipped, event_ids) if include_event_ids else (scenario, rows, skipped)


def event_attribute_rows(report_path, rows):
    """Use retained syscall instances as numeric evidence when available."""
    report = Path(report_path)
    name = report.name.removesuffix(".gz").removesuffix(".json") + ".events.json.gz"
    companion = report.with_name(name)
    if not companion.is_file() and report.parent.name == "reports_v2":
        companion = report.parent.parent / "events_v2" / name
    if not companion.is_file():
        return rows
    with gzip.open(companion, "rt", encoding="utf-8") as stream:
        events = json.load(stream)["events"]
    requested = {tuple(row[:3]) for row in rows}
    attributes = {}
    for event in events:
        attrs = record_attributes(event)
        start, end = event.get("start_ns"), event.get("end_ns")
        if start is not None and end is not None and end >= start:
            attrs["duration_ns"] = end - start
        for membership in event["memberships"]:
            src, syscall, dst = membership["bundle_triple"]
            if src == "<NA>":
                src = event.get("src_key") or src
            if dst == "<NA>":
                dst = event.get("dst_key") or dst
            key = (eg.strip_endpoint_key(src), syscall, eg.strip_endpoint_key(dst))
            if key in requested:
                attributes.setdefault(key, []).append(attrs)
    return [(*key, attrs) for key in sorted(requested) for attrs in attributes.get(key, [{}])]


def evaluate(report_path, gt_path, scenario=None, *, tsg_path=None):
    scenario, rows, skipped, event_ids = load_agent_report(report_path, scenario, include_event_ids=True)
    gt, gt_triples = eg.load_gt(gt_path, include_event_requirements=True)
    rules = rm.load_rules(gt)
    if any(rule.get("edge") for _, rule in rules):
        rows = event_attribute_rows(report_path, rows)
    kinds = rm.VertexKinds.for_tsg(tsg_path) if tsg_path is not None else rm.VertexKinds.for_gt(gt)
    met = rm.evaluate_report(gt_triples, rules, rows, kinds=kinds, event_ids_by_triplet=event_ids)
    return {
        "scoring_protocol": rm.SCORING_PROTOCOL,
        "scenario": scenario,
        "report": str(report_path),
        "gt": str(gt_path),
        "gt_edges": met["gt_edges"],
        "rules_total": met["rules_total"],
        "steps_total": met["steps_total"],
        "steps_hit": met["steps_hit"],
        "must_hits": len(met["must_hits"]),
        "rule_hits": met["rule_hits"],
        "rule_misses": met["rule_misses"],
        "reported_triples": met["reported_triples"],
        "correct_edges": met["correct_edges"],
        "extra_triples": len(met["extras"]),
        "skipped_edges": skipped,
        "recall_steps": met["recall_steps"],
        "recall": met["recall_steps"],
        "precision_edges": met["precision_edges"],
        "precision": met["precision_edges"],
        "kinds_degraded": met["kinds_degraded"],
        "edge_attrs_skipped": met["edge_attrs_skipped"],
        "missed_list": [{"src": m[0], "syscall": m[1], "dst": m[2], "phase": m[3]}
                        for m in met["must_misses"]],
        "extra_list": [{"src": e[0], "syscall": e[1], "dst": e[2]} for e in met["extras"]],
    }


def print_report(result):
    print(f"\n== {result['scenario']} ==")
    print(f"report: {result['report']}")
    print(f"gt:     {result['gt']}")
    print(
        f"召回（按步骤） {result['steps_hit']}/{result['steps_total']} = {result['recall_steps']:.1%}   "
        f"（必须条目 {result['must_hits']}/{result['gt_edges']}，规则 "
        f"{len(result['rule_hits'])}/{result['rules_total']}）"
    )
    print(
        f"查准（按三元组） {result['correct_edges']}/{result['reported_triples']} = "
        f"{result['precision_edges']:.1%}"
    )
    if result.get("kinds_degraded"):
        print("提示: 未取到场景库的顶点种类，规则里的 vertex 条件未参与判定")
    if result.get("edge_attrs_skipped"):
        print(f"提示: 规则 {', '.join(result['edge_attrs_skipped'])} 的 edge 数值条件"
              "缺报告边属性，未参与判定")
    if result["skipped_edges"]:
        print(f"警告: {result['skipped_edges']} 条边缺 src/dst/syscall，无法比对，已排除")
    if result["missed_list"]:
        print(f"未召回的必须条目 ({len(result['missed_list'])}):")
        for m in result["missed_list"]:
            print(f"  [{m['phase']}] {m['src']} --{m['syscall']}--> {m['dst']}")
    if result["rule_misses"]:
        print(f"未命中的规则: {', '.join(result['rule_misses'])}")
    if result["extra_list"]:
        print(f"多出边 ({len(result['extra_list'])}):")
        for e in result["extra_list"]:
            print(f"  {e['src']} --{e['syscall']}--> {e['dst']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", help="单个 agent 报告 JSON")
    ap.add_argument("--gt", help="对应 GT JSON")
    ap.add_argument("--all", action="store_true", help="批量：--results-dir 下每个 <场景>.json 对 --gt-dir/<场景>.groundtruth.json")
    ap.add_argument("--results-dir", default=str(ROOT / "output" / "agent-vs-engine" / "results"))
    ap.add_argument("--gt-dir", default=str(ROOT / "groundtruth" / "sysdig" / "subgraph"))
    ap.add_argument("--scenario", help="报告顶层是数组时用于指定场景名")
    ap.add_argument("--json-out", help="把逐场景指标写入该 JSON（含合计 micro）")
    args = ap.parse_args()

    results = []
    if args.all:
        results_dir = Path(args.results_dir)
        gt_dir = Path(args.gt_dir)
        if not results_dir.is_dir():
            sys.exit(f"结果目录不存在: {results_dir}")
        report_paths = sorted([*results_dir.glob("*.json"), *results_dir.glob("*.json.gz")])
        seen_scenarios = set()
        for report_path in report_paths:
            scenario = report_path.name.removesuffix(".gz").removesuffix(".json")
            if scenario in seen_scenarios:
                ap.error(f"同一场景存在多份报告：{scenario}")
            seen_scenarios.add(scenario)
            gt_path = gt_dir / f"{scenario}.groundtruth.json"
            if not gt_path.exists():
                print(f"跳过 {report_path.name}: 找不到 {gt_path.name}")
                continue
            res = evaluate(report_path, gt_path, scenario)
            results.append(res)
            print_report(res)
    else:
        if not args.report or not args.gt:
            ap.error("需要 --report 与 --gt（或 --all）")
        res = evaluate(args.report, args.gt, args.scenario)
        results.append(res)
        print_report(res)

    if results:
        tot_steps = sum(r["steps_total"] for r in results)
        tot_steps_hit = sum(r["steps_hit"] for r in results)
        tot_correct = sum(r["correct_edges"] for r in results)
        tot_tri = sum(r["reported_triples"] for r in results)
        print("\n== 合计（micro）==")
        print(f"场景数 {len(results)}  召回（按步骤）{tot_steps_hit}/{tot_steps} = "
                    f"{(tot_steps_hit/tot_steps if tot_steps else 0):.1%}  查准（按三元组）{tot_correct}/{tot_tri} = "
              f"{(tot_correct/tot_tri if tot_tri else 0):.1%}")
        if args.json_out:
            out = {
                "scoring_protocol": rm.SCORING_PROTOCOL,
                "convention": "边=(源内容,syscall,目标内容) 精确三元组；召回按步骤（必须条目 + 规则），查准按边（命中条目边 + 满足规则的边）/报告去重三元组（无豁免清单）；规则 action 支持动作名与 syscall 名两种词表",
                "scenarios": [{k: v for k, v in r.items() if k not in ("missed_list", "extra_list")} for r in results],
                "totals": {
                    "gt_edges": sum(r["gt_edges"] for r in results),
                    "rules_total": sum(r["rules_total"] for r in results),
                    "steps_total": tot_steps,
                    "steps_hit": tot_steps_hit,
                    "reported_triples": tot_tri,
                    "correct_edges": tot_correct,
                    "recall_steps_micro": (tot_steps_hit / tot_steps if tot_steps else 0.0),
                    "precision_edges_micro": (tot_correct / tot_tri if tot_tri else 0.0),
                },
                "details": {r["scenario"]: {"missed": r["missed_list"], "extra": r["extra_list"],
                                            "rule_misses": r["rule_misses"]} for r in results},
            }
            Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json_out).write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"指标已写入 {args.json_out}")


if __name__ == "__main__":
    main()
