#!/usr/bin/env python3
"""消融组 B（w/o 多级聚合）：复用同一 .tsg 阶段 1-2 候选边与阶段 5-7 后处理，
跳过五级束聚合与规则模块，按固定条数将候选边直接分批交给同一大模型逐条判定。
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
ATTACK_GRAPH_DIR = REPO_ROOT / "attack_graph"
TOOLS_DIR = REPO_ROOT / "tools"
for _p in (str(ATTACK_GRAPH_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import settings as cfg  # noqa: E402
from core import render as rag_render  # noqa: E402
from core.context import PipelineConfig, PipelineContext  # noqa: E402
from core.runner import InvestigationRunner  # noqa: E402
from core.stages import s5_causal_heal, s6_pruning, s7_reporting, temporal_pruning  # noqa: E402
from domain.edge import edge_key  # noqa: E402
from llm.client import BudgetCallback, call_json, make_model  # noqa: E402
import score_report_product as scorer  # noqa: E402

SCENARIOS_FILE = REPO_ROOT / "attack_graph" / "config" / "scenarios.json"
DEFAULT_OUT_DIR = REPO_ROOT / "output" / "ablation-runs" / "wo_bundling"

FLAT_SYSTEM_PROMPT = """你是主机级溯源图的取证分析员。给定本次调查的目标事件（POI）以及从该目标事件往回收集的一批单条系统调用折叠边，请判断哪些边可能属于本次攻击路径。

判定原则：
1. 攻击者实现目标所依赖的上游和伴随活动都应保留（包括被攻击者利用的常见系统工具、Shell、网络外联、载荷写入、提权、持久化、信息收集、打包外泄、清痕等）。
2. 与本次攻击链路明显无关的例行系统后台活动（例如无关定时任务、例行系统状态查询、无关服务日常流量）应排除。
3. 信息不足以确认无关且存在攻击嫌疑时，宁可保留，不要误删真实攻击步骤。

输出格式：只输出一个合法 JSON 对象，不要代码块、不要额外解释：
{"keep": ["E1", "E5"], "reasons": {"E1": "简短理由（不超过40字）", "E5": "简短理由"}}
要求：
- keep 数组列出所有判定为攻击相关（应保留）的边编号；
- 未出现在 keep 中的编号默认视为无关并排除；
- 所有编号必须原样取自输入列表，不得编造；
- 若本批全部无关，输出 {"keep": [], "reasons": {}}。
"""


def load_all_scenarios() -> List[str]:
    data = json.loads(SCENARIOS_FILE.read_text(encoding="utf-8"))
    return list((data.get("scenarios") or {}).keys())


def _format_rel_time(edge: Dict[str, Any], ref_t: int) -> str:
    t = edge.get("first_time")
    if t is None:
        t = edge.get("time")
    if t is None or t == 0 or not ref_t:
        return "?"
    try:
        dt = (int(t) - int(ref_t)) / 1e9
        return f"{dt:+.1f}s"
    except (TypeError, ValueError):
        return "?"


def _poi_header(deps: Any) -> Tuple[str, int]:
    rec = deps.record
    poi_rows = list(getattr(rec, "poi_rows", None) or ())
    if not poi_rows:
        return "目标事件：未知", 0
    first = poi_rows[0]
    ref_t = min(
        (int(r.get("time")) for r in poi_rows if r.get("time") is not None and int(r.get("time")) > 0),
        default=0,
    )
    src = first.get("src") or ""
    sc = first.get("syscall") or ""
    dst = first.get("dst") or ""
    header = (
        f"## 本次调查任务\n"
        f"- 目标事件（POI）：{src} --{sc}--> {dst}（共 {len(poi_rows)} 次发生）\n"
        f"- 时间原点：{ref_t} ns（下方时间为相对目标事件的秒数，负号表示早于目标事件）\n"
    )
    return header, ref_t


def _format_edge_line(eid: str, edge: Dict[str, Any], ref_t: int) -> str:
    src = str(edge.get("src") or "")
    sc = str(edge.get("syscall") or "")
    dst = str(edge.get("dst") or "")
    src_label = str(edge.get("src_label") or "")
    dst_label = str(edge.get("dst_label") or "")
    inst = int(edge.get("instances") or len(edge.get("event_ids") or ()) or 1)
    nbytes = int(edge.get("bytes") or 0)
    t_str = _format_rel_time(edge, ref_t)
    args = str(edge.get("args") or "").strip()
    args_part = f" | args={args[:120]}" if args else ""
    return (
        f"{eid}: [{src_label}] {src} --{sc}--> [{dst_label}] {dst} "
        f"(次={inst}, 字节={nbytes}, 时间={t_str}{args_part})"
    )


def _prepare_stage12(scenario: str, out_path: Path) -> Tuple[PipelineContext, Tuple[Any, ...]]:
    cfg.load_dotenv()
    cfg_obj = PipelineConfig(
        variant="ablation_wo_bundling",
        use_motif_evidence=False,
        real_2hop=True,
        content_binding=False,
        split_evidence=False,
        anchor_pair_confirm=False,
        subgraph_evidence=False,
        structured_output=False,
    )
    fold_path = str(cfg.fold_library_dir() / f"{scenario}.json")
    rag_render.set_rules_enabled(False)
    rag_render.set_scenario(scenario)
    ctx = PipelineContext(
        scenario=scenario,
        fold_lib_path=fold_path,
        out_path=str(out_path),
        config=cfg_obj,
        score_triplets=True,
    )
    prepared = InvestigationRunner().prepare(ctx)
    return ctx, prepared


def run_one_scenario(
    scenario: str,
    *,
    out_dir: Path,
    batch_size: int,
    concurrency: int,
    skip_existing: bool,
    request_limit: int | None,
) -> Dict[str, Any]:
    sc_dir = out_dir / scenario
    report_path = sc_dir / "report.json"
    gt_path = REPO_ROOT / "groundtruth" / "sysdig" / "subgraph" / f"{scenario}.groundtruth.json"

    if report_path.is_file() and skip_existing:
        ev = scorer.evaluate(str(report_path), str(gt_path), scenario=scenario)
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
            "llm_request_attempts": int(st.get("llm_request_attempts") or 0),
            "llm_tokens_in": tin,
            "llm_tokens_out": tout,
            "llm_tokens_total": tin + tout,
            "elapsed_seconds": round(float(st.get("elapsed_seconds") or 0.0), 3),
            "confirmed_count": int(st.get("confirmed_count") or 0),
            "unexcluded_count": int(st.get("unexcluded_count") or 0),
            "retained_count": int(st.get("retained_count") or len(data.get("edges") or [])),
            "excluded_count": int(st.get("excluded_count") or len(data.get("excluded") or [])),
            "variant": "ablation_wo_bundling",
        }

    if report_path.exists():
        raise FileExistsError(
            f"目标报告已存在（如需复用请加 --skip-existing，或更换 --out-dir）：{report_path}"
        )

    sc_dir.mkdir(parents=True, exist_ok=True)
    batches_dir = sc_dir / "batches"
    batches_dir.mkdir(parents=True, exist_ok=True)
    calls_log = sc_dir / "calls.jsonl"

    t0 = time.time()
    ctx, prepared = _prepare_stage12(scenario, report_path)
    try:
        ctx.t0 = t0
        ctx.budget.request_limit = request_limit
        (
            deps,
            final_confirmed,
            anchor_keys,
            pool,
            _tf,
            rule_lib_tuple,
            clean_unexcluded,
            pruned_background,
            _rule_evidence_map,
            ambiguous_candidates,
        ) = prepared

        # 确定性排序，确保切批可复现
        ordered = sorted(
            ambiguous_candidates,
            key=lambda e: (str(e.get("src") or ""), str(e.get("syscall") or ""), str(e.get("dst") or "")),
        )
        header, ref_t = _poi_header(deps)
        n_batches = math.ceil(len(ordered) / batch_size) if ordered else 0
        print(
            f"[{time.strftime('%H:%M:%S')}] >>> [wo_bundling] {scenario}: "
            f"候选边={len(ordered):,}，批大小={batch_size}，总批次={n_batches}，并发={concurrency}",
            flush=True,
        )

        model = make_model()
        cb = BudgetCallback(ctx.budget, node="flat_edge_judge")
        log_lock = threading.Lock()

        def _judge_batch(b_idx: int) -> Dict[str, Any]:
            ckpt = batches_dir / f"batch_{b_idx:04d}.json"
            chunk = ordered[b_idx * batch_size : (b_idx + 1) * batch_size]
            if ckpt.is_file():
                cached = json.loads(ckpt.read_text(encoding="utf-8"))
                if int(cached.get("size") or 0) == len(chunk) and cached.get("ok"):
                    # 恢复断点时累加已记录的 token 与调用计数
                    ctx.budget.charge(
                        "flat_edge_judge",
                        int(cached.get("tokens_in") or 0),
                        int(cached.get("tokens_out") or 0),
                        float(cached.get("ms") or 0.0),
                        ok=True,
                    )
                    ctx.budget.request_attempts += 1
                    return cached

            lines = [header, f"## 第 {b_idx + 1}/{n_batches} 批待判边（共 {len(chunk)} 条）"]
            valid_ids: set[str] = set()
            for j, edge in enumerate(chunk, 1):
                eid = f"E{j}"
                valid_ids.add(eid)
                lines.append(_format_edge_line(eid, edge, ref_t))
            user_prompt = "\n".join(lines)

            before_in = ctx.budget.tokens_in
            before_out = ctx.budget.tokens_out
            bt0 = time.perf_counter()
            parsed = call_json(
                model,
                FLAT_SYSTEM_PROMPT,
                user_prompt,
                config={"callbacks": [cb]},
                role="flat_edge_judge",
                request_budget=ctx.budget,
            )
            ms = (time.perf_counter() - bt0) * 1000.0
            ok = bool(parsed.get("_raw_ok"))
            keep_ids: List[str] = []
            reasons: Dict[str, str] = {}
            if ok:
                raw_keep = parsed.get("keep")
                if isinstance(raw_keep, list):
                    keep_ids = [str(x).strip() for x in raw_keep if str(x).strip() in valid_ids]
                raw_reasons = parsed.get("reasons")
                if isinstance(raw_reasons, dict):
                    reasons = {
                        str(k).strip(): str(v)[:120]
                        for k, v in raw_reasons.items()
                        if str(k).strip() in valid_ids
                    }

            rec = {
                "batch_index": b_idx,
                "size": len(chunk),
                "ok": ok,
                "keep": keep_ids,
                "reasons": reasons,
                "error": str(parsed.get("_error") or ""),
                "ms": round(ms, 1),
                "tokens_in": max(0, ctx.budget.tokens_in - before_in),
                "tokens_out": max(0, ctx.budget.tokens_out - before_out),
            }
            if ok:
                ckpt.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            with log_lock:
                with calls_log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            return rec

        batch_results: Dict[int, Dict[str, Any]] = {}
        if n_batches > 0:
            done_cnt = 0
            with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool_ex:
                futs = {pool_ex.submit(_judge_batch, i): i for i in range(n_batches)}
                for fut in as_completed(futs):
                    b_idx = futs[fut]
                    batch_results[b_idx] = fut.result()
                    done_cnt += 1
                    if done_cnt % 10 == 0 or done_cnt == n_batches:
                        print(
                            f"[{time.strftime('%H:%M:%S')}] [wo_bundling] {scenario} 进度: "
                            f"{done_cnt}/{n_batches} 批 | tokens={ctx.budget.tokens_total:,}",
                            flush=True,
                        )

        llm_confirmed: List[Dict[str, Any]] = []
        excluded_edges: List[Dict[str, Any]] = []
        remaining_ambiguous: List[Dict[str, Any]] = []

        for b_idx in range(n_batches):
            chunk = ordered[b_idx * batch_size : (b_idx + 1) * batch_size]
            res = batch_results[b_idx]
            if not res.get("ok"):
                for edge in chunk:
                    e_copy = dict(edge)
                    e_copy["verdict"] = "unknown"
                    e_copy["origin"] = "kept"
                    e_copy["decision_source"] = "llm_flat_error"
                    e_copy["reason"] = f"无聚合直判批次失败保守保留: {res.get('error', '')}"
                    remaining_ambiguous.append(e_copy)
                continue
            keep_set = set(res.get("keep") or ())
            reasons = res.get("reasons") or {}
            for j, edge in enumerate(chunk, 1):
                eid = f"E{j}"
                e_copy = dict(edge)
                if eid in keep_set:
                    rsn = reasons.get(eid) or "无聚合直判判定与攻击相关"
                    e_copy["verdict"] = "all"
                    e_copy["origin"] = "confirmed"
                    e_copy["decision_source"] = "llm_flat_keep"
                    e_copy["verdict_reason"] = rsn
                    e_copy["reason"] = rsn
                    llm_confirmed.append(e_copy)
                else:
                    e_copy["verdict"] = "none"
                    e_copy["origin"] = "excluded"
                    e_copy["decision_source"] = "llm_flat_drop"
                    e_copy["reason"] = "无聚合直判判定与攻击无关"
                    excluded_edges.append(e_copy)

        # 复用与主线完全相同的阶段 5-7 后处理与评分
        purified_confirmed, unpromoted_ambiguous = s5_causal_heal.run(
            llm_confirmed, final_confirmed, clean_unexcluded, excluded_edges, anchor_keys
        )
        final_confirmed_map, debris_pruned, final_unexcluded, final_excluded = s6_pruning.run(
            ctx,
            purified_confirmed,
            pool,
            unpromoted_ambiguous,
            pruned_background,
            remaining_ambiguous,
            excluded_edges,
        )
        final_confirmed_map, final_unexcluded, temporal_removed, temporal_stats = (
            temporal_pruning.run_bidirectional(deps, final_confirmed_map, final_unexcluded)
        )
        final_excluded.extend(temporal_removed)

        _patterns, _admitted, audit, _role_cuts = rule_lib_tuple
        ev = s7_reporting.run(
            ctx,
            final_confirmed_map=final_confirmed_map,
            final_unexcluded=final_unexcluded,
            final_excluded=final_excluded,
            pruned_background=pruned_background,
            ambiguous_candidates=ambiguous_candidates,
            llm_confirmed=llm_confirmed,
            debris_pruned=debris_pruned,
            audit_dict=audit,
            temporal_stats=temporal_stats,
            deps=deps,
        )
        return {
            "scenario": scenario,
            "report_path": str(report_path),
            "steps_hit": int(ev["steps_hit"]),
            "steps_total": int(ev["steps_total"]),
            "recall": float(ev["recall"]),
            "correct_edges": int(ev["correct_edges"]),
            "reported_triples": int(ev["reported_triples"]),
            "precision": float(ev["precision"]),
            "llm_calls": int(ctx.budget.calls),
            "llm_request_attempts": int(ctx.budget.request_attempts),
            "llm_tokens_in": int(ctx.budget.tokens_in),
            "llm_tokens_out": int(ctx.budget.tokens_out),
            "llm_tokens_total": int(ctx.budget.tokens_total),
            "elapsed_seconds": round(float(ev["elapsed"]), 3),
            "confirmed_count": len(final_confirmed_map),
            "unexcluded_count": len(final_unexcluded),
            "retained_count": int(ev["retained_edges"]),
            "excluded_count": len(final_excluded),
            "variant": "ablation_wo_bundling",
        }
    finally:
        rag_render.close()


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
    parser.add_argument("--batch-size", type=int, default=200, help="每批送入大模型的单边条数（默认 200）")
    parser.add_argument("--concurrency", type=int, default=None, help="并发请求数（默认读取 navigator.toml）")
    parser.add_argument("--skip-existing", action="store_true", help="跳过已有 report.json 的场景并纳入汇总")
    parser.add_argument("--request-limit", type=int, default=None, help="可选单场景模型请求上限（默认不限）")
    parser.add_argument("--preflight", action="store_true", help="零 LLM 调用预检：统计每个场景经阶段 1-2 后的真实候选边数与批次数")
    args = parser.parse_args()

    all_scenarios = load_all_scenarios()
    scenarios = args.scenarios or all_scenarios
    unknown = [s for s in scenarios if s not in all_scenarios]
    if unknown:
        raise SystemExit(f"未知场景名：{unknown}")

    if args.preflight:
        tot_cand = 0
        tot_batches = 0
        for sc in scenarios:
            _ctx, prepared = _prepare_stage12(sc, Path("tmp_preflight.json"))
            try:
                ambiguous = prepared[-1]
                n_cand = len(ambiguous)
                n_bat = math.ceil(n_cand / args.batch_size) if n_cand else 0
                tot_cand += n_cand
                tot_batches += n_bat
                print(
                    f"FLAT_PREFLIGHT scenario={sc:40s} candidates={n_cand:7,d} "
                    f"batches({args.batch_size})={n_bat:4d} requests_sent=0",
                    flush=True,
                )
            finally:
                rag_render.close()
        print(
            f"FLAT_PREFLIGHT TOTAL scenarios={len(scenarios)} candidates={tot_cand:,} "
            f"batches({args.batch_size})={tot_batches} requests_sent=0",
            flush=True,
        )
        return 0

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    concurrency = args.concurrency if args.concurrency is not None else cfg.max_concurrency()

    rows: List[Dict[str, Any]] = []
    for sc in scenarios:
        row = run_one_scenario(
            sc,
            out_dir=out_dir,
            batch_size=args.batch_size,
            concurrency=concurrency,
            skip_existing=args.skip_existing,
            request_limit=args.request_limit,
        )
        rows.append(row)
        summary = {
            "variant": "wo_bundling",
            "batch_size": args.batch_size,
            "scoring_protocol": scorer.rm.SCORING_PROTOCOL,
            "results": rows,
            "micro": _aggregate(rows),
        }
        (out_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    micro = _aggregate(rows)
    print(
        f"\n[wo_bundling 汇总] 场景={micro['scenarios']} | "
        f"召回={micro['recall']*100:.2f}% ({micro['steps_hit']}/{micro['steps_total']}) | "
        f"查准={micro['precision']*100:.2f}% ({micro['correct_edges']}/{micro['reported_triples']}) | "
        f"调用={micro['llm_calls']} | Token={micro['llm_tokens_total']:,} | 耗时={micro['total_elapsed_seconds']:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
