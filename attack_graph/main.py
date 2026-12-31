"""单场景 CLI：完整调查流程与统一单库双向神经符号规则引擎。"""
from __future__ import annotations

import argparse
import json
from math import ceil
from pathlib import Path
import sys
import time
from uuid import uuid4

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import config_loader as cfg  # noqa: E402
from models import PipelineConfig, PipelineContext  # noqa: E402
from bundle_judge import judge as judge_mod  # noqa: E402
from bundle_judge.clustering import build_levels  # noqa: E402
from pipeline import InvestigationRunner  # noqa: E402


def _configure_pipeline(*, no_rules: bool = False, kb_mode: str = "full") -> PipelineConfig:
    judge_mod.BUNDLE_SYSTEM = cfg.render_prompt(
        "system_judge.md", REASON_MAX_CHARS=str(cfg.reason_max_chars())
    )
    if no_rules:
        variant = "nsre_v2_no_rules"
    elif kb_mode == "universal":
        variant = "nsre_v2_universal"
    else:
        variant = "nsre_v2_hier"
    return PipelineConfig(
        variant=variant,
        rules_enabled=not no_rules,
        kb_mode=kb_mode,
    )


def _score_report(ctx: PipelineContext, summary: dict) -> dict:
    """命令行入口显式触发官方三元组评分（评测工具只在入口层调用）。"""
    tools_dir = REPO_ROOT / "tools"
    if str(tools_dir) not in sys.path:
        sys.path.insert(0, str(tools_dir))
    import score_report_product as scorer  # noqa: E402
    gt_path = str(cfg.REPO_ROOT / f"groundtruth/sysdig/subgraph/{ctx.scenario}.groundtruth.json")
    try:
        ev = scorer.evaluate(ctx.out_path, gt_path, scenario=ctx.scenario)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"未找到 Sysdig 子图标注 {gt_path}；如运行 DARPA 等外部数据集，"
            f"请传入 --external-event-scoring 后使用 tools/score_report_product.py 配合对应数据集 GT 评分"
        ) from exc
    elapsed = float(summary.get("elapsed") or 0.0)
    print(
        f"[{time.strftime('%H:%M:%S')}] <<< 完成场景: {ctx.scenario} | "
        f"召回: {ev['recall'] * 100:.1f}% ({ev['steps_hit']}/{ev['steps_total']}) | "
        f"查准: {ev['precision'] * 100:.1f}% ({ev['correct_edges']}/{ev['reported_triples']}) | "
        f"保留边数: {summary.get('retained_edges')}，其中确认 {summary.get('confirmed_edges')} | "
        f"耗时: {elapsed:.1f}s | LLM调用: {summary.get('llm_calls')}次"
    )
    return {
        **summary,
        "scoring_protocol": scorer.rm.SCORING_PROTOCOL,
        "recall": ev["recall"],
        "steps_hit": ev["steps_hit"],
        "steps_total": ev["steps_total"],
        "must_hit": ev["must_hits"],
        "must_total": ev["gt_edges"],
        "rules_hit": ev["rule_hits"],
        "rules_total": ev["rules_total"],
        "precision": ev["precision"],
        "correct_edges": ev["correct_edges"],
        "reported_triples": ev["reported_triples"],
    }


def run_scenario(
    scenario: str,
    *,
    output: str | None = None,
    kb: str | None = None,
    kb_mode: str = "full",
    scenarios_file: str | None = None,
    replay_trace: str | None = None,
    resume_trace: str | None = None,
    request_limit: int | None = None,
    score_triplets: bool = True,
    no_rules: bool = False,
) -> dict:
    """执行一个场景的正式调查。"""
    if resume_trace and (replay_trace or not request_limit):
        raise ValueError("恢复判定需要明确的请求额度，且不能与离线重放一起启用")
    cfg.load_dotenv()
    if request_limit is not None and (request_limit <= 0 or cfg.llm_sdk_retries()):
        raise ValueError("请求预算模式需要正数上限，且接口 SDK 的内部重试必须关闭")
    cfg_obj = _configure_pipeline(no_rules=no_rules, kb_mode=kb_mode)
    kb_path = kb or str(cfg.rule_kb_path())
    out_path = (
        Path(output).resolve()
        if output
        else REPO_ROOT / "output" / "runs" / "attack-graph" / uuid4().hex / "report.json"
    )
    if any(
        out_path.is_relative_to((REPO_ROOT / "output" / directory).resolve())
        for directory in ("provenance-baseline", "experiment-runs/final-v1", "archives/attack-graph-baseline-legacy")
    ):
        raise ValueError("当次运行产物必须写到正式基线目录之外")
    if out_path.exists() or out_path.with_suffix(".trace.jsonl").exists():
        raise FileExistsError(f"报告或分析记录已存在，请使用新的输出路径：{out_path}")

    prev_scenarios = cfg.scenarios_path()
    if scenarios_file:
        cfg.use_scenarios_file(scenarios_file)
    try:
        ctx = PipelineContext(
            scenario=scenario,
            out_path=str(out_path),
            kb_path=kb_path,
            replay_trace=replay_trace,
            resume_trace=resume_trace,
            config=cfg_obj,
            score_triplets=score_triplets,
        )
        ctx.budget.request_limit = request_limit
        result = InvestigationRunner().run(ctx)
        if ctx.score_triplets:
            result = _score_report(ctx, result)
        return result
    finally:
        if scenarios_file:
            cfg.use_scenarios_file(prev_scenarios)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="attack_graph 单场景调查：统一双向神经符号规则引擎 + 三级束聚合"
    )
    parser.add_argument("--scenario", required=True, help="场景全名")
    parser.add_argument(
        "--output",
        default=None,
        help="输出报告（默认 output/runs/attack-graph/<运行编号>/report.json）",
    )
    parser.add_argument(
        "--kb",
        default=None,
        help="统一单文件知识库路径（默认 output/rule-kg/v2/knowledge_base.json，零留一折）",
    )
    parser.add_argument(
        "--scenarios-file",
        default=None,
        help=(
            "场景清单 JSON 路径（默认 attack_graph/config/scenarios.json；"
            "跑 DARPA E3/E5 可传 attack_graph/config/scenarios_darpa.json）"
        ),
    )
    parser.add_argument(
        "--kb-mode",
        choices=("full", "universal"),
        default="full",
        help="完整系统默认 full（通用规则和经验知识库）。universal 仅供显式消融，关闭经验库。",
    )
    parser.add_argument(
        "--replay-trace",
        default=None,
        help="从已有 .trace.jsonl 重放大模型判定，跳过真实 LLM 调用",
    )
    parser.add_argument(
        "--resume-trace",
        help="仅恢复之前成功且请求完全一致的批次，继续调用模型补齐剩余判定",
    )
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="执行候选抽取、前置良性快通道与分束准备，输出模型批次的结构上界（0 LLM 调用）",
    )
    parser.add_argument("--request-limit", type=int, help="模型请求达到上限即停止运行")
    parser.add_argument(
        "--external-event-scoring",
        action="store_true",
        help="保存原生调查结果，由调用方执行事件级评分",
    )
    parser.add_argument(
        "--no-rules",
        action="store_true",
        help="消融模式：完整关闭双向规则引擎的 4 个控制点，仅保留三级束聚合与后处理",
    )
    args = parser.parse_args()
    if args.resume_trace and (args.replay_trace or not args.request_limit):
        parser.error("--resume-trace 需要明确的 --request-limit，且不能和 --replay-trace 同时使用")
    if args.preflight:
        if args.output or args.replay_trace or args.resume_trace or args.request_limit is not None:
            parser.error("--preflight 不接受运行输出、重放或模型额度参数")
        cfg.load_dotenv()
        if args.scenarios_file:
            cfg.use_scenarios_file(args.scenarios_file)
        ctx = PipelineContext(
            scenario=args.scenario,
            out_path="",
            kb_path=args.kb or str(cfg.rule_kb_path()),
            config=_configure_pipeline(no_rules=args.no_rules, kb_mode=args.kb_mode),
        )
        prep = InvestigationRunner().prepare(ctx)
        if not prep.anchor_keys:
            raise RuntimeError(f"未能定位告警锚点：{args.scenario}")
        inv = prep.deps.record
        eligible, missing, keyer = judge_mod.prepare_grouping(inv, prep.ambiguous_candidates)
        levels = build_levels(eligible, inv.edges, keyer)
        batches = [ceil(len(level) / cfg.bundle_batch()) for level in levels]
        print("TRIPLET_PREFLIGHT " + json.dumps({
            "scenario": args.scenario,
            "rules_enabled": not args.no_rules,
            "kb_mode": "disabled" if args.no_rules else args.kb_mode,
            "kb": prep.controller.kb.summary_dict(args.scenario) if prep.controller.kb is not None else None,
            "candidate_edges_with_attack_motifs": sum(
                bool(item.attack_motifs) for item in prep.controller.assessments.values()
            ),
            "candidate_edges_with_benign_patterns": sum(
                item.empirical_benign is not None for item in prep.controller.assessments.values()
            ),
            "candidate_edges_with_prior_stats": sum(
                item.prior_stat is not None for item in prep.controller.assessments.values()
            ),
            "poi_instances": len(inv.poi_rows),
            "model": cfg.llm_model(),
            "credential_configured": bool(cfg.llm_api_key()),
            "fastpath_benign_pruned": len(prep.rule_fastpath_excluded),
            "judged_candidates": len(eligible),
            "unmatched_candidates": len(missing),
            "level_batches": batches,
            "estimated_first_level_batches": batches[0],
            "max_distinct_batches": sum(batches),
            "concurrency": cfg.max_concurrency(),
            "requests_sent": 0,
            "kb_in_sample_warning": bool(prep.controller.kb and prep.controller.kb.check_in_sample(args.scenario)),
        }, ensure_ascii=False))
        return 0
    result = run_scenario(
        args.scenario,
        output=args.output,
        kb=args.kb,
        kb_mode=args.kb_mode,
        scenarios_file=args.scenarios_file,
        replay_trace=args.replay_trace,
        resume_trace=args.resume_trace,
        request_limit=args.request_limit,
        score_triplets=not args.external_event_scoring,
        no_rules=args.no_rules,
    )
    print("RAG_RESULT " + json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
