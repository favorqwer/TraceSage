"""研究点二第三阶段全 10 场景端到端验证脚本（10 场景全量拟合验证口径，attack_path.run_phase3）。

单次加载 10 个场景后依次执行：
1. 派生阶段二边传播训练标签（prop_labels.py）；
2. 在 10 个场景上拟合静态贝叶斯网络参数（params.py：边传播模型 q_ij、式 2-21 链式似然表、漏项先验）；
3. 用拟合参数驱动模块一（candidate_paths.py）生成候选攻击路径与事件级因果无环图；
4. 在同一候选集与 eval_paths.py 按边严格评分口径下，统一对比：
   - BN_Full: 完整静态贝叶斯网络联合后验推理（式 2-22 ～ 2-26，一、二两层统一开启同束折减）
   - BN_StrictProd: 严格式（2-25）路径概率连乘对照
   - Ablation_NoBNMarginal: 去掉贝叶斯网络联合后验，退化为局部单节点观测
   - Ablation_NoPoiClamp: 去掉 X_poi=1 硬证据钳制
   - Ablation_DiscreteObs: 退回 27 格离散条件似然表（式 2-21）
   - Ablation_NoL2BundleDedup: 关闭第二层事件因果图跨节点同束折减
   - Baseline_LLMOnly: 纯研究点一大模型/确认语义均分排序基线
   - Baseline_WeightProp: 基于确认度与规则/字节权重的纯图路径排序基线（DEPIMPACT 思路）
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import pickle
import math
from pathlib import Path
import sys
import time
from tempfile import NamedTemporaryFile

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path._bridge import available_scenarios, baseline_events_path
from attack_path.dag import build_versioned_dag
from attack_path.loader import ScenarioEvents, load_scenario_events
from attack_path.path_gt import load_path_gt
from attack_path.preprocess import preprocess_scenario
from attack_path.bn_inference import BNInferenceConfig, run_bn_inference
from attack_path.candidate_paths import (
    CandidateGenConfig,
    ExtractedCandidatePath,
    generate_candidate_paths,
)
from attack_path.eval_paths import (
    CandidatePath,
    evaluate_scenario_paths,
    summarize_with_break_stratification,
)
from attack_path.features import extract_node_observation
from attack_path.params import fit_bn_parameters, load_bn_params, save_bn_params
from attack_path.prop_labels import derive_edge_prop_labels


def _baseline_llm_only(dag, candidates: tuple[ExtractedCandidatePath, ...]) -> list[CandidatePath]:
    """纯大模型/语义判定排序基线：仅按路径上研究点一语义等级 s_i 均值与确认比例降序排序。"""
    out = []
    for c in candidates:
        scores = []
        for oid in c.op_edge_ids:
            obs = extract_node_observation(dag, dag.edges[oid], None)
            scores.append(obs.s_semantic / 2.0)
        mean_s = sum(scores) / max(1, len(scores))
        out.append(CandidatePath(c.candidate_id, mean_s, c.kernel_event_ids, c.op_edge_ids, "llm_only"))
    return out


def _baseline_weight_prop(dag, candidates: tuple[ExtractedCandidatePath, ...]) -> list[CandidatePath]:
    """纯图边权重传播排序基线（DEPIMPACT 思路）：按边确认度 + 规则 LR + 字节对数权重平均排序。"""
    out = []
    for c in candidates:
        ws = []
        for oid in c.op_edge_ids:
            ed = dag.edges[oid]
            w = 1.0 if ed.confirmed_count > 0 else 0.2
            max_lr = max((float(r.get("weighted_lr") or r.get("lr") or 0.0) for r in ed.rag_rules), default=0.0)
            w += min(1.5, math.log1p(max(0.0, max_lr)) * 0.4)
            w += min(0.5, math.log1p(max(0, int(ed.total_bytes))) * 0.03)
            ws.append(w)
        # 几何平均避免长路径单纯求和膨胀
        geom = math.exp(sum(math.log(max(1e-6, x)) for x in ws) / max(1, len(ws)))
        out.append(CandidatePath(c.candidate_id, geom, c.kernel_event_ids, c.op_edge_ids, "weight_prop"))
    return out


def _fingerprint(paths) -> str:
    fingerprint = hashlib.sha256()
    for path in sorted(paths):
        fingerprint.update(os.fsencode(path.resolve()) + b"\0")
        with path.open("rb") as stream:
            fingerprint.update(hashlib.file_digest(stream, "sha256").digest())
    return fingerprint.hexdigest()


def _load_phase1_inputs(events_path: Path, path_gt: Path, subgraph_gt: Path, cache_dir: Path | None, code_id: str):
    input_paths = (events_path, path_gt, subgraph_gt)
    if cache_dir is not None:
        input_id = _fingerprint(input_paths)
        target = cache_dir / f"{events_path.name}.{code_id}.{input_id}.pkl"
        if target.is_file():
            with target.open("rb") as stream:
                return pickle.load(stream), True

    raw = load_scenario_events(events_path)
    dag = build_versioned_dag(preprocess_scenario(raw))
    pgt = load_path_gt(path_gt)
    labels = derive_edge_prop_labels(dag, raw, pgt, subgraph_gt_path=subgraph_gt)
    retained = {rid for edge in dag.edges.values() if edge.edge_kind == "op" for rid in edge.raw_event_ids}
    slim_raw = ScenarioEvents(raw.scenario, raw.database, raw.poi_events,
                              tuple(ev for ev in raw.events if ev.id in retained), raw.entities, raw.stats)
    result = (slim_raw, dag, pgt, labels)

    if cache_dir is not None:
        if input_id != _fingerprint(input_paths):
            raise RuntimeError(f"构图期间输入发生变化：{events_path}")
        cache_dir.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=cache_dir, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                pickle.dump(result, stream, protocol=pickle.HIGHEST_PROTOCOL)
                stream.close()
                temporary.replace(target)
            finally:
                stream.close()
                temporary.unlink(missing_ok=True)
    return result, False


def run_full_bn(dag, params):
    """生成并推理 BN_Full 候选，返回产物与两步耗时。"""
    started = time.perf_counter()
    generated = generate_candidate_paths(dag, config=CandidateGenConfig(max_candidates=360, max_op_hops=45), params=params)
    gen_seconds = time.perf_counter() - started
    started = time.perf_counter()
    inferred = run_bn_inference(
        dag, generated.event_graph, generated.candidates, params,
        config=BNInferenceConfig(
            method="auto", scoring_mode="bn_posterior",
            clamp_poi=True, use_rich_obs=True, use_bn_marginals=True, bundle_dedup=True,
        ),
    )
    return generated, inferred, gen_seconds, time.perf_counter() - started


def main() -> None:
    parser = argparse.ArgumentParser(description="运行十场景第三阶段验证")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "tmp/rp2_runs")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true", help="从原始输入完整重建（默认）")
    mode.add_argument("--reuse-cache", action="store_true", help="允许复用经过代码和输入指纹校验的场景缓存")
    model_io = parser.add_mutually_exclusive_group()
    model_io.add_argument("--load-model", type=Path, default=None, help="直接加载已保存模型文件进行评测（跳过拟合）")
    model_io.add_argument("--save-model", type=Path, default=None, help="拟合完成后将模型参数保存至指定路径")
    args = parser.parse_args()
    t0 = time.perf_counter()
    scenarios = available_scenarios()
    loaded = []
    cache_dir = args.output_dir / "phase1_cache" if args.reuse_cache else None
    sources = [*REPO_ROOT.glob("attack_path/*.py"), *REPO_ROOT.glob("attack_graph/**/*.py"),
               *REPO_ROOT.glob("attack_graph/config/*.*")]
    code_id = _fingerprint([path for path in sources if path.is_file()]) if cache_dir else ""

    print("步骤 1/3：加载 10 场景并构建阶段一 VersionedDAG 与边传播标签...", flush=True)
    for idx, sc in enumerate(scenarios, start=1):
        ts = time.perf_counter()
        (raw, dag, pgt, pl), reused = _load_phase1_inputs(
            baseline_events_path(sc), REPO_ROOT / "groundtruth" / "sysdig" / "path" / f"{sc}.path_gt.json",
            REPO_ROOT / "groundtruth" / "sysdig" / "subgraph" / f"{sc}.groundtruth.json", cache_dir, code_id,
        )
        gc.collect()
        loaded.append((sc, raw, dag, pgt, pl))
        source = "缓存" if reused else "重建"
        print(f"  [{idx:2d}/{len(scenarios)}] {sc:38s} | {source} | OpE={dag.stats.op_edges:5d} | pos={pl.positive_count:3d} neg={pl.confirmed_negative_count:4d} | {time.perf_counter()-ts:.1f}s", flush=True)

    if args.load_model is not None:
        tf = time.perf_counter()
        params = load_bn_params(args.load_model)
        print(f"\n步骤 2/3：已直接加载模型 {args.load_model}（耗时 {time.perf_counter()-tf:.3f}s）：{params.fit_stats}", flush=True)
    else:
        print("\n步骤 2/3：在全部 10 场景上拟合静态贝叶斯网络参数（全量拟合验证口径）...", flush=True)
        tf = time.perf_counter()
        params = fit_bn_parameters([(dag, pl) for _, _, dag, _, pl in loaded], l2_eta=1.0)
        print(f"  参数拟合完成（耗时 {time.perf_counter()-tf:.2f}s）：{params.fit_stats}", flush=True)
        if args.save_model is not None:
            saved = save_bn_params(params, args.save_model, metadata={"training_scenarios": scenarios})
            print(f"  已保存拟合模型：{saved}", flush=True)
    print("  各操作类型截距 theta_r：", {k: round(v, 3) for k, v in params.theta_by_op.items()})
    print(f"  {len(params.beta)} 维边特征权重 beta：", [round(v, 3) for v in params.beta])

    print("\n步骤 3/3：用拟合参数生成候选路径，运行静态贝叶斯网络联合推理及基线/消融对比...", flush=True)
    methods = (
        "BN_Full",
        "BN_StrictProd",
        "Ablation_NoBNMarginal",
        "Ablation_NoPoiClamp",
        "Ablation_DiscreteObs",
        "Ablation_NoL2BundleDedup",
        "Baseline_LLMOnly",
        "Baseline_WeightProp",
    )
    eval_by_method: dict[str, list] = {m: [] for m in methods}
    eval_by_method_80: dict[str, list] = {m: [] for m in methods}
    per_scenario_details = []

    for sc, raw, dag, pgt, _ in loaded:
        # 1. BN_Full（完整全图静态贝叶斯网络：一二两层统一开启同束折减 + 64 维连续似然 + X_poi=1 钳制 + 均衡绕行补全）
        gen, bn_full, gen_s, bn_s = run_full_bn(dag, params)
        ev_bn = evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_full.scored_paths], raw=raw, dag=dag, latency_s=gen_s + bn_s)
        eval_by_method["BN_Full"].append(ev_bn)
        eval_by_method_80["BN_Full"].append(evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_full.scored_paths], raw=raw, dag=dag, latency_s=gen_s + bn_s, min_key_step_recall=0.80))

        # 2. BN_StrictProd（原式 2-25 概率连乘对照）
        ti = time.perf_counter()
        bn_sp = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(
                method="auto", scoring_mode="strict_product",
                clamp_poi=True, use_rich_obs=True, bundle_dedup=True,
            ),
        )
        eval_by_method["BN_StrictProd"].append(
            evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_sp.scored_paths], raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        # 3. Ablation_NoBNMarginal（去掉贝叶斯网络联合后验，退化为局部单节点观测）
        ti = time.perf_counter()
        bn_nm = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(
                method="auto", scoring_mode="bn_posterior",
                clamp_poi=True, use_rich_obs=True, use_bn_marginals=False, bundle_dedup=True,
            ),
        )
        eval_by_method["Ablation_NoBNMarginal"].append(
            evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_nm.scored_paths], raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        # 4. Ablation_NoPoiClamp（去掉 X_poi=1 硬证据钳制）
        ti = time.perf_counter()
        bn_nc = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(
                method="auto", scoring_mode="bn_posterior",
                clamp_poi=False, use_rich_obs=True, use_bn_marginals=True, bundle_dedup=True,
            ),
        )
        eval_by_method["Ablation_NoPoiClamp"].append(
            evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_nc.scored_paths], raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        # 5. Ablation_DiscreteObs（退回原 27 格粗糙离散观测似然表）
        ti = time.perf_counter()
        bn_do = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(
                method="auto", scoring_mode="bn_posterior",
                clamp_poi=True, use_rich_obs=False, use_bn_marginals=True, bundle_dedup=True,
            ),
        )
        eval_by_method["Ablation_DiscreteObs"].append(
            evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_do.scored_paths], raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        # 6. Ablation_NoL2BundleDedup（关闭第二层事件图同束去重折减的消融对照）
        ti = time.perf_counter()
        bn_nb = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(
                method="auto", scoring_mode="bn_posterior",
                clamp_poi=True, use_rich_obs=True, use_bn_marginals=True, bundle_dedup=False,
            ),
        )
        eval_by_method["Ablation_NoL2BundleDedup"].append(
            evaluate_scenario_paths(pgt, [sp.to_eval_candidate() for sp in bn_nb.scored_paths], raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        # 7. Baseline_LLMOnly
        ti = time.perf_counter()
        c_llm = _baseline_llm_only(dag, gen.candidates)
        eval_by_method["Baseline_LLMOnly"].append(
            evaluate_scenario_paths(pgt, c_llm, raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        # 8. Baseline_WeightProp
        ti = time.perf_counter()
        c_wp = _baseline_weight_prop(dag, gen.candidates)
        eval_by_method["Baseline_WeightProp"].append(
            evaluate_scenario_paths(pgt, c_wp, raw=raw, dag=dag, latency_s=gen_s + (time.perf_counter() - ti))
        )

        print(
            f"  {sc:38s} | cands={len(gen.candidates):3d} EGraph=({len(gen.event_graph.event_nodes):3d}N,{len(gen.event_graph.causal_edges):3d}E) "
            f"| prim_cov={'Y' if ev_bn.primary_covered else 'N'} any_cov={'Y' if ev_bn.any_true_covered else 'N'} "
            f"| BN_Full(prim_rk={ev_bn.first_primary_rank}, any_rk={ev_bn.first_any_rank}, {bn_full.method_used}, ESS={bn_full.effective_sample_size:.0f}) "
            f"| gen={gen_s:.2f}s bn={bn_s:.2f}s",
            flush=True,
        )
        per_scenario_details.append({
            "scenario": sc,
            "candidates": len(gen.candidates),
            "event_nodes": len(gen.event_graph.event_nodes),
            "event_edges": len(gen.event_graph.causal_edges),
            "primary_covered": ev_bn.primary_covered,
            "any_true_covered": ev_bn.any_true_covered,
            "bn_full_first_primary_rank": ev_bn.first_primary_rank,
            "bn_full_first_any_rank": ev_bn.first_any_rank,
            "bn_method": bn_full.method_used,
            "ess": bn_full.effective_sample_size,
            "gen_s": round(gen_s, 4),
            "bn_s": round(bn_s, 4),
        })

    print(f"\n=== 10 场景全量拟合验证：多方法分层汇总（complete_no_break, n={len(loaded)} 可达场景） ===")
    summary_dump = {}
    for m in methods:
        strat = summarize_with_break_stratification(eval_by_method[m])
        summary_dump[m] = {
            k: {
                "n": v.num_scenarios,
                "stage1_prim_cov": round(v.stage1_primary_covered_rate, 4),
                "stage1_any_cov": round(v.stage1_any_covered_rate, 4),
                "hit1_prim": round(v.hit_at_1_primary, 4),
                "hit3_prim": round(v.hit_at_3_primary, 4),
                "hit5_prim": round(v.hit_at_5_primary, 4),
                "hit10_prim": round(v.hit_at_10_primary, 4),
                "hit1_any": round(v.hit_at_1_any, 4),
                "hit5_any": round(v.hit_at_5_any, 4),
                "mrr_prim": round(v.mrr_primary, 4),
                "mrr_any": round(v.mrr_any, 4),
                "fp5": round(v.mean_fp_rate_at_5, 4),
                "latency_s": round(v.mean_latency_s, 4),
            }
            for k, v in strat.items()
        }
        v = strat["complete_no_break"]
        print(
            f"  {m:24s} | cov(P/A)={v.stage1_primary_covered_rate:.2f}/{v.stage1_any_covered_rate:.2f} "
            f"| Hit@1/3/5/10(P)={v.hit_at_1_primary:.2f}/{v.hit_at_3_primary:.2f}/{v.hit_at_5_primary:.2f}/{v.hit_at_10_primary:.2f} "
            f"| MRR(P/A)={v.mrr_primary:.3f}/{v.mrr_any:.3f} | FP@5={v.mean_fp_rate_at_5:.2f} | t={v.mean_latency_s:.3f}s"
        )

    out_path = args.output_dir / "phase3_10scenarios_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "mode": "full_10_scenario_fit_verification",
                "total_seconds": round(time.perf_counter() - t0, 2),
                "fit_stats": params.fit_stats,
                "theta_by_op": {k: round(v, 4) for k, v in params.theta_by_op.items()},
                "beta": [round(v, 4) for v in params.beta],
                "summary": summary_dump,
                "scenarios": per_scenario_details,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    st80 = summarize_with_break_stratification(eval_by_method_80["BN_Full"])["complete_no_break"]
    print(f"\n=== 辅助观测（BN_Full，关键步覆盖 >=80% 且精确命中 POI，n={st80.num_scenarios}）===")
    print(f"  BN_Full (>=80% steps) | cov(P)={st80.stage1_primary_covered_rate:.2f} | Hit@1/3/5/10(P)={st80.hit_at_1_primary:.2f}/{st80.hit_at_3_primary:.2f}/{st80.hit_at_5_primary:.2f}/{st80.hit_at_10_primary:.2f} | MRR(P)={st80.mrr_primary:.3f}")
    print(f"\n完整实验结果已保存至 {out_path}，总耗时 {time.perf_counter()-t0:.2f}s")


if __name__ == "__main__":
    main()
