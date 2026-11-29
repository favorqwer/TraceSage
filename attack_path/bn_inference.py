"""研究点二第三阶段模块四：静态贝叶斯网络全图信念传播、增量加速联合推理、后验重解码与路径评分。

核心架构（全流程闭环由静态贝叶斯网络概率图模型驱动）：
1. 第一层全图静态贝叶斯信念传播（infer_full_dag_bn_posteriors）：
   直接在阶段一 VersionedDAG 上构建实体-操作因子图，固定硬证据 X_poi = 1，
   通过阻尼双向信念传播（前向 Noisy-OR 因果传播 + 后向反向诊断解释归因），
   O(T*(|V|+|E|)) 算出全图每条操作边的后验概率 P(X_e=1 | O, X_poi=1) 及 state_carry 衰减概率。
2. 第二层共享事件图增量加速静态贝叶斯联合推理（run_bn_inference）：
   - 隐变量：节点攻击状态 X_i ∈ {0, 1} 与因果边传播状态 Z_{ij} ∈ {0, 1}；
   - 硬证据钳制：默认固定 X_poi = 1；
   - 三套数学同构引擎：精确枚举（exact）、观测倾斜重要性采样（importance_sampling）、
     增量缓存多链折叠吉布斯采样（collapsed_gibbs，复杂度降至 O(|F|)，64 链 × 60 轮）；
   - 同步输出节点边缘后验 P(X_i=1 | O, X_poi=1) 与精确边传播联合后验 P(Z_{ij}=1 | O, X_poi=1)。
3. 第三层事件级因果图静态贝叶斯最大后验重解码（_redecode_event_graph_paths）：
   利用已算出的节点联合后验与边传播联合后验，在百节点级无环事件图 G_a^E 上 5ms 内执行
   多档最大后验收益 DP 与未覆盖高后验节点锚点双向拼接，把分散在不同候选中的高后验边闭环整合为完整路径。
4. 第四层纯静态贝叶斯联合后验评分 + 入口感知 MMR 重排：
   融合边传播联合后验对数均值、长度归一化路径联合后验 (1/L)*log S(p)、饱和正证据增益与入口先验，
   对同入口高度相似变体强去重、对不同入口竞争假设温和保留。
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
import math
from typing import Optional

import numpy as np

from attack_path.dag import VersionedDAG
from attack_path.candidate_paths import (
    EventCausalGraph,
    ExtractedCandidatePath,
    state_carry_path,
)
from attack_path.eval_paths import CandidatePath
from attack_path.features import (
    DAGGraphContext,
    analyze_path_dataflow_and_support,
    classify_entry_node,
    compute_bn_logit_reward,
    edge_file_role,
    extract_node_observation,
    is_file_write_edge,
)
from attack_path.params import LearnedBNParams, carry_transition_prob


def _sigmoid(x: float) -> float:
    if x >= 0.0:
        z = math.exp(-min(x, 35.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -35.0))
    return z / (1.0 + z)


def _logit(p: float) -> float:
    pc = max(1e-6, min(1.0 - 1e-6, p))
    return math.log(pc / (1.0 - pc))


@dataclass(frozen=True)
class FullDAGBPResult:
    """第一层全图静态贝叶斯信念传播输出结果。"""

    op_posteriors: dict[str, float]  # op_edge_id -> P(X_e=1 | O, X_poi=1)
    node_posteriors: dict[str, float]  # version_node_id -> P(S_v=1 | O, X_poi=1)
    carry_trans_probs: dict[str, float]  # carry_edge_id -> q_carry(dv, dt)
    op_obs_log_lr: dict[str, float]  # op_edge_id -> calibrated logLR
    iterations: int


def infer_full_dag_bn_posteriors(
    dag: VersionedDAG,
    poi_edge_id: str,
    params: LearnedBNParams,
    *,
    ctx: Optional[DAGGraphContext] = None,
    reach_nodes: Optional[set[str]] = None,
    num_iters: int = 8,
    damping: float = 0.55,
    bundle_dedup: bool = True,
) -> FullDAGBPResult:
    """在 VersionedDAG 的 poi 反向可达子图上运行固定 X_poi=1 的静态贝叶斯网络双向信念传播。"""
    poi_edge = dag.edges[poi_edge_id]
    target_node = poi_edge.src_node_id

    if reach_nodes is None:
        reach_nodes = {target_node}
        q_bfs = deque([target_node])
        while q_bfs:
            cur = q_bfs.popleft()
            for ie in dag.in_edges.get(cur, ()):
                u = dag.edges[ie].src_node_id
                if u not in reach_nodes:
                    reach_nodes.add(u)
                    q_bfs.append(u)

    if ctx is None:
        ctx = DAGGraphContext(dag)

    topo_sub = [n for n in dag.topo_order if n in reach_nodes]
    if not topo_sub:
        topo_sub = list(reach_nodes)
    reach_set = set(topo_sub)

    sub_in_edges: dict[str, list[str]] = {n: [] for n in topo_sub}
    sub_out_edges: dict[str, list[str]] = {n: [] for n in topo_sub}
    op_eids: list[str] = []
    carry_trans: dict[str, float] = {}
    bundle_counts: Counter[str] = Counter()

    for n in topo_sub:
        for eid in dag.in_edges.get(n, ()):
            ed = dag.edges[eid]
            if ed.src_node_id in reach_set:
                sub_in_edges[n].append(eid)
                sub_out_edges[ed.src_node_id].append(eid)
                if ed.edge_kind == "op":
                    op_eids.append(eid)
                    if ed.llm_bundle_ids:
                        bundle_counts[ed.llm_bundle_ids[0]] += 1
                else:
                    sn = dag.nodes.get(ed.src_node_id)
                    dn = dag.nodes.get(ed.dst_node_id)
                    dv = max(1, (dn.version - sn.version) if (sn and dn) else 1)
                    dt = max(0, (dn.first_ns - sn.last_ns) if (sn and dn and dn.first_ns >= sn.last_ns) else 0)
                    tot_vers = ctx.entity_versions.get(sn.entity_id, 1) if sn is not None else 1
                    carry_trans[eid] = carry_transition_prob(dv, dt, entity_total_versions=tot_vers)

    ll0_map, ll1_map = _compute_op_node_likelihoods(
        dag,
        op_eids,
        params,
        ctx,
        bundle_dedup=bundle_dedup,
        use_rich=True,
        max_abs_logit=4.2,
        bundle_counts=bundle_counts,
    )
    op_log_lr: dict[str, float] = {eid: ll1_map[eid] - ll0_map[eid] for eid in op_eids}
    op_q: dict[str, float] = {
        eid: params.compute_edge_prop_q(dag, dag.edges[eid], dag.edges[eid], ctx=ctx, use_causal=True)
        for eid in op_eids
    }

    op_log_lr[poi_edge_id] = 10.0

    node_leak: dict[str, float] = {}
    for n in topo_sub:
        is_root = len(sub_in_edges[n]) == 0
        cat = classify_entry_node(dag, n) if is_root else "internal_op"
        node_leak[n] = params.leak_prob(cat, is_root=is_root)

    pi_node: dict[str, float] = {n: node_leak[n] for n in topo_sub}
    diag_node: dict[str, float] = {n: 0.0 for n in topo_sub}
    diag_node[target_node] = 10.0

    edge_fwd_contrib: dict[str, float] = {}
    op_prior_p: dict[str, float] = {}

    for _ in range(max(1, num_iters)):
        node_prod_no: dict[str, float] = {}
        for n in topo_sub:
            in_list = sub_in_edges[n]
            if not in_list:
                pi_node[n] = node_leak[n]
                node_prod_no[n] = 1.0 - node_leak[n]
                continue
            prod_no = 1.0 - node_leak[n]
            for eid in in_list:
                ed = dag.edges[eid]
                u = ed.src_node_id
                pu = pi_node[u]
                if ed.edge_kind == "op":
                    q_e = op_q[eid]
                    p_op_prior = 1.0 - (1.0 - 0.01) * (1.0 - pu * q_e)
                    op_prior_p[eid] = p_op_prior
                    p_op_fwd = _sigmoid(_logit(p_op_prior) + op_log_lr[eid])
                    contrib = max(1e-6, min(0.985, 0.96 * p_op_fwd))
                else:
                    q_c = carry_trans[eid]
                    contrib = max(1e-6, min(0.96, pu * q_c))
                edge_fwd_contrib[eid] = contrib
                prod_no *= (1.0 - contrib)
            node_prod_no[n] = max(1e-9, prod_no)
            new_pi = max(1e-6, min(1.0 - 1e-6, 1.0 - node_prod_no[n]))
            pi_node[n] = (1.0 - damping) * pi_node[n] + damping * new_pi

        new_diag: dict[str, float] = {n: 0.0 for n in topo_sub}
        new_diag[target_node] = 10.0

        for u in reversed(topo_sub):
            if u == target_node:
                continue
            acc_diag = 0.0
            for eid in sub_out_edges[u]:
                ed = dag.edges[eid]
                v = ed.dst_node_id
                dv_llr = max(-6.0, min(8.0, diag_node[v]))
                r_v = math.exp(dv_llr)

                c_e = edge_fwd_contrib.get(eid, 1e-6)
                prod_v = node_prod_no.get(v, 1.0 - node_leak[v])
                r_other = max(1e-9, min(1.0, prod_v / max(1e-6, 1.0 - c_e)))

                if ed.edge_kind == "op":
                    q_e = op_q[eid]
                    p_obs_given_1 = _sigmoid(_logit(max(0.02, q_e)) + op_log_lr[eid])
                    p_obs_given_0 = _sigmoid(_logit(0.01) + op_log_lr[eid])
                    eff_q1 = max(1e-6, min(0.985, 0.96 * p_obs_given_1))
                    eff_q0 = max(1e-6, min(0.985, 0.96 * p_obs_given_0))
                    p_v1_if_u1 = 1.0 - r_other * (1.0 - eff_q1)
                    p_v1_if_u0 = 1.0 - r_other * (1.0 - eff_q0)
                    obs_ratio = math.exp(max(-4.2, min(4.2, op_log_lr[eid])))
                    w_e1 = (q_e * obs_ratio + (1.0 - q_e))
                    w_e0 = (0.01 * obs_ratio + (1.0 - 0.01))
                    num = w_e1 * (p_v1_if_u1 * r_v + (1.0 - p_v1_if_u1))
                    den = w_e0 * (p_v1_if_u0 * r_v + (1.0 - p_v1_if_u0))
                else:
                    q_c = carry_trans[eid]
                    p_v1_if_u1 = 1.0 - r_other * (1.0 - q_c)
                    p_v1_if_u0 = 1.0 - r_other
                    num = p_v1_if_u1 * r_v + (1.0 - p_v1_if_u1)
                    den = p_v1_if_u0 * r_v + (1.0 - p_v1_if_u0)

                msg_llr = math.log(max(1e-12, num) / max(1e-12, den))
                acc_diag += max(-3.5, min(5.5, msg_llr))

            clamped_acc = max(-6.0, min(8.0, acc_diag))
            new_diag[u] = (1.0 - damping) * diag_node[u] + damping * clamped_acc

        diag_node = new_diag

    node_post: dict[str, float] = {}
    for n in topo_sub:
        if n == target_node:
            node_post[n] = 0.999
        else:
            node_post[n] = max(0.002, min(0.998, _sigmoid(_logit(pi_node[n]) + diag_node[n])))

    op_post: dict[str, float] = {poi_edge_id: 0.999}
    for eid in op_eids:
        ed = dag.edges[eid]
        u = ed.src_node_id
        v = ed.dst_node_id
        q_e = op_q[eid]
        pu_post = node_post[u]
        p_prior = 1.0 - (1.0 - 0.01) * (1.0 - pu_post * q_e)
        c_e = edge_fwd_contrib.get(eid, 1e-6)
        prod_v = max(1e-9, 1.0 - pi_node[v])
        r_other = max(1e-9, min(1.0, prod_v / max(1e-6, 1.0 - c_e)))
        r_v = math.exp(max(-6.0, min(8.0, diag_node[v])))
        eff_q = 0.96
        p_v1_if_e1 = 1.0 - r_other * (1.0 - eff_q)
        p_v1_if_e0 = 1.0 - r_other
        diag_from_v = math.log(
            max(1e-12, p_v1_if_e1 * r_v + (1.0 - p_v1_if_e1))
            / max(1e-12, p_v1_if_e0 * r_v + (1.0 - p_v1_if_e0))
        )
        post_logit = _logit(p_prior) + op_log_lr[eid] + max(-3.0, min(5.0, diag_from_v))
        op_post[eid] = max(0.003, min(0.997, _sigmoid(post_logit)))

    return FullDAGBPResult(
        op_posteriors=op_post,
        node_posteriors=node_post,
        carry_trans_probs=carry_trans,
        op_obs_log_lr=op_log_lr,
        iterations=num_iters,
    )


@dataclass(frozen=True)
class BNInferenceConfig:
    """静态贝叶斯网络推理与消融配置。"""

    method: str = "auto"  # "auto" | "exact" | "importance_sampling" | "gibbs"
    exact_max_nodes: int = 14
    num_samples: int = 3000
    gibbs_chains: int = 64
    gibbs_burn_in: int = 40
    gibbs_sweeps: int = 60
    seed: int = 42
    clamp_poi: bool = True  # 硬证据钳制 X_poi = 1
    use_rich_obs: bool = True  # True -> 校准64维富特征观测似然；False -> 原27格离散表消融
    use_causal_edge_q: bool = True  # True -> 非线性边传播模型 + 差异化 state_carry 衰减
    use_chain_rule: bool = True  # 仅在 use_rich_obs=False 时控制离散链式表
    bundle_dedup: bool = True  # 一、二两层均默认开启同束证据折减，避免同批次多边重复累加导致主路径被挤占（False 用于消融对照）
    fixed_q: Optional[float] = None  # 若设为常数，用于边特征消融
    scoring_mode: str = "bn_posterior"  # "bn_posterior" | "composite" | "strict_product"
    use_bn_marginals: bool = True  # False -> 消融去掉贝叶斯网络联合后验
    enable_redecode: bool = True  # True -> 在共享事件图上执行基于联合后验的最大后验路径重解码
    use_mmr_dedup: bool = True  # True -> 入口感知 MMR 多样性重排
    mmr_lambda: float = 1.65  # 同入口高重合变体去重系数


@dataclass(frozen=True)
class BNPathScoreBreakdown:
    """静态贝叶斯路径三类分解分项（因果后验支撑、观测与入口可信度、弱链与噪声惩罚）。"""

    causal_support: float
    obs_and_source: float
    weakness_and_noise: float
    total: float


@dataclass(frozen=True)
class ScoredCandidatePath:
    """带静态贝叶斯网络联合后验与统一贝叶斯路径分的候选路径。"""

    candidate: ExtractedCandidatePath
    posterior_prob: float  # 严格式（2-25）连乘后验 S(p_k) = P(D_k=1 | O, X_poi=1) ∈ [0, 1]
    composite_score: float  # 纯静态贝叶斯网络后验路径评分（长度公平）
    log_posterior_proxy: float
    rank: int
    scoring_mode: str = "bn_posterior"
    score_breakdown: Optional[BNPathScoreBreakdown] = None

    def to_eval_candidate(self) -> CandidatePath:
        if self.scoring_mode == "strict_product":
            score = self.posterior_prob if self.posterior_prob > 0.0 else (self.log_posterior_proxy - 1e6)
        else:
            score = self.composite_score
        return CandidatePath(
            candidate_id=self.candidate.candidate_id,
            score=score,
            raw_event_ids=self.candidate.kernel_event_ids,
            edge_ids=self.candidate.op_edge_ids,
            note=f"bn_score={self.composite_score:.3f},S(p)={self.posterior_prob:.4e},hops={len(self.candidate.op_edge_ids)}",
        )


@dataclass(frozen=True)
class BNInferenceResult:
    """单场景静态贝叶斯网络推理完整结果（含节点后验与边传播联合后验）。"""

    scenario: str
    method_used: str
    scored_paths: tuple[ScoredCandidatePath, ...]
    node_marginals: dict[str, float]  # P(X_i=1 | O, X_poi=1)
    effective_sample_size: float
    edge_marginals: dict[tuple[str, str], float] = field(default_factory=dict)  # P(Z_{uv}=1 | O, X_poi=1)


def _compute_op_node_likelihoods(
    dag: VersionedDAG,
    op_eids: list[str] | tuple[str, ...],
    params: LearnedBNParams,
    ctx: Optional[DAGGraphContext],
    *,
    bundle_dedup: bool,
    use_rich: bool = True,
    use_chain_rule: bool = True,
    max_abs_logit: float = 4.5,
    bundle_counts: Optional[Counter[str]] = None,
) -> tuple[dict[str, float], dict[str, float]]:
    """统一计算操作边节点的对数观测似然 (ll0, ll1)，共用于第一层全图 BP 与第二层事件图推断。"""
    obs_map = {}
    if bundle_counts is None or (not use_rich) or (params.mlp_w1 is None):
        b_cnt: Counter[str] = Counter()
        for u in op_eids:
            ed = dag.edges[u]
            obs = extract_node_observation(dag, ed, params.bg_profile)
            obs_map[u] = obs
            if obs.bundle_id:
                b_cnt[obs.bundle_id] += 1
        if bundle_counts is None:
            bundle_counts = b_cnt

    ll0_map: dict[str, float] = {}
    ll1_map: dict[str, float] = {}
    for u in op_eids:
        ed = dag.edges[u]
        obs = obs_map.get(u)
        bid = obs.bundle_id if obs is not None else (ed.llm_bundle_ids[0] if ed.llm_bundle_ids else "")
        cnt = bundle_counts[bid] if bid else 0
        bw_rich = (1.0 / (1.0 + 0.45 * math.log(cnt))) if (bundle_dedup and bid and cnt > 1) else 1.0
        bw_disc = (1.0 / cnt) if (bundle_dedup and bid and cnt > 0) else 1.0
        l0, l1 = params.compute_node_log_likelihoods(
            dag,
            ed,
            obs=obs,
            ctx=ctx,
            use_rich=use_rich,
            use_chain_rule=use_chain_rule,
            bundle_weight=bw_rich,
            bundle_weight_disc=bw_disc,
            max_abs_logit=max_abs_logit,
        )
        ll0_map[u] = l0
        ll1_map[u] = l1
    return ll0_map, ll1_map


def _prepare_bn_arrays(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    params: LearnedBNParams,
    cfg: BNInferenceConfig,
    ctx: Optional[DAGGraphContext] = None,
) -> tuple[
    list[str],
    dict[str, int],
    list[list[tuple[int, float]]],
    np.ndarray,
    np.ndarray,
    np.ndarray,
    int,
]:
    nodes = list(event_graph.event_nodes)
    n = len(nodes)
    idx_of = {u: i for i, u in enumerate(nodes)}
    poi_idx = idx_of.get(event_graph.poi_op_id, -1) if cfg.clamp_poi else -1

    if ctx is None:
        ctx = DAGGraphContext(dag)

    ll0_map, ll1_map = _compute_op_node_likelihoods(
        dag,
        nodes,
        params,
        ctx,
        bundle_dedup=cfg.bundle_dedup,
        use_rich=cfg.use_rich_obs,
        use_chain_rule=cfg.use_chain_rule,
        max_abs_logit=4.5,
    )

    ll0 = np.array([ll0_map[u] for u in nodes], dtype=np.float64)
    ll1 = np.array([ll1_map[u] for u in nodes], dtype=np.float64)
    leaks = np.zeros(n, dtype=np.float64)
    parents_q: list[list[tuple[int, float]]] = [[] for _ in range(n)]

    for i, u in enumerate(nodes):
        ed = dag.edges[u]
        pa_ops = event_graph.parents.get(u, ())
        is_root = len(pa_ops) == 0
        ent_cat = classify_entry_node(dag, ed.src_node_id) if is_root else "internal_op"
        leaks[i] = params.leak_prob(ent_cat, is_root=is_root)

        for p_op in pa_ops:
            p_idx = idx_of[p_op]
            ce = event_graph.causal_edges.get(f"{p_op}->{u}")
            dt = ce.delta_ns if ce is not None else None
            vgap = ce.version_gap if ce is not None else 0
            q = params.compute_edge_prop_q(
                dag,
                dag.edges[p_op],
                ed,
                delta_ns=dt,
                version_gap=vgap,
                ctx=ctx,
                use_causal=cfg.use_causal_edge_q,
                fixed_q=cfg.fixed_q,
            )
            parents_q[i].append((p_idx, q))

    return nodes, idx_of, parents_q, leaks, ll0, ll1, poi_idx


def _exact_bn_inference(
    nodes: list[str],
    idx_of: dict[str, int],
    parents_q: list[list[tuple[int, float]]],
    leaks: np.ndarray,
    ll0: np.ndarray,
    ll1: np.ndarray,
    candidates: tuple[ExtractedCandidatePath, ...],
    poi_idx: int = -1,
) -> tuple[list[float], dict[str, float], dict[tuple[str, str], float]]:
    """对小规模事件级因果图执行精确联合后验计算（同步输出节点后验与边传播联合后验）。"""
    n = len(nodes)
    num_states = 1 << n
    states = ((np.arange(num_states, dtype=np.uint32)[:, None] >> np.arange(n, dtype=np.uint32)) & 1).astype(np.int8)

    node_log_factors = np.zeros((num_states, n), dtype=np.float64)
    p1_mat = np.zeros((num_states, n), dtype=np.float64)
    for j in range(n):
        xj = states[:, j]
        prod_no_prop = np.ones(num_states, dtype=np.float64)
        for p_idx, q in parents_q[j]:
            prod_no_prop *= (1.0 - states[:, p_idx] * q)
        p1 = np.clip(1.0 - (1.0 - leaks[j]) * prod_no_prop, 1e-15, 1.0 - 1e-15)
        p1_mat[:, j] = p1
        p_cond = np.where(xj == 1, p1, 1.0 - p1)
        obs_ll = np.where(xj == 1, ll1[j], ll0[j])
        node_log_factors[:, j] = np.log(p_cond) + obs_ll

    total_log_joint = np.sum(node_log_factors, axis=1)
    if 0 <= poi_idx < n:
        total_log_joint = np.where(states[:, poi_idx] == 1, total_log_joint, -np.inf)

    valid_mask = np.isfinite(total_log_joint)
    max_lj = float(np.max(total_log_joint[valid_mask])) if np.any(valid_mask) else 0.0
    weights = np.where(valid_mask, np.exp(total_log_joint - max_lj), 0.0)
    z_norm = float(np.sum(weights))

    marginals = {
        nodes[i]: float(np.sum(weights[states[:, i] == 1]) / max(1e-30, z_norm))
        for i in range(n)
    }

    # 精确边传播联合后验 P(Z_{uv}=1 | O, X_poi=1)
    edge_marginals: dict[tuple[str, str], float] = {}
    for v_idx in range(n):
        for p_idx, q_val in parents_q[v_idx]:
            em = valid_mask & (states[:, p_idx] == 1) & (states[:, v_idx] == 1)
            if np.any(em):
                ratio = np.clip(q_val / p1_mat[em, v_idx], 0.0, 1.0)
                ep = float(np.sum(weights[em] * ratio) / max(1e-30, z_norm))
            else:
                ep = 0.0
            edge_marginals[(nodes[p_idx], nodes[v_idx])] = max(0.0, min(1.0, ep))

    path_probs: list[float] = []
    for cand in candidates:
        path_idx = [idx_of[u] for u in cand.op_edge_ids if u in idx_of]
        if not path_idx:
            path_probs.append(0.0)
            continue
        mask = valid_mask.copy()
        for pidx in path_idx:
            mask &= (states[:, pidx] == 1)
        if not np.any(mask):
            path_probs.append(0.0)
            continue
        sub_lj = total_log_joint[mask].copy()
        for step_i in range(len(path_idx) - 1):
            u_idx = path_idx[step_i]
            v_idx = path_idx[step_i + 1]
            q_uv = 0.0
            for p_i, q_val in parents_q[v_idx]:
                if p_i == u_idx:
                    q_uv = q_val
                    break
            if q_uv <= 0.0:
                sub_lj[:] = -np.inf
                break
            sub_lj -= node_log_factors[mask, v_idx]
            sub_lj += math.log(q_uv) + ll1[v_idx]
        num = float(np.sum(np.exp(sub_lj - max_lj)))
        path_probs.append(max(0.0, min(1.0, num / max(1e-30, z_norm))))

    return path_probs, marginals, edge_marginals


def _importance_sampling_bn_inference(
    nodes: list[str],
    idx_of: dict[str, int],
    parents_q: list[list[tuple[int, float]]],
    leaks: np.ndarray,
    ll0: np.ndarray,
    ll1: np.ndarray,
    candidates: tuple[ExtractedCandidatePath, ...],
    num_samples: int,
    seed: int,
    poi_idx: int = -1,
) -> tuple[list[float], dict[str, float], dict[tuple[str, str], float], float]:
    """向量化观测倾斜重要性采样（支持 X_poi=1 钳制，同步输出节点后验与边传播联合后验）。"""
    n = len(nodes)
    rng = np.random.default_rng(seed)

    X = np.zeros((num_samples, n), dtype=np.int8)
    log_w = np.zeros(num_samples, dtype=np.float64)
    p1_prior_mat = np.zeros((num_samples, n), dtype=np.float64)

    for j in range(n):
        prod_no_prop = np.ones(num_samples, dtype=np.float64)
        for p_idx, q in parents_q[j]:
            prod_no_prop *= (1.0 - X[:, p_idx] * q)
        p1_prior = np.clip(1.0 - (1.0 - leaks[j]) * prod_no_prop, 1e-12, 1.0 - 1e-12)
        p1_prior_mat[:, j] = p1_prior

        if j == poi_idx:
            X[:, j] = 1
            log_w += np.log(p1_prior) + ll1[j]
            continue

        log_u1 = np.log(p1_prior) + ll1[j]
        log_u0 = np.log(1.0 - p1_prior) + ll0[j]
        log_norm = np.logaddexp(log_u0, log_u1)
        prop_p1 = np.clip(np.exp(log_u1 - log_norm), 1e-9, 1.0 - 1e-9)

        u_rand = rng.random(num_samples)
        X[:, j] = (u_rand < prop_p1).astype(np.int8)
        log_w += log_norm

    max_lw = float(np.max(log_w))
    w = np.exp(log_w - max_lw)
    w_sum = float(np.sum(w))
    w_norm = w / max(1e-30, w_sum)
    ess = float(1.0 / np.sum(w_norm ** 2)) if w_sum > 0 else 0.0

    marginals = {
        nodes[i]: float(np.sum(w_norm * X[:, i]))
        for i in range(n)
    }

    edge_marginals: dict[tuple[str, str], float] = {}
    edge_q_lookup: dict[tuple[int, int], float] = {}
    for v_idx in range(n):
        for p_idx, q in parents_q[v_idx]:
            edge_q_lookup[(p_idx, v_idx)] = q
            act = (X[:, p_idx] == 1) & (X[:, v_idx] == 1)
            if np.any(act):
                ratio = np.clip(q / np.clip(p1_prior_mat[act, v_idx], 1e-12, 1.0), 0.0, 1.0)
                ep = float(np.sum(w_norm[act] * ratio))
            else:
                ep = 0.0
            edge_marginals[(nodes[p_idx], nodes[v_idx])] = max(0.0, min(1.0, ep))

    path_probs: list[float] = []
    for cand in candidates:
        path_idx = [idx_of[u] for u in cand.op_edge_ids if u in idx_of]
        if not path_idx:
            path_probs.append(0.0)
            continue
        active = np.ones(num_samples, dtype=bool)
        for pidx in path_idx:
            active &= (X[:, pidx] == 1)
        if not np.any(active):
            path_probs.append(0.0)
            continue
        log_cond = np.zeros(int(np.sum(active)), dtype=np.float64)
        valid = True
        for step_i in range(len(path_idx) - 1):
            u_idx = path_idx[step_i]
            v_idx = path_idx[step_i + 1]
            q_uv = edge_q_lookup.get((u_idx, v_idx), 0.0)
            if q_uv <= 0.0:
                valid = False
                break
            p1_v = p1_prior_mat[active, v_idx]
            ratio = np.clip(q_uv / np.clip(p1_v, 1e-12, 1.0), 1e-12, 1.0)
            log_cond += np.log(ratio)
        if not valid:
            path_probs.append(0.0)
        else:
            est = float(np.sum(w_norm[active] * np.exp(log_cond)))
            path_probs.append(max(0.0, min(1.0, est)))

    return path_probs, marginals, edge_marginals, ess


def _collapsed_gibbs_bn_inference(
    nodes: list[str],
    idx_of: dict[str, int],
    parents_q: list[list[tuple[int, float]]],
    leaks: np.ndarray,
    ll0: np.ndarray,
    ll1: np.ndarray,
    candidates: tuple[ExtractedCandidatePath, ...],
    num_chains: int = 64,
    burn_in: int = 40,
    sweeps: int = 60,
    seed: int = 42,
    poi_idx: int = -1,
    return_samples: bool = False,
) -> tuple[
    list[float],
    dict[str, float],
    dict[tuple[str, str], float],
    float,
    Optional[tuple[list[np.ndarray], list[np.ndarray]]],
]:
    """增量缓存加速的向量化多链折叠吉布斯采样（复杂度 O(|F|)，同步输出边传播联合后验）。

    通过实时维护每个节点的未激活乘积缓存 prod_no_cache[:, v] = (1 - leak_v) * prod_{p in Pa(v)} (1 - X[:, p] * q_{pv})，
    将每个节点的马尔可夫毯更新从 O(sum_{c} |Pa(c)|) 降为严格线性 O(|Ch(j)|)，大幅提速并降低方差。
    """
    n = len(nodes)
    rng = np.random.default_rng(seed)

    children_of: list[list[tuple[int, float]]] = [[] for _ in range(n)]
    edge_pairs: list[tuple[int, int, float]] = []
    edge_q_lookup: dict[tuple[int, int], float] = {}
    for v_idx in range(n):
        for p_idx, q in parents_q[v_idx]:
            children_of[p_idx].append((v_idx, q))
            edge_pairs.append((p_idx, v_idx, q))
            edge_q_lookup[(p_idx, v_idx)] = q

    # 观测倾斜初始化 + 同步构造 prod_no_cache
    X = np.zeros((num_chains, n), dtype=np.int8)
    prod_no_cache = np.zeros((num_chains, n), dtype=np.float64)

    def _recompute_cache() -> None:
        for v_i in range(n):
            pn = np.full(num_chains, 1.0 - leaks[v_i], dtype=np.float64)
            for p_i, q_i in parents_q[v_i]:
                pn *= (1.0 - X[:, p_i] * q_i)
            prod_no_cache[:, v_i] = np.clip(pn, 1e-12, 1.0)

    for j in range(n):
        pn = np.full(num_chains, 1.0 - leaks[j], dtype=np.float64)
        for p_idx, q in parents_q[j]:
            pn *= (1.0 - X[:, p_idx] * q)
        pn = np.clip(pn, 1e-12, 1.0)
        prod_no_cache[:, j] = pn
        if j == poi_idx:
            X[:, j] = 1
            continue
        p1 = np.clip(1.0 - pn, 1e-12, 1.0 - 1e-12)
        lu1 = np.log(p1) + ll1[j]
        lu0 = np.log(1.0 - p1) + ll0[j]
        prob1 = 1.0 / (1.0 + np.exp(np.clip(lu0 - lu1, -35.0, 35.0)))
        X[:, j] = (rng.random(num_chains) < prob1).astype(np.int8)

    cand_info: list[tuple[list[int], list[float]]] = []
    valid_cand_indices: list[int] = []
    max_cand_len = 1
    for ci, cand in enumerate(candidates):
        pidx = [idx_of[u] for u in cand.op_edge_ids if u in idx_of]
        qs = [edge_q_lookup.get((pidx[s], pidx[s + 1]), 0.0) for s in range(len(pidx) - 1)]
        cand_info.append((pidx, qs))
        if pidx and all(q > 0.0 for q in qs):
            valid_cand_indices.append(ci)
            if len(pidx) > max_cand_len:
                max_cand_len = len(pidx)

    # 预打包边传播矩阵与候选路径矩阵，实现单轮 0 循环向量化后验统计（数学口径完全一致）
    n_edges_g = len(edge_pairs)
    if n_edges_g > 0:
        edge_p_arr = np.array([e[0] for e in edge_pairs], dtype=np.int64)
        edge_v_arr = np.array([e[1] for e in edge_pairs], dtype=np.int64)
        edge_q_arr = np.array([e[2] for e in edge_pairs], dtype=np.float64)[None, :]
    else:
        edge_p_arr = np.zeros(0, dtype=np.int64)
        edge_v_arr = np.zeros(0, dtype=np.int64)
        edge_q_arr = np.zeros((1, 0), dtype=np.float64)

    n_valid_c = len(valid_cand_indices)
    if n_valid_c > 0:
        cand_nodes_pad = np.zeros((n_valid_c, max_cand_len), dtype=np.int64)
        cand_nodes_mask = np.zeros((n_valid_c, max_cand_len), dtype=bool)
        edge_cols = max(1, max_cand_len - 1)
        cand_dst_pad = np.zeros((n_valid_c, edge_cols), dtype=np.int64)
        cand_logq_pad = np.zeros((n_valid_c, edge_cols), dtype=np.float64)
        cand_edge_mask = np.zeros((n_valid_c, edge_cols), dtype=bool)
        valid_c_arr = np.array(valid_cand_indices, dtype=np.int64)
        for row_k, ci in enumerate(valid_cand_indices):
            pidx, qs = cand_info[ci]
            L = len(pidx)
            cand_nodes_pad[row_k, :L] = pidx
            cand_nodes_mask[row_k, :L] = True
            for s, q_uv in enumerate(qs):
                cand_dst_pad[row_k, s] = pidx[s + 1]
                cand_logq_pad[row_k, s] = math.log(max(1e-12, q_uv))
                cand_edge_mask[row_k, s] = True
    else:
        valid_c_arr = np.zeros(0, dtype=np.int64)

    marg_acc = np.zeros(n, dtype=np.float64)
    edge_acc = np.zeros(n_edges_g, dtype=np.float64)
    path_acc = np.zeros(len(candidates), dtype=np.float64)
    total_draws = 0
    saved_X: list[np.ndarray] = []
    saved_p1: list[np.ndarray] = []

    for sw in range(burn_in + sweeps):
        # 每 25 轮精确重同步一次乘积缓存，消除长程浮点漂移
        if sw > 0 and (sw % 25 == 0):
            _recompute_cache()

        order = range(n) if (sw % 2 == 0) else range(n - 1, -1, -1)
        for j in order:
            if j == poi_idx:
                if np.any(X[:, j] != 1):
                    xj_old = X[:, j].copy()
                    X[:, j] = 1
                    for c_idx, q_jc in children_of[j]:
                        prod_no_cache[:, c_idx] = np.clip(
                            prod_no_cache[:, c_idx] * ((1.0 - q_jc) / (1.0 - xj_old * q_jc)),
                            1e-12, 1.0,
                        )
                continue

            xj_old = X[:, j]
            p1_j = np.clip(1.0 - prod_no_cache[:, j], 1e-12, 1.0 - 1e-12)
            log_p1 = np.log(p1_j) + ll1[j]
            log_p0 = np.log(1.0 - p1_j) + ll0[j]

            for c_idx, q_jc in children_of[j]:
                # O(1) 增量移除节点 j 的因子（q_jc <= 0.98 故分母 >= 0.02 严格安全）
                base_no = np.clip(prod_no_cache[:, c_idx] / (1.0 - xj_old * q_jc), 1e-12, 1.0)
                p1_c_if0 = np.clip(1.0 - base_no, 1e-12, 1.0 - 1e-12)
                p1_c_if1 = np.clip(1.0 - base_no * (1.0 - q_jc), 1e-12, 1.0 - 1e-12)
                xc = X[:, c_idx]
                log_p0 += np.where(xc == 1, np.log(p1_c_if0), np.log(1.0 - p1_c_if0))
                log_p1 += np.where(xc == 1, np.log(p1_c_if1), np.log(1.0 - p1_c_if1))

            prob1 = 1.0 / (1.0 + np.exp(np.clip(log_p0 - log_p1, -35.0, 35.0)))
            xj_new = (rng.random(num_chains) < prob1).astype(np.int8)
            if np.any(xj_new != xj_old):
                old_copy = xj_old.copy()
                X[:, j] = xj_new
                for c_idx, q_jc in children_of[j]:
                    prod_no_cache[:, c_idx] = np.clip(
                        prod_no_cache[:, c_idx] * ((1.0 - xj_new * q_jc) / (1.0 - old_copy * q_jc)),
                        1e-12, 1.0,
                    )

        if sw >= burn_in:
            marg_acc += np.sum(X, axis=0)
            p1_cur = np.clip(1.0 - prod_no_cache, 1e-12, 1.0)
            # 向量化累积全图所有因果边的传播联合后验 P(Z_{uv}=1 | O, X_poi=1)
            if n_edges_g > 0:
                act_e = (X[:, edge_p_arr] == 1) & (X[:, edge_v_arr] == 1)
                ratio_e = np.clip(edge_q_arr / p1_cur[:, edge_v_arr], 0.0, 1.0)
                edge_acc += np.sum(np.where(act_e, ratio_e, 0.0), axis=0)

            # 向量化累积全部有效候选路径的精确路径联合概率 S(p_k)
            if n_valid_c > 0:
                x_cand = X[:, cand_nodes_pad]  # (num_chains, n_valid_c, max_cand_len)
                active_mat = np.all((x_cand == 1) | (~cand_nodes_mask[None, :, :]), axis=2)
                if np.any(active_mat):
                    p1_dst = p1_cur[:, cand_dst_pad]  # (num_chains, n_valid_c, edge_cols)
                    log_ratio = np.clip(cand_logq_pad[None, :, :] - np.log(p1_dst), -28.0, 0.0)
                    log_cond = np.sum(np.where(cand_edge_mask[None, :, :], log_ratio, 0.0), axis=2)
                    contrib = np.where(active_mat, np.exp(log_cond), 0.0)
                    path_acc[valid_c_arr] += np.sum(contrib, axis=0)

            if return_samples and ((sw - burn_in) % 2 == 0):
                saved_X.append(X.copy())
                saved_p1.append(p1_cur.copy())
            total_draws += num_chains

    marginals = {nodes[i]: float(marg_acc[i] / max(1, total_draws)) for i in range(n)}
    edge_marginals = {
        (nodes[p_idx], nodes[v_idx]): max(0.0, min(1.0, float(edge_acc[ei] / max(1, total_draws))))
        for ei, (p_idx, v_idx, _) in enumerate(edge_pairs)
    }
    path_probs = [max(0.0, min(1.0, float(path_acc[i] / max(1, total_draws)))) for i in range(len(candidates))]
    sample_bundle = (saved_X, saved_p1) if return_samples else None
    return path_probs, marginals, edge_marginals, float(total_draws), sample_bundle


def _eval_path_prob_from_gibbs_samples(
    cand: ExtractedCandidatePath,
    idx_of: dict[str, int],
    edge_q_lookup: dict[tuple[int, int], float],
    sample_bundle: tuple[list[np.ndarray], list[np.ndarray]],
    fallback_qs: Optional[list[float]] = None,
) -> float:
    """利用已采样的折叠吉布斯后验样本零重采快速评估重解码/补全路径的精确 S(p_k)。"""
    pidx = [idx_of[u] for u in cand.op_edge_ids if u in idx_of]
    if len(pidx) != len(cand.op_edge_ids) or not pidx:
        return 0.0
    qs: list[float] = []
    for s in range(len(pidx) - 1):
        q_s = edge_q_lookup.get((pidx[s], pidx[s + 1]), 0.0)
        if q_s <= 0.0 and fallback_qs is not None and s < len(fallback_qs):
            q_s = fallback_qs[s]
        qs.append(q_s)
    if any(q <= 0.0 for q in qs):
        return 0.0
    saved_X, saved_p1 = sample_bundle
    acc = 0.0
    tot = 0
    for Xs, p1s in zip(saved_X, saved_p1):
        tot += Xs.shape[0]
        active = np.ones(Xs.shape[0], dtype=bool)
        for node_i in pidx:
            active &= (Xs[:, node_i] == 1)
        if not np.any(active):
            continue
        log_cond = np.zeros(int(np.sum(active)), dtype=np.float64)
        for s, q_uv in enumerate(qs):
            v_idx = pidx[s + 1]
            log_cond += np.log(np.clip(q_uv / p1s[active, v_idx], 1e-12, 1.0))
        acc += float(np.sum(np.exp(log_cond)))
    return max(0.0, min(1.0, acc / max(1, tot)))


def _eval_edge_marginal_from_gibbs_samples(
    u_idx: int,
    v_idx: int,
    q_uv: float,
    sample_bundle: tuple[list[np.ndarray], list[np.ndarray]],
) -> float:
    """利用同一批折叠吉布斯样本计算补全边 (u, v) 的一致联合传播后验 P(Z_uv=1 | O, X_poi=1)。"""
    saved_X, saved_p1 = sample_bundle
    acc = 0.0
    tot = 0
    for Xs, p1s in zip(saved_X, saved_p1):
        tot += Xs.shape[0]
        both = (Xs[:, u_idx] == 1) & (Xs[:, v_idx] == 1)
        if np.any(both):
            acc += float(np.sum(np.clip(q_uv / p1s[both, v_idx], 1e-12, 1.0)))
    return max(0.0, min(1.0, acc / max(1, tot)))


def _build_completed_candidate(
    dag: VersionedDAG,
    op_seq: tuple[str, ...],
    marginals: dict[str, float],
    poi_op: str,
    existing_seqs: set[tuple[str, ...]],
    cid_prefix: str,
    cid_idx: int,
    *,
    max_hops: int = 45,
    require_simple: bool = False,
) -> Optional[ExtractedCandidatePath]:
    """将重解码或局部补全生成的操作序列构造成标准候选路径对象并同步去重。"""
    if not op_seq or op_seq[-1] != poi_op or len(op_seq) > max_hops or op_seq in existing_seqs:
        return None
    if require_simple and len(set(op_seq)) != len(op_seq):
        return None

    keids: list[int] = []
    seen_k: set[int] = set()
    gaps: list[int] = []
    for idx_i, oid in enumerate(op_seq):
        ed = dag.edges[oid]
        for k in ed.kernel_event_ids:
            if k not in seen_k:
                seen_k.add(k)
                keids.append(int(k))
        if idx_i < len(op_seq) - 1:
            nxt_oid = op_seq[idx_i + 1]
            next_src = dag.edges[nxt_oid].src_node_id
            if state_carry_path(dag, ed.dst_node_id, next_src) is None:
                return None
            gaps.append(dag.nodes[next_src].version - dag.nodes[ed.dst_node_id].version)

    existing_seqs.add(op_seq)
    ent_node = dag.edges[op_seq[0]].src_node_id
    ent_cat = classify_entry_node(dag, ent_node)
    avg_cost = sum(-math.log(max(0.005, marginals.get(u, 0.5))) for u in op_seq) / len(op_seq)
    return ExtractedCandidatePath(
        candidate_id=f"{cid_prefix}_{cid_idx:03d}",
        prior_cost=round(avg_cost * len(op_seq), 6),
        avg_op_cost=round(avg_cost, 6),
        evidence_density=1.0,
        entry_node_id=ent_node,
        entry_category=ent_cat,
        op_edge_ids=op_seq,
        kernel_event_ids=tuple(keids),
        poi_edge_id=poi_op,
        step_version_gaps=tuple(gaps),
    )


def _run_event_graph_dp(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    topo: list[str],
    roots: list[str],
    poi_op: str,
    marginals: dict[str, float],
    edge_marginals: dict[tuple[str, str], float],
    params: LearnedBNParams,
    *,
    step_pen: float,
    margin_logit: float,
    pipe_bonus: float,
    max_hops: int,
) -> tuple[dict[str, str], dict[str, str], dict[str, float]]:
    """在事件因果图 G_a^E 上执行双向联合后验收益 DP。"""
    node_rew: dict[str, float] = {}
    for u in topo:
        if u == poi_op:
            node_rew[u] = 0.0
            continue
        pb = pipe_bonus if edge_file_role(dag, dag.edges[u]) == "pipe_ipc" else 0.0
        node_rew[u] = compute_bn_logit_reward(
            marginals.get(u, 0.5),
            margin=margin_logit,
            step_pen=step_pen,
            df_boost=pb,
            pos_cap=2.4,
        )

    bwd_val: dict[str, float] = {poi_op: 0.0}
    bwd_hops: dict[str, int] = {poi_op: 1}
    bwd_nxt: dict[str, str] = {}
    for u in reversed(topo):
        if u == poi_op:
            continue
        best_v = -math.inf
        best_h = 0
        best_c = ""
        for ch in event_graph.children.get(u, ()):
            if ch not in bwd_val:
                continue
            nh = bwd_hops[ch] + 1
            if nh > max_hops:
                continue
            ep = max(0.015, edge_marginals.get((u, ch), 0.15))
            val = node_rew[u] + 0.85 * math.log(ep) + bwd_val[ch]
            if val > best_v:
                best_v = val
                best_h = nh
                best_c = ch
        if best_c:
            bwd_val[u] = best_v
            bwd_hops[u] = best_h
            bwd_nxt[u] = best_c

    fwd_val: dict[str, float] = {}
    fwd_hops: dict[str, int] = {}
    fwd_prv: dict[str, str] = {}
    for r in roots:
        rcat = classify_entry_node(dag, dag.edges[r].src_node_id)
        fwd_val[r] = node_rew[r] + 0.65 * math.log(max(1e-4, params.leak_prob(rcat, is_root=True)))
        fwd_hops[r] = 1
    for u in topo:
        if u in fwd_val and len(event_graph.parents.get(u, ())) == 0:
            continue
        best_v = fwd_val.get(u, -math.inf)
        best_h = fwd_hops.get(u, 0)
        best_p = fwd_prv.get(u, "")
        for pa in event_graph.parents.get(u, ()):
            if pa not in fwd_val:
                continue
            nh = fwd_hops[pa] + 1
            if nh > max_hops:
                continue
            ep = max(0.015, edge_marginals.get((pa, u), 0.15))
            val = fwd_val[pa] + 0.85 * math.log(ep) + node_rew[u]
            if val > best_v:
                best_v = val
                best_h = nh
                best_p = pa
        if math.isfinite(best_v):
            fwd_val[u] = best_v
            fwd_hops[u] = best_h
            if best_p:
                fwd_prv[u] = best_p

    return fwd_prv, bwd_nxt, bwd_val


def _trace_event_graph_anchor(
    event_graph: EventCausalGraph,
    anchor: str,
    poi_op: str,
    fwd_prv: dict[str, str],
    bwd_nxt: dict[str, str],
    max_hops: int,
) -> Optional[tuple[str, ...]]:
    """沿正向与逆向事件指针穿过锚点回溯完整路径。"""
    prefix: list[str] = []
    cur = anchor
    guard = 0
    while cur in fwd_prv and guard < max_hops:
        pa = fwd_prv[cur]
        prefix.append(pa)
        cur = pa
        guard += 1
    if len(event_graph.parents.get(cur, ())) != 0:
        return None
    suffix: list[str] = []
    cur2 = anchor
    guard = 0
    while cur2 != poi_op and cur2 in bwd_nxt and guard < max_hops:
        ch = bwd_nxt[cur2]
        suffix.append(ch)
        cur2 = ch
        guard += 1
    if cur2 != poi_op:
        return None
    seq = tuple(reversed(prefix)) + (anchor,) + tuple(suffix)
    return seq if len(seq) <= max_hops else None


def _redecode_event_graph_paths(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    existing_candidates: tuple[ExtractedCandidatePath, ...],
    marginals: dict[str, float],
    edge_marginals: dict[tuple[str, str], float],
    params: LearnedBNParams,
    *,
    max_new_paths: int = 45,
    max_hops: int = 45,
) -> list[ExtractedCandidatePath]:
    """在已完成联合推理的共享事件级无环图 G_a^E 上执行贝叶斯最大后验路径重解码（耗时约 3~5ms）。"""
    if not event_graph.is_acyclic or not event_graph.poi_op_id or len(event_graph.event_nodes) <= 3:
        return []

    poi_op = event_graph.poi_op_id
    topo = list(event_graph.event_nodes)
    roots = [u for u in topo if len(event_graph.parents.get(u, ())) == 0]
    if not roots:
        return []

    existing_seqs = {c.op_edge_ids for c in existing_candidates}
    top_covered_nodes: set[str] = set()
    for c in existing_candidates[:10]:
        top_covered_nodes.update(c.op_edge_ids)

    new_cands: list[ExtractedCandidatePath] = []
    dp_modes = (
        (0.55, 0.90, 0.50),
        (0.10, 0.25, 1.15),
    )

    anchor_nodes: list[tuple[int, float, str]] = []
    for u in topo:
        if u == poi_op:
            continue
        mu = marginals.get(u, 0.0)
        is_pipe = (edge_file_role(dag, dag.edges[u]) == "pipe_ipc")
        if mu >= 0.72 or (is_pipe and mu >= 0.45):
            uncov_prio = 0 if (u not in top_covered_nodes) else 1
            anchor_nodes.append((uncov_prio, -mu, u))
    anchor_nodes.sort()

    for step_pen, margin_logit, pipe_bonus in dp_modes:
        if len(new_cands) >= max_new_paths:
            break
        fwd_prv, bwd_nxt, bwd_val = _run_event_graph_dp(
            dag, event_graph, topo, roots, poi_op, marginals, edge_marginals, params,
            step_pen=step_pen, margin_logit=margin_logit, pipe_bonus=pipe_bonus, max_hops=max_hops,
        )

        ranked_roots = sorted(
            [r for r in roots if r in bwd_val],
            key=lambda r: -bwd_val[r],
        )
        for r in ranked_roots[:12]:
            if len(new_cands) >= max_new_paths:
                break
            seq = _trace_event_graph_anchor(event_graph, r, poi_op, fwd_prv, bwd_nxt, max_hops)
            if seq is not None:
                c_obj = _build_completed_candidate(
                    dag, seq, marginals, poi_op, existing_seqs, "redec", len(new_cands) + 1, max_hops=max_hops
                )
                if c_obj is not None:
                    new_cands.append(c_obj)

        for _, _, anchor in anchor_nodes[:80]:
            if len(new_cands) >= max_new_paths:
                break
            seq = _trace_event_graph_anchor(event_graph, anchor, poi_op, fwd_prv, bwd_nxt, max_hops)
            if seq is not None:
                c_obj = _build_completed_candidate(
                    dag, seq, marginals, poi_op, existing_seqs, "redec", len(new_cands) + 1, max_hops=max_hops
                )
                if c_obj is not None:
                    new_cands.append(c_obj)

    return new_cands


def _node_detour_util(
    dag: VersionedDAG,
    u_id: str,
    marginals: dict[str, float],
    obs_lr_map: dict[str, float],
) -> float:
    """计算局部高后验微分支节点效用：节点联合后验 + 观测似然比 + 文件写数据流优先。"""
    mu = marginals.get(u_id, 0.0)
    lr = max(-4.0, min(6.0, obs_lr_map.get(u_id, 0.0)))
    write_bonus = 0.08 if is_file_write_edge(dag.edges[u_id]) else 0.0
    return mu + 0.15 * lr + write_bonus


def _build_dag_high_bn_succ(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    marginals: dict[str, float],
    poi_op: str,
) -> dict[str, list[tuple[str, int]]]:
    """收集每个高后验节点经 0~6 步同实体 state_carry 可达的高后验后继节点表。"""
    high_ops = {u for u in event_graph.event_nodes if u == poi_op or marginals.get(u, 0.0) >= 0.72}
    readers_by_vn: dict[str, list[str]] = {}
    for u in high_ops:
        readers_by_vn.setdefault(dag.edges[u].src_node_id, []).append(u)

    local_succ: dict[str, list[tuple[str, int]]] = {}
    for u in high_ops:
        u_ed = dag.edges[u]
        start_vn = u_ed.dst_node_id
        sn = dag.nodes.get(start_vn)
        if sn is None:
            continue
        cur_vn = start_vn
        vgap = 0
        seen_vn = {start_vn}
        out_list: list[tuple[str, int]] = []
        seen_v: set[str] = {u}
        for _ in range(7):
            for v in readers_by_vn.get(cur_vn, ()):
                if v in seen_v or dag.edges[v].start_ns < u_ed.start_ns:
                    continue
                seen_v.add(v)
                out_list.append((v, vgap))
            nxt_c = None
            for oe in dag.out_edges.get(cur_vn, ()):
                oed = dag.edges[oe]
                if oed.edge_kind != "op" and oed.dst_node_id not in seen_vn:
                    dn = dag.nodes.get(oed.dst_node_id)
                    if dn is not None and dn.entity_id == sn.entity_id:
                        nxt_c = (oed.dst_node_id, max(1, dn.version - dag.nodes[cur_vn].version))
                        break
            if nxt_c is None:
                break
            cur_vn, dv = nxt_c
            seen_vn.add(cur_vn)
            vgap += dv
        if out_list:
            out_list.sort(key=lambda x: (-marginals.get(x[0], 0.0), x[1], x[0]))
            local_succ[u] = out_list[:10]
    return local_succ


def _find_high_bn_detours(
    dag: VersionedDAG,
    local_succ: dict[str, list[tuple[str, int]]],
    marginals: dict[str, float],
    obs_lr_map: dict[str, float],
    poi_op: str,
    u_start: str,
    u_end: str,
    forbid: set[str],
    max_mid: int = 5,
) -> list[tuple[str, tuple[str, ...], float]]:
    """在 local_succ 上执行双视角（evidence / continuity）波束搜索寻找 u_start -> u_end 微分支。"""
    best_ev: Optional[tuple[float, tuple[str, ...]]] = None
    best_ct: Optional[tuple[float, tuple[str, ...]]] = None
    queue: list[tuple[str, tuple[str, ...], float, float, int]] = [(u_start, (), 0.0, 0.0, 0)]
    for _ in range(max_mid + 1):
        nxt_q: list[tuple[str, tuple[str, ...], float, float, int]] = []
        for cur, mid_seq, util_sum, m_sum, vg_sum in queue:
            for nxt_u, vg in local_succ.get(cur, ()):
                if nxt_u == u_end:
                    if mid_seq:
                        tot_vg = vg_sum + vg
                        ev_sc = (util_sum / len(mid_seq)) + 0.05 * len(mid_seq) - 0.01 * tot_vg
                        ct_sc = (m_sum / len(mid_seq)) + 0.06 * len(mid_seq) - 0.04 * tot_vg
                        if best_ev is None or ev_sc > best_ev[0]:
                            best_ev = (ev_sc, mid_seq)
                        if best_ct is None or ct_sc > best_ct[0]:
                            best_ct = (ct_sc, mid_seq)
                    continue
                if len(mid_seq) >= max_mid or nxt_u in forbid or nxt_u in mid_seq or nxt_u == poi_op:
                    continue
                mu = marginals.get(nxt_u, 0.0)
                if mu >= 0.72:
                    nxt_q.append((
                        nxt_u,
                        mid_seq + (nxt_u,),
                        util_sum + _node_detour_util(dag, nxt_u, marginals, obs_lr_map),
                        m_sum + mu,
                        vg_sum + vg,
                    ))
        if not nxt_q:
            break
        by_ev = sorted(nxt_q, key=lambda x: -(x[2] - 0.01 * x[4]))[:14]
        by_ct = sorted(nxt_q, key=lambda x: -(x[3] - 0.04 * x[4]))[:14]
        seen_mid: set[tuple[str, ...]] = set()
        merged_q: list[tuple[str, tuple[str, ...], float, float, int]] = []
        for item in by_ev + by_ct:
            if item[1] not in seen_mid:
                seen_mid.add(item[1])
                merged_q.append(item)
        queue = merged_q[:24]

    out_det: list[tuple[str, tuple[str, ...], float]] = []
    if best_ev is not None:
        out_det.append(("ev", best_ev[1], best_ev[0]))
    if best_ct is not None and (best_ev is None or best_ct[1] != best_ev[1]):
        out_det.append(("ct", best_ct[1], best_ct[0]))
    return out_det


def _complete_top_paths_via_dag_bn(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    seed_paths: list[ExtractedCandidatePath],
    existing_seqs: set[tuple[str, ...]],
    marginals: dict[str, float],
    obs_lr: Optional[dict[str, float]] = None,
    *,
    max_new_paths: int = 45,
    max_hops: int = 45,
) -> list[ExtractedCandidatePath]:
    """在不改变稀疏 EventCausalGraph 结构的前提下，对 Top-K 高贝叶斯后验路径执行 2 轮同实体高后验微分支补全。"""
    if not seed_paths or not event_graph.poi_op_id:
        return []
    poi_op = event_graph.poi_op_id
    obs_lr_map = obs_lr or {}
    local_succ = _build_dag_high_bn_succ(dag, event_graph, marginals, poi_op)

    completed: list[ExtractedCandidatePath] = []
    current_seeds = list(seed_paths[:8])
    for _round in range(2):
        round_new: list[ExtractedCandidatePath] = []
        for cand in current_seeds:
            if len(completed) >= max_new_paths:
                break
            ops = cand.op_edge_ids
            if len(ops) < 3:
                continue
            ops_set = set(ops)
            detours_ev: list[tuple[float, int, int, tuple[str, ...]]] = []
            detours_ct: list[tuple[float, int, int, tuple[str, ...]]] = []
            for i in range(len(ops) - 1):
                u_i = ops[i]
                if u_i not in local_succ:
                    continue
                best_ev_i: Optional[tuple[float, int, int, tuple[str, ...]]] = None
                best_ct_i: Optional[tuple[float, int, int, tuple[str, ...]]] = None
                for span in range(1, 8):
                    j = i + span
                    if j >= len(ops):
                        break
                    dets = _find_high_bn_detours(
                        dag, local_succ, marginals, obs_lr_map, poi_op, u_i, ops[j], ops_set, max_mid=5
                    )
                    for mode_tag, det, _ in dets:
                        if mode_tag == "ev":
                            det_sc = (sum(_node_detour_util(dag, x, marginals, obs_lr_map) for x in det) / len(det)) + 0.05 * min(5, len(det)) - 0.02 * max(0, len(det) - span)
                            if best_ev_i is None or det_sc > best_ev_i[0]:
                                best_ev_i = (det_sc, i, j, det)
                        else:
                            det_sc = (sum(marginals.get(x, 0.0) for x in det) / len(det)) + 0.05 * min(5, len(det)) - 0.03 * max(0, len(det) - span)
                            if best_ct_i is None or det_sc > best_ct_i[0]:
                                best_ct_i = (det_sc, i, j, det)
                if best_ev_i is not None:
                    detours_ev.append(best_ev_i)
                if best_ct_i is not None:
                    detours_ct.append(best_ct_i)

            def _apply_detour_plan(plan_items: list[tuple[float, int, int, tuple[str, ...]]]) -> None:
                plan_items.sort(key=lambda x: (-x[0], x[1]))
                selected_detours: list[tuple[float, int, int, tuple[str, ...]]] = []
                for item in plan_items:
                    _, ii, jj, _ = item
                    if all(jj <= si or ii >= sj for _, si, sj, _ in selected_detours):
                        selected_detours.append(item)
                    if len(selected_detours) >= 6:
                        break
                for _, ii, jj, det in selected_detours[:5]:
                    if len(completed) >= max_new_paths:
                        break
                    c_obj = _build_completed_candidate(
                        dag, ops[: ii + 1] + det + ops[jj:], marginals, poi_op, existing_seqs,
                        "comp", len(completed) + 1, max_hops=max_hops, require_simple=True,
                    )
                    if c_obj is not None:
                        completed.append(c_obj)
                        round_new.append(c_obj)
                if len(selected_detours) >= 2 and len(completed) < max_new_paths:
                    ordered_non_ov = sorted(selected_detours, key=lambda x: x[1])
                    merged: list[str] = []
                    cursor = 0
                    for _, ii, jj, det in ordered_non_ov:
                        merged.extend(ops[cursor : ii + 1])
                        merged.extend(det)
                        cursor = jj
                    merged.extend(ops[cursor:])
                    c_obj = _build_completed_candidate(
                        dag, tuple(merged), marginals, poi_op, existing_seqs,
                        "comp", len(completed) + 1, max_hops=max_hops, require_simple=True,
                    )
                    if c_obj is not None:
                        completed.append(c_obj)
                        round_new.append(c_obj)

            _apply_detour_plan(detours_ev)
            if detours_ct and len(completed) < max_new_paths:
                _apply_detour_plan(detours_ct)
        if not round_new or len(completed) >= max_new_paths:
            break
        current_seeds = round_new[:8]

    return completed


_ScoredRow = tuple[float, float, float, float, int, ExtractedCandidatePath, Optional[BNPathScoreBreakdown]]


def _mmr_rerank_scored(
    scored_raw: list[_ScoredRow],
    mmr_lambda: float,
    top_k_window: int = 30,
    keep_top_n: int = 1,
) -> list[_ScoredRow]:
    """入口感知最大边际相关性（MMR）重排：
    - 先原样保留得分最高的前 keep_top_n 条路径（探索种子取 1，最终输出取 3）；
    - 对后续候选按操作边集合 Jaccard 重合度（> 0.60）执行去重，抑制同源高度相似冗余克隆占满前排。
    """
    keep_n = max(1, int(keep_top_n))
    if len(scored_raw) <= max(2, keep_n):
        return scored_raw
    pool = list(scored_raw)
    selected: list[_ScoredRow] = [
        pool.pop(0) for _ in range(min(keep_n, len(pool)))
    ]
    sel_ops = [set(item[5].op_edge_ids) for item in selected]

    work_pool = pool[:160]
    tail_pool = pool[160:]
    work_ops = [set(item[5].op_edge_ids) for item in work_pool]

    while work_pool and len(selected) < top_k_window:
        best_i = 0
        best_val = -1e18
        for i, item in enumerate(work_pool):
            base_score = item[0]
            ops_i = work_ops[i]
            max_sim = 0.0
            for s_ops in sel_ops:
                inter = len(ops_i & s_ops)
                union = len(ops_i | s_ops)
                jacc = (inter / union) if union > 0 else 0.0
                if jacc > max_sim:
                    max_sim = jacc
            excess_sim = max(0.0, (max_sim - 0.60) / 0.40)
            val = base_score - mmr_lambda * excess_sim
            if val > best_val:
                best_val = val
                best_i = i
        picked = work_pool.pop(best_i)
        sel_ops.append(work_ops.pop(best_i))
        selected.append(picked)

    ordered = selected + work_pool + tail_pool
    out: list[_ScoredRow] = []
    top_base = ordered[0][2]
    for rank_idx, (pk, prob, comp, lproxy, oidx, cand, brk) in enumerate(ordered):
        mono_comp = (
            top_base - rank_idx * 1e-3
            if rank_idx < top_k_window
            else min(comp, top_base - top_k_window * 1e-3 - (rank_idx - top_k_window) * 1e-4)
        )
        out.append((pk, prob, mono_comp, lproxy, oidx, cand, brk))
    return out


def _score_candidates_unified(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    params: LearnedBNParams,
    cfg: BNInferenceConfig,
    ctx: DAGGraphContext,
    idx_of: dict[str, int],
    edge_q_lookup: dict[tuple[int, int], float],
    marginals: dict[str, float],
    edge_marginals: dict[tuple[str, str], float],
    local_obs_prob: dict[str, float],
    obs_lr_dict: dict[str, float],
    cands_in: list[ExtractedCandidatePath],
    probs_in: list[float],
    index_offset: int = 0,
) -> list[_ScoredRow]:
    """统一静态贝叶斯路径评分器：按因果后验支撑、观测与入口可信度、弱链与噪声惩罚三类可解释分量汇总。"""
    out_raw: list[_ScoredRow] = []
    for local_i, (cand, prob) in enumerate(zip(cands_in, probs_in)):
        orig_idx = index_offset + local_i
        ops = cand.op_edge_ids
        p_idx_list = [idx_of[u] for u in ops if u in idx_of]
        log_proxy = 0.0
        edge_post_ps: list[float] = []
        if p_idx_list:
            log_proxy += math.log(max(1e-12, marginals.get(ops[0], 1e-12)))
            for s in range(len(p_idx_list) - 1):
                u_op = ops[s]
                v_op = ops[s + 1]
                q_uv = edge_q_lookup.get((p_idx_list[s], p_idx_list[s + 1]))
                if q_uv is None:
                    vgap_s = cand.step_version_gaps[s] if s < len(cand.step_version_gaps) else 0
                    dt_s = max(0, int(dag.edges[v_op].start_ns) - int(dag.edges[u_op].start_ns))
                    q_uv = params.compute_edge_prop_q(
                        dag,
                        dag.edges[u_op],
                        dag.edges[v_op],
                        delta_ns=dt_s,
                        version_gap=vgap_s,
                        ctx=ctx,
                        use_causal=cfg.use_causal_edge_q,
                        fixed_q=cfg.fixed_q,
                    )
                log_proxy += math.log(max(1e-12, q_uv))
                if cfg.use_bn_marginals:
                    ep = edge_marginals.get((u_op, v_op))
                    if ep is None:
                        ep = max(0.01, min(0.98, marginals.get(u_op, 0.5) * q_uv))
                    ep = max(0.01, ep)
                else:
                    ep = max(0.01, q_uv)
                edge_post_ps.append(ep)

        inner_ops = ops[:-1] if len(ops) > 1 else ops
        node_ps = [
            max(0.005, min(0.995, marginals.get(u, 0.005) if cfg.use_bn_marginals else local_obs_prob.get(u, 0.5)))
            for u in inner_ops
        ]
        node_logits = [math.log(p / (1.0 - p)) for p in node_ps]
        obs_logits = [obs_lr_dict[u] for u in inner_ops if u in obs_lr_dict]
        mean_obs_logit = (sum(obs_logits) / len(obs_logits)) if obs_logits else 0.0

        df_sum = analyze_path_dataflow_and_support(dag, inner_ops, node_logits)
        neg_pen = sum(min(0.0, lv - 0.10) for lv in node_logits)
        mean_log_ep = (sum(math.log(ep) for ep in edge_post_ps) / len(edge_post_ps)) if edge_post_ps else math.log(0.5)
        if cfg.use_bn_marginals:
            log_sp_raw = max(-8.0, math.log(prob)) if prob > 1e-18 else max(-8.0, log_proxy)
            geom_log_sp = max(-6.0, log_sp_raw / max(1, len(ops)))
        else:
            log_sp_raw = 0.0
            geom_log_sp = 0.0
        mean_marg = sum(node_ps) / max(1, len(node_ps))
        min_node_logit = min(node_logits) if node_logits else 0.0
        min_edge_log_ep = min((math.log(ep) for ep in edge_post_ps), default=0.0)
        weak_link = 0.55 * min_node_logit + 0.45 * min_edge_log_ep
        is_true_root = (len(event_graph.parents.get(ops[0], ())) == 0) if ops else True
        entry_prior_log = math.log(max(1e-4, params.leak_prob(cand.entry_category, is_root=is_true_root)))
        entry_post = node_ps[0] if node_ps else 0.5

        causal_support = (
            2.35 * df_sum.sat_pos_gain
            + 2.50 * mean_log_ep
            + 0.72 * geom_log_sp
            + 0.03 * log_sp_raw
            + 3.15 * mean_marg
            + 0.14 * float(df_sum.dataflow_closed_count)
        )
        obs_and_source = (
            0.55 * mean_obs_logit
            + 1.40 * df_sum.conf_extra_density
            + 0.95 * entry_prior_log
            + 1.40 * entry_post
        )
        weakness_and_noise = (
            0.70 * neg_pen
            + 0.55 * weak_link
            - 0.28 * float(df_sum.meta_only_exec_count)
        )
        bn_score = causal_support + obs_and_source + weakness_and_noise
        breakdown = BNPathScoreBreakdown(
            causal_support=round(causal_support, 6),
            obs_and_source=round(obs_and_source, 6),
            weakness_and_noise=round(weakness_and_noise, 6),
            total=round(bn_score, 6),
        )
        primary_key = prob if cfg.scoring_mode == "strict_product" else bn_score
        out_raw.append((primary_key, prob, bn_score, log_proxy, orig_idx, cand, breakdown))
    return out_raw


def _evaluate_completed_candidates_on_samples(
    dag: VersionedDAG,
    params: LearnedBNParams,
    cfg: BNInferenceConfig,
    ctx: DAGGraphContext,
    idx_of: dict[str, int],
    edge_q_lookup: dict[tuple[int, int], float],
    edge_marginals: dict[tuple[str, str], float],
    gibbs_samples: tuple[list[np.ndarray], list[np.ndarray]],
    comp_cands: list[ExtractedCandidatePath],
) -> list[float]:
    """用既有折叠吉布斯样本一致性评估补全路径的联合概率与新增跨版本边传播后验。"""
    comp_probs: list[float] = []
    for cc in comp_cands:
        ops_c = cc.op_edge_ids
        fb_qs: list[float] = []
        for s_i in range(len(ops_c) - 1):
            u_op_c, v_op_c = ops_c[s_i], ops_c[s_i + 1]
            u_i_c = idx_of.get(u_op_c, -1)
            v_i_c = idx_of.get(v_op_c, -1)
            q_s = edge_q_lookup.get((u_i_c, v_i_c), 0.0)
            if q_s <= 0.0:
                vg_s = cc.step_version_gaps[s_i] if s_i < len(cc.step_version_gaps) else 0
                dt_s = max(0, int(dag.edges[v_op_c].start_ns) - int(dag.edges[u_op_c].start_ns))
                q_s = params.compute_edge_prop_q(
                    dag,
                    dag.edges[u_op_c],
                    dag.edges[v_op_c],
                    delta_ns=dt_s,
                    version_gap=vg_s,
                    ctx=ctx,
                    use_causal=cfg.use_causal_edge_q,
                    fixed_q=cfg.fixed_q,
                )
                if (u_op_c, v_op_c) not in edge_marginals and u_i_c >= 0 and v_i_c >= 0:
                    edge_marginals[(u_op_c, v_op_c)] = _eval_edge_marginal_from_gibbs_samples(
                        u_i_c, v_i_c, q_s, gibbs_samples
                    )
            fb_qs.append(q_s)
        comp_probs.append(_eval_path_prob_from_gibbs_samples(cc, idx_of, edge_q_lookup, gibbs_samples, fallback_qs=fb_qs))
    return comp_probs


def run_bn_inference(
    dag: VersionedDAG,
    event_graph: EventCausalGraph,
    candidates: tuple[ExtractedCandidatePath, ...],
    params: LearnedBNParams,
    *,
    config: Optional[BNInferenceConfig] = None,
) -> BNInferenceResult:
    """在共享事件级因果图上运行静态贝叶斯网络联合后验推理、事件图后验重解码与两阶段重排。"""
    cfg = config or BNInferenceConfig()
    if not candidates or not event_graph.event_nodes:
        return BNInferenceResult(dag.scenario, "empty", (), {}, 0.0, {})

    ctx = DAGGraphContext(dag)
    nodes, idx_of, parents_q, leaks, ll0, ll1, poi_idx = _prepare_bn_arrays(
        dag, event_graph, params, cfg, ctx=ctx
    )
    n = len(nodes)
    use_exact = (cfg.method == "exact") or (cfg.method == "auto" and n <= cfg.exact_max_nodes)
    gibbs_samples: Optional[tuple[list[np.ndarray], list[np.ndarray]]] = None

    if use_exact:
        path_probs, marginals, edge_marginals = _exact_bn_inference(
            nodes, idx_of, parents_q, leaks, ll0, ll1, candidates, poi_idx=poi_idx
        )
        method_used = "exact"
        ess = float(1 << n)
    elif cfg.method == "importance_sampling":
        path_probs, marginals, edge_marginals, ess = _importance_sampling_bn_inference(
            nodes, idx_of, parents_q, leaks, ll0, ll1, candidates, cfg.num_samples, cfg.seed, poi_idx=poi_idx
        )
        method_used = "importance_sampling"
    else:
        path_probs, marginals, edge_marginals, ess, gibbs_samples = _collapsed_gibbs_bn_inference(
            nodes, idx_of, parents_q, leaks, ll0, ll1, candidates,
            num_chains=cfg.gibbs_chains, burn_in=cfg.gibbs_burn_in, sweeps=cfg.gibbs_sweeps,
            seed=cfg.seed, poi_idx=poi_idx, return_samples=cfg.enable_redecode,
        )
        method_used = "collapsed_gibbs"

    edge_q_lookup: dict[tuple[int, int], float] = {
        (p_idx, v_idx): q
        for v_idx in range(n)
        for p_idx, q in parents_q[v_idx]
    }
    obs_lr_dict: dict[str, float] = {nodes[i]: float(ll1[i] - ll0[i]) for i in range(n)}
    local_obs_prob: dict[str, float] = {nodes[i]: _sigmoid(obs_lr_dict[nodes[i]]) for i in range(n)}

    # 后验完成阶段 1：共享事件图最大后验路径重解码
    all_candidates = list(candidates)
    all_probs = list(path_probs)
    if cfg.enable_redecode and cfg.use_bn_marginals and (not use_exact) and gibbs_samples is not None:
        redecoded = _redecode_event_graph_paths(
            dag, event_graph, candidates, marginals, edge_marginals, params,
            max_new_paths=45, max_hops=45,
        )
        for rc in redecoded:
            all_candidates.append(rc)
            all_probs.append(_eval_path_prob_from_gibbs_samples(rc, idx_of, edge_q_lookup, gibbs_samples))

    scored_raw = _score_candidates_unified(
        dag, event_graph, params, cfg, ctx, idx_of, edge_q_lookup,
        marginals, edge_marginals, local_obs_prob, obs_lr_dict,
        all_candidates, all_probs, index_offset=0,
    )
    scored_raw.sort(key=lambda x: (-x[0], -x[3], x[4]))

    # 后验完成阶段 2：探索多样化选种（keep_top_n=1）+ 双视角局部状态绕行补全
    if cfg.enable_redecode and cfg.use_bn_marginals and (not use_exact) and gibbs_samples is not None:
        seed_ranked = _mmr_rerank_scored(list(scored_raw), cfg.mmr_lambda, top_k_window=12, keep_top_n=1) if (cfg.scoring_mode != "strict_product" and cfg.use_mmr_dedup) else scored_raw
        top_seeds = [item[5] for item in seed_ranked[:8]]
        existing_set = {c.op_edge_ids for c in all_candidates}
        comp_cands = _complete_top_paths_via_dag_bn(
            dag, event_graph, top_seeds, existing_set, marginals, obs_lr_dict, max_new_paths=64, max_hops=45
        )
        if comp_cands:
            comp_probs = _evaluate_completed_candidates_on_samples(
                dag, params, cfg, ctx, idx_of, edge_q_lookup, edge_marginals, gibbs_samples, comp_cands
            )
            extra_raw = _score_candidates_unified(
                dag, event_graph, params, cfg, ctx, idx_of, edge_q_lookup,
                marginals, edge_marginals, local_obs_prob, obs_lr_dict,
                comp_cands, comp_probs, index_offset=len(all_candidates),
            )
            scored_raw.extend(extra_raw)
            scored_raw.sort(key=lambda x: (-x[0], -x[3], x[4]))

    # 最终精排阶段：保留前 3 名高分核心路径后执行 MMR 多样性去重（keep_top_n=3）
    if cfg.scoring_mode != "strict_product" and cfg.use_mmr_dedup:
        scored_raw = _mmr_rerank_scored(scored_raw, cfg.mmr_lambda, keep_top_n=3)

    scored_paths = tuple(
        ScoredCandidatePath(
            candidate=c,
            posterior_prob=prob,
            composite_score=round(comp, 6),
            log_posterior_proxy=lproxy,
            rank=r,
            scoring_mode=cfg.scoring_mode,
            score_breakdown=brk,
        )
        for r, (_, prob, comp, lproxy, _, c, brk) in enumerate(scored_raw, start=1)
    )
    return BNInferenceResult(
        scenario=dag.scenario,
        method_used=method_used,
        scored_paths=scored_paths,
        node_marginals=marginals,
        effective_sample_size=round(ess, 2),
        edge_marginals=edge_marginals,
    )
