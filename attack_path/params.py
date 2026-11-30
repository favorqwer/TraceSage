"""研究点二第三阶段模块三：静态贝叶斯网络参数估计（问题 21，对应式 2-15 ～ 2-21）。

包含三组核心参数：
1. 边传播条件概率模型 q_ij（式 2-15、2-19）：
   q_ij = sigmoid(theta_{r_ij} + beta^T phi(c_ij))
   采用带场景均衡加权的 L2 正则化交叉熵（scipy L-BFGS-B）拟合；对样本稀缺的操作类型自动向专家先验收缩；
   同时提供常驻实体 state_carry 跨版本与跨时间衰减转移概率 carry_transition_prob()。
2. 节点观测似然模型（解决 27 格粗糙离散表倒挂问题）：
   - 判别式校准连续观测似然（rich_node_log_likelihoods）：基于 64 维富特征 2 层 MLP 拟合平衡后验概率，
     由贝叶斯定理换算为单调、不倒挂的节点观测对数似然 (log L_i(0), log L_i(1))，并支持同束去重折减；
   - 保留原式（2-21）离散链式条件概率表（node_log_likelihoods）用于兼容性与消融对照。
3. Noisy-OR 漏项先验参数 lambda_j（式 2-17）：按入口类别与内部操作节点分组设定。
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import gzip
import json
import math
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Mapping, Optional, Sequence

import numpy as np
from scipy.optimize import minimize

from attack_path.dag import LogicEdge, VersionedDAG
from attack_path.features import (
    FEATURE_DIM,
    RICH_FEATURE_DIM,
    BackgroundProfile,
    DAGGraphContext,
    NodeObservation,
    edge_file_role,
    extract_edge_feature,
    extract_node_observation,
    extract_rich_edge_feature,
)
from attack_path.prop_labels import (
    BUCKET_CONFIRMED_NEGATIVE,
    BUCKET_POSITIVE,
    BUCKET_UPSTREAM_BENIGN_EXCLUDED,
    ScenarioPropLabels,
)

# 低频操作类型的通用专家先验截距（sigmoid(theta) 为基础传播概率）
EXPERT_OP_TYPE_PRIORS: dict[str, float] = {
    "n2p:net_recv": 0.6,
    "p2n:net_send": 0.6,
    "p2p:exec": 1.1,
    "p2p:clone": 0.6,
    "p2p:exit": -0.4,
    "p2p:other": -1.2,
    "p2f:write": 0.6,
    "p2f:chmod_rename": 0.8,
    "p2f:delete": 0.3,
    "p2f:other": -1.0,
    "f2p:exec": 1.0,
    "f2p:read": 0.2,
    "f2p:mmap": -2.0,
    "f2p:other": -1.2,
}


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-min(x, 40.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -40.0))
    return z / (1.0 + z)


def carry_transition_prob(version_gap: int, delta_ns: int, entity_total_versions: int = 1) -> float:
    """实体 state_carry 跨版本与跨时间衰减转移概率 q_carry ∈ [0.06, 0.96]。

    区分高并发多路复用实体（全图版本数 > 25，如常驻 Web/DB 守护进程）与低并发会话/子进程：
    - 高并发多路复用实体跨越多个无关请求版本时快速衰减，抑制 2 跳假直连；
    - 低并发会话进程（如单个 shell/工具子进程）在自身生命周期内连续执行命令时保持高延续概率。
    """
    dv = max(1, int(version_gap))
    dt_sec = max(0.0, float(delta_ns) / 1_000_000_000.0)
    if entity_total_versions <= 25:
        # 低并发会话进程或单生命周期文件：同进程顺序命令延续概率高
        decay_v = (1.0 + 0.04 * (dv - 1)) ** 0.50
        decay_t = 1.0 + 0.04 * math.log1p(dt_sec)
        q = 0.96 / (decay_v * decay_t)
        return max(0.25, min(0.96, q))
    decay_v = (1.0 + 0.30 * (dv - 1)) ** 0.70
    decay_t = 1.0 + 0.12 * math.log1p(dt_sec)
    q = 0.94 / (decay_v * decay_t)
    return max(0.06, min(0.94, q))


@dataclass
class LearnedBNParams:
    """拟合完成的静态贝叶斯网络全部参数。"""

    op_types: tuple[str, ...]
    theta_by_op: dict[str, float]
    beta: tuple[float, ...]  # 长度 FEATURE_DIM
    # 节点观测链式条件概率表（式 2-21，兼容与消融对照）
    p_a_given_x: dict[tuple[int, int], float]  # (a, x) -> P(a | x)
    p_h_given_ax: dict[tuple[int, int, int], float]  # (h, a, x) -> P(h | a, x)
    p_s_given_ahx: dict[tuple[int, int, int, int], float]  # (s, a, h, x) -> P(s | a, h, x)
    # 独立观测概率表（用于问题 19 消融对照）
    p_h_given_x: dict[tuple[int, int], float]
    p_s_given_x: dict[tuple[int, int], float]
    # Noisy-OR 漏项先验（式 2-17）
    leak_by_category: dict[str, float]
    bg_profile: BackgroundProfile
    # 全图非线性节点观测校准分类器（2层 MLP：one_hot(op_type) + 64维富特征 -> 32隐单元 tanh -> sigmoid）
    mlp_op_to_idx: dict[str, int] = field(default_factory=dict)
    mlp_w1: Optional[np.ndarray] = None  # (D_in, H)
    mlp_b1: Optional[np.ndarray] = None  # (H,)
    mlp_w2: Optional[np.ndarray] = None  # (H,)
    mlp_b2: float = 0.0
    # 独立非线性边传播条件概率模型（在 D_prop 上拟合：one_hot(op_type) + 64维富特征 -> 24隐单元 tanh -> sigmoid）
    prop_w1: Optional[np.ndarray] = None  # (D_in, H_p)
    prop_b1: Optional[np.ndarray] = None  # (H_p,)
    prop_w2: Optional[np.ndarray] = None  # (H_p,)
    prop_b2: float = 0.0
    fit_stats: dict[str, float | int] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def _rich_mlp_input(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        ctx: Optional[DAGGraphContext] = None,
    ) -> np.ndarray:
        ef = extract_rich_edge_feature(dag, edge, ctx)
        n_ops = len(self.mlp_op_to_idx)
        x = np.zeros(n_ops + len(ef.vec), dtype=np.float64)
        oi = self.mlp_op_to_idx.get(ef.op_type)
        if oi is not None:
            x[oi] = 1.0
        x[n_ops:] = ef.vec
        return x

    def _eval_2layer_mlp(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        w1: np.ndarray,
        b1: np.ndarray,
        w2: np.ndarray,
        b2: float,
        ctx: Optional[DAGGraphContext] = None,
    ) -> float:
        x = self._rich_mlp_input(dag, edge, ctx)
        h = np.tanh(x @ w1 + b1)
        return _sigmoid(float(h @ w2 + b2))

    def predict_edge_attack_prob(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        ctx: Optional[DAGGraphContext] = None,
    ) -> float:
        if ctx is not None:
            cached = ctx.mlp_prob_cache.get((id(self), edge.edge_id))
            if cached is not None:
                return cached
        if self.mlp_w1 is None or self.mlp_b1 is None or self.mlp_w2 is None:
            return self.predict_q(dag, edge)
        prob = self._eval_2layer_mlp(dag, edge, self.mlp_w1, self.mlp_b1, self.mlp_w2, self.mlp_b2, ctx=ctx)
        res = max(0.005, min(0.995, prob))
        if ctx is not None:
            ctx.mlp_prob_cache[(id(self), edge.edge_id)] = res
        return res

    def predict_rich_q(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        ctx: Optional[DAGGraphContext] = None,
    ) -> float:
        """基于 64 维富特征非线性模型预测条件传播概率 q_ij ∈ [0.02, 0.98]。"""
        if ctx is not None:
            cached = ctx.prop_q_cache.get((id(self), edge.edge_id))
            if cached is not None:
                return cached
        if self.prop_w1 is None or self.prop_b1 is None or self.prop_w2 is None:
            return self.predict_q(dag, edge)
        prob = self._eval_2layer_mlp(dag, edge, self.prop_w1, self.prop_b1, self.prop_w2, self.prop_b2, ctx=ctx)
        res = max(0.02, min(0.98, prob))
        if ctx is not None:
            ctx.prop_q_cache[(id(self), edge.edge_id)] = res
        return res

    def predict_q(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        *,
        delta_ns_override: Optional[int] = None,
    ) -> float:
        """按式（2-15）计算上游处于攻击态时的条件传播概率 q_ij ∈ [0.02, 0.98]。"""
        ef = extract_edge_feature(dag, edge, delta_ns_override=delta_ns_override)
        theta = self.theta_by_op.get(ef.op_type, EXPERT_OP_TYPE_PRIORS.get(ef.op_type, -0.5))
        logit = theta + sum(b * v for b, v in zip(self.beta, ef.vec))
        q = _sigmoid(logit)
        return max(0.02, min(0.98, q))

    def compute_edge_prop_q(
        self,
        dag: VersionedDAG,
        src_edge: LogicEdge,
        dst_edge: LogicEdge,
        *,
        delta_ns: Optional[int] = None,
        version_gap: int = 0,
        ctx: Optional[DAGGraphContext] = None,
        use_causal: bool = True,
        fixed_q: Optional[float] = None,
    ) -> float:
        """统一事件因果边条件传播概率接口：支持因果融合（默认）、基础线性对照与固定概率消融。"""
        if fixed_q is not None:
            return max(0.02, min(0.98, float(fixed_q)))
        if not use_causal:
            return self.predict_q(dag, dst_edge, delta_ns_override=delta_ns)
        return self.predict_causal_edge_q(
            dag, src_edge, dst_edge, delta_ns=delta_ns, version_gap=version_gap, ctx=ctx
        )

    def predict_causal_edge_q(
        self,
        dag: VersionedDAG,
        src_edge: LogicEdge,
        dst_edge: LogicEdge,
        *,
        delta_ns: Optional[int] = None,
        version_gap: int = 0,
        ctx: Optional[DAGGraphContext] = None,
    ) -> float:
        """计算事件级因果边 (src_edge -> dst_edge) 的条件传播概率 q_{uv}。

        融合目标操作边的传播特性（predict_q）、富上下文信号，以及 state_carry 跨版本/跨时间衰减；
        对于共享一次性匿名管道（pipe_ipc）或直接写入后紧邻读/执行的直接衔接（version_gap=0），
        反映确定性数据流因果传导特性。
        """
        dt = delta_ns if delta_ns is not None else max(0, int(dst_edge.start_ns) - int(src_edge.start_ns))
        q_base = self.predict_q(dag, dst_edge, delta_ns_override=dt)
        if ctx is not None and self.prop_w1 is not None:
            q_rich = self.predict_rich_q(dag, dst_edge, ctx)
            # 融合 64 维非线性边传播模型（主力）与 18 维稳健线性先验，避免线性模型低估管道与文件传播
            q_eff = 0.72 * q_rich + 0.28 * q_base
        elif ctx is not None and self.mlp_w1 is not None:
            p_dst = self.predict_edge_attack_prob(dag, dst_edge, ctx)
            q_eff = 0.50 * q_base + 0.50 * p_dst
        else:
            q_eff = q_base

        # 匿名管道（pipe:/memfd:）是短生命周期进程间直接数据通道，直接衔接时具有较高物理传播性
        if version_gap == 0 and edge_file_role(dag, dst_edge) == "pipe_ipc":
            q_eff = max(q_eff, 0.75)

        if version_gap > 0:
            shared_node = dag.nodes.get(src_edge.dst_node_id)
            tot_vers = ctx.entity_versions.get(shared_node.entity_id, 1) if (ctx is not None and shared_node is not None) else 1
            q_carry = carry_transition_prob(version_gap, dt, entity_total_versions=tot_vers)
            q_eff *= q_carry
        return max(0.02, min(0.98, q_eff))

    def compute_node_log_likelihoods(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        *,
        obs: Optional[NodeObservation] = None,
        ctx: Optional[DAGGraphContext] = None,
        use_rich: bool = True,
        use_chain_rule: bool = True,
        bundle_weight: float = 1.0,
        bundle_weight_disc: float = 1.0,
        max_abs_logit: float = 4.5,
    ) -> tuple[float, float]:
        """统一节点观测对数似然接口：默认使用 64 维连续校准似然，消融时切换到 27 格离散表。"""
        if use_rich and self.mlp_w1 is not None:
            return self.rich_node_log_likelihoods(
                dag, edge, ctx=ctx, bundle_weight=bundle_weight, max_abs_logit=max_abs_logit
            )
        if obs is None:
            obs = extract_node_observation(dag, edge, self.bg_profile)
        return self.node_log_likelihoods(obs, use_chain_rule=use_chain_rule, bundle_weight=bundle_weight_disc)

    def rich_node_log_likelihoods(
        self,
        dag: VersionedDAG,
        edge: LogicEdge,
        *,
        ctx: Optional[DAGGraphContext] = None,
        bundle_weight: float = 1.0,
        max_abs_logit: float = 4.5,
    ) -> tuple[float, float]:
        """基于 64 维富特征校准分类器计算静态贝叶斯网络节点观测对数似然 (log L_i(0), log L_i(1))。

        训练时正负类在各场景均衡配权（平衡先验 pi=0.5），故模型输出的 logit 精确对应
        观测对数似然比 log[P(O_i|X_i=1) / P(O_i|X_i=0)]，彻底消除 27 格离散表倒挂问题。
        bundle_weight ∈ (0, 1] 用于同束共享证据折减（保留部分独立拓扑特征权重）。
        """
        p1 = self.predict_edge_attack_prob(dag, edge, ctx)
        raw_logit = math.log(p1 / (1.0 - p1))
        # 同束折减仅作用于共享大模型语义分量（20%），完整保留单边 64 维个体实体/路径/时间特征（80%）
        eff_scale = 0.80 + 0.20 * max(0.05, min(1.0, float(bundle_weight)))
        log_lr = max(-max_abs_logit, min(max_abs_logit, raw_logit * eff_scale))
        # 转换为严格满足 log L(1) - log L(0) = log_lr 的对数似然对
        p_cal = _sigmoid(log_lr)
        return math.log(max(1e-12, 1.0 - p_cal)), math.log(max(1e-12, p_cal))

    def node_log_likelihoods(
        self,
        obs: NodeObservation,
        *,
        use_chain_rule: bool = True,
        bundle_weight: float = 1.0,
    ) -> tuple[float, float]:
        """计算单节点在 X=0 与 X=1 下的离散链式对数观测似然 (log L_i(0), log L_i(1))（式 2-21）。"""
        a, h, s = obs.a_anomaly, obs.h_threat_intel, obs.s_semantic
        out: list[float] = []
        for x in (0, 1):
            pa = max(1e-6, self.p_a_given_x.get((a, x), 1.0 / 3.0))
            if use_chain_rule:
                ph = max(1e-6, self.p_h_given_ax.get((h, a, x), 1.0 / 3.0))
                ps = max(1e-6, self.p_s_given_ahx.get((s, a, h, x), 1.0 / 3.0))
            else:
                ph = max(1e-6, self.p_h_given_x.get((h, x), 1.0 / 3.0))
                ps = max(1e-6, self.p_s_given_x.get((s, x), 1.0 / 3.0))
            ll = math.log(pa) + bundle_weight * (math.log(ph) + math.log(ps))
            out.append(ll)
        return out[0], out[1]

    def leak_prob(self, entry_category: str, is_root: bool) -> float:
        if not is_root:
            return self.leak_by_category.get("internal_op", 0.003)
        return self.leak_by_category.get(entry_category, 0.04)

    def to_dict(self, *, metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """将拟合完成的全部模型参数序列化为可落盘字典。"""
        merged_meta = dict(self.metadata)
        if metadata:
            merged_meta.update(metadata)
        return {
            "format_version": MODEL_FORMAT_VERSION,
            "model_type": MODEL_TYPE,
            "metadata": merged_meta,
            "params": {
                "op_types": list(self.op_types),
                "theta_by_op": {str(k): float(v) for k, v in self.theta_by_op.items()},
                "beta": [float(v) for v in self.beta],
                "p_a_given_x": _encode_tuple_table(self.p_a_given_x),
                "p_h_given_ax": _encode_tuple_table(self.p_h_given_ax),
                "p_s_given_ahx": _encode_tuple_table(self.p_s_given_ahx),
                "p_h_given_x": _encode_tuple_table(self.p_h_given_x),
                "p_s_given_x": _encode_tuple_table(self.p_s_given_x),
                "leak_by_category": {str(k): float(v) for k, v in self.leak_by_category.items()},
                "bg_profile": {
                    "total": int(self.bg_profile.total),
                    "counts": [
                        [list(sig), int(cnt)]
                        for sig, cnt in sorted(self.bg_profile.counts.items())
                    ],
                },
                "mlp_op_to_idx": {str(k): int(v) for k, v in self.mlp_op_to_idx.items()},
                "mlp_w1": _encode_array(self.mlp_w1),
                "mlp_b1": _encode_array(self.mlp_b1),
                "mlp_w2": _encode_array(self.mlp_w2),
                "mlp_b2": float(self.mlp_b2),
                "prop_w1": _encode_array(self.prop_w1),
                "prop_b1": _encode_array(self.prop_b1),
                "prop_w2": _encode_array(self.prop_w2),
                "prop_b2": float(self.prop_b2),
                "fit_stats": dict(self.fit_stats),
            },
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> LearnedBNParams:
        """从序列化字典恢复完整模型参数，校验格式版本与关键字段。"""
        if payload.get("model_type") != MODEL_TYPE:
            raise ValueError(f"不支持的模型类型：{payload.get('model_type')!r}")
        if int(payload.get("format_version", -1)) != MODEL_FORMAT_VERSION:
            raise ValueError(f"不支持的模型格式版本：{payload.get('format_version')!r}")
        raw = payload["params"]
        bg_raw = raw["bg_profile"]
        bg_counts: Counter[tuple[str, str, str, str]] = Counter()
        for sig, cnt in bg_raw["counts"]:
            if len(sig) != 4:
                raise ValueError(f"bg_profile 签名长度异常：{sig!r}")
            bg_counts[(str(sig[0]), str(sig[1]), str(sig[2]), str(sig[3]))] = int(cnt)
        bg = BackgroundProfile(counts=bg_counts, total=int(bg_raw["total"]))

        return cls(
            op_types=tuple(str(x) for x in raw["op_types"]),
            theta_by_op={str(k): float(v) for k, v in raw["theta_by_op"].items()},
            beta=tuple(float(v) for v in raw["beta"]),
            p_a_given_x=_decode_tuple_table(raw["p_a_given_x"], 2),
            p_h_given_ax=_decode_tuple_table(raw["p_h_given_ax"], 3),
            p_s_given_ahx=_decode_tuple_table(raw["p_s_given_ahx"], 4),
            p_h_given_x=_decode_tuple_table(raw["p_h_given_x"], 2),
            p_s_given_x=_decode_tuple_table(raw["p_s_given_x"], 2),
            leak_by_category={str(k): float(v) for k, v in raw["leak_by_category"].items()},
            bg_profile=bg,
            mlp_op_to_idx={str(k): int(v) for k, v in raw["mlp_op_to_idx"].items()},
            mlp_w1=_decode_array(raw["mlp_w1"]),
            mlp_b1=_decode_array(raw["mlp_b1"]),
            mlp_w2=_decode_array(raw["mlp_w2"]),
            mlp_b2=float(raw["mlp_b2"]),
            prop_w1=_decode_array(raw["prop_w1"]),
            prop_b1=_decode_array(raw["prop_b1"]),
            prop_w2=_decode_array(raw["prop_w2"]),
            prop_b2=float(raw["prop_b2"]),
            fit_stats=dict(raw.get("fit_stats") or {}),
            metadata=dict(payload.get("metadata") or {}),
        )

    def save(self, path: str | Path, *, metadata: Mapping[str, Any] | None = None) -> Path:
        """将模型参数原子写入指定 JSON（或 .json.gz）文件。"""
        return save_bn_params(self, path, metadata=metadata)

    @classmethod
    def load(cls, path: str | Path) -> LearnedBNParams:
        """从指定 JSON（或 .json.gz）文件加载完整模型参数。"""
        return load_bn_params(path)


def fit_bn_parameters(
    training_items: Sequence[tuple[VersionedDAG, ScenarioPropLabels]],
    *,
    l2_eta: float = 1.0,
    min_op_samples_for_free_theta: int = 8,
    laplace_alpha: float = 1.0,
    op_prior_overrides: Mapping[str, float] | None = None,
    full_mlp_maxiter: int = 160,
    prop_mlp_maxiter: int = 120,
) -> LearnedBNParams:
    """在给定的训练场景集合上拟合静态贝叶斯网络全部参数。"""
    # 1. 构建正常背景统计表（用于节点异常特征 a_i）
    bg = BackgroundProfile()
    for dag, pl in training_items:
        for eid_k, lbl in pl.labels.items():
            if lbl.bucket in (BUCKET_CONFIRMED_NEGATIVE, BUCKET_UPSTREAM_BENIGN_EXCLUDED):
                bg.add_edge(dag, dag.edges[eid_k])

    # 2. 收集 D_prop 边传播训练样本（式 2-19：仅 positive 与 confirmed_negative）
    op_type_set: set[str] = set(EXPERT_OP_TYPE_PRIORS.keys())
    raw_samples: list[tuple[str, tuple[float, ...], float, float]] = []

    for dag, pl in training_items:
        pos_eids = [k for k, v in pl.labels.items() if v.bucket == BUCKET_POSITIVE]
        neg_eids = [k for k, v in pl.labels.items() if v.bucket == BUCKET_CONFIRMED_NEGATIVE]
        if not pos_eids and not neg_eids:
            continue
        w_pos = (12.0 / len(pos_eids)) if pos_eids else 0.0
        w_neg = (12.0 / len(neg_eids)) if neg_eids else 0.0
        for eid_k in pos_eids:
            ef = extract_edge_feature(dag, dag.edges[eid_k])
            op_type_set.add(ef.op_type)
            raw_samples.append((ef.op_type, ef.vec, 1.0, w_pos))
        for eid_k in neg_eids:
            ef = extract_edge_feature(dag, dag.edges[eid_k])
            op_type_set.add(ef.op_type)
            raw_samples.append((ef.op_type, ef.vec, 0.0, w_neg))

    op_types = tuple(sorted(op_type_set))
    op_idx = {ot: i for i, ot in enumerate(op_types)}
    n_ops = len(op_types)

    op_counts = Counter(s[0] for s in raw_samples)
    prior_by_op = EXPERT_OP_TYPE_PRIORS | (op_prior_overrides or {})
    priors = np.array([prior_by_op.get(ot, -0.5) for ot in op_types], dtype=np.float64)

    if raw_samples:
        idx_arr = np.array([op_idx[s[0]] for s in raw_samples], dtype=np.int64)
        X_feat = np.array([s[1] for s in raw_samples], dtype=np.float64)
        y_arr = np.array([s[2] for s in raw_samples], dtype=np.float64)
        w_arr = np.array([s[3] for s in raw_samples], dtype=np.float64)

        theta_reg = np.array(
            [l2_eta if op_counts[ot] >= min_op_samples_for_free_theta else l2_eta * 5.0 for ot in op_types],
            dtype=np.float64,
        )

        def loss_and_grad(params: np.ndarray) -> tuple[float, np.ndarray]:
            thetas = params[:n_ops]
            beta = params[n_ops:]
            logits = thetas[idx_arr] + X_feat @ beta
            loss_data = np.sum(w_arr * (np.logaddexp(0.0, logits) - y_arr * logits))
            reg_theta = np.sum(theta_reg * (thetas - priors) ** 2)
            reg_beta = l2_eta * np.sum(beta ** 2)
            total_loss = float(loss_data + reg_theta + reg_beta)

            probs = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
            diff = w_arr * (probs - y_arr)
            g_thetas = np.bincount(idx_arr, weights=diff, minlength=n_ops) + 2.0 * theta_reg * (thetas - priors)
            g_beta = X_feat.T @ diff + 2.0 * l2_eta * beta
            return total_loss, np.concatenate([g_thetas, g_beta])

        init_params = np.concatenate([priors, np.zeros(FEATURE_DIM, dtype=np.float64)])
        opt = minimize(loss_and_grad, init_params, jac=True, method="L-BFGS-B")
        fitted_thetas = {ot: float(opt.x[i]) for i, ot in enumerate(op_types)}
        fitted_beta = tuple(float(v) for v in opt.x[n_ops:])
        opt_loss = float(opt.fun)
    else:
        fitted_thetas = {ot: float(priors[i]) for i, ot in enumerate(op_types)}
        fitted_beta = tuple(0.0 for _ in range(FEATURE_DIM))
        opt_loss = 0.0

    # 3. 估计离散节点观测似然表（保留兼容与消融对照）
    cnt_x = Counter()
    cnt_ax = Counter()
    cnt_hax = Counter()
    cnt_sahx = Counter()
    cnt_hx = Counter()
    cnt_sx = Counter()

    for dag, pl in training_items:
        for eid_k, lbl in pl.labels.items():
            if lbl.bucket == BUCKET_POSITIVE:
                x = 1
            elif lbl.bucket in (BUCKET_CONFIRMED_NEGATIVE, BUCKET_UPSTREAM_BENIGN_EXCLUDED):
                x = 0
            else:
                continue
            obs = extract_node_observation(dag, dag.edges[eid_k], bg)
            cnt_x[x] += 1
            cnt_ax[(obs.a_anomaly, x)] += 1
            cnt_hax[(obs.h_threat_intel, obs.a_anomaly, x)] += 1
            cnt_sahx[(obs.s_semantic, obs.a_anomaly, obs.h_threat_intel, x)] += 1
            cnt_hx[(obs.h_threat_intel, x)] += 1
            cnt_sx[(obs.s_semantic, x)] += 1

    p_a_given_x: dict[tuple[int, int], float] = {}
    p_h_given_ax: dict[tuple[int, int, int], float] = {}
    p_s_given_ahx: dict[tuple[int, int, int, int], float] = {}
    p_h_given_x: dict[tuple[int, int], float] = {}
    p_s_given_x: dict[tuple[int, int], float] = {}

    for x in (0, 1):
        nx = cnt_x[x]
        for a in (0, 1, 2):
            p_a_given_x[(a, x)] = (cnt_ax[(a, x)] + laplace_alpha) / (nx + 3.0 * laplace_alpha)
            nax = cnt_ax[(a, x)]
            for h in (0, 1, 2):
                p_h_given_ax[(h, a, x)] = (cnt_hax[(h, a, x)] + laplace_alpha) / (nax + 3.0 * laplace_alpha)
                nhax = cnt_hax[(h, a, x)]
                for s in (0, 1, 2):
                    p_s_given_ahx[(s, a, h, x)] = (cnt_sahx[(s, a, h, x)] + laplace_alpha) / (nhax + 3.0 * laplace_alpha)
        for h in (0, 1, 2):
            p_h_given_x[(h, x)] = (cnt_hx[(h, x)] + laplace_alpha) / (nx + 3.0 * laplace_alpha)
        for s in (0, 1, 2):
            p_s_given_x[(s, x)] = (cnt_sx[(s, x)] + laplace_alpha) / (nx + 3.0 * laplace_alpha)

    # 4. Noisy-OR 漏项先验（式 2-17）：按入口类别与内部操作节点分组设定
    leak_by_cat = {
        "external_network": 0.35,
        "process_root": 0.25,
        "data_file": 0.08,
        "pipe_ipc": 0.06,
        "sys_bin_exec": 0.03,
        "ipc_object": 0.03,
        "unix_sock": 0.015,
        "readonly_sys_file": 0.002,
        "internal_op": 0.01,
    }

    # 5. 拟合全图 64 维富特征节点观测校准分类器 + 独立 D_prop 非线性边传播模型
    def _fit_2layer_mlp(
        samples: list[tuple[str, tuple[float, ...], float, float]],
        h_dim: int,
        l2_coef: float,
        maxiter: int,
        seed: int,
    ) -> tuple[Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray], float, float]:
        if not samples:
            return None, None, None, 0.0, 0.0
        d_in = n_ops + RICH_FEATURE_DIM
        n_s = len(samples)
        f_X = np.zeros((n_s, d_in), dtype=np.float64)
        for row_i, s in enumerate(samples):
            f_X[row_i, op_idx.get(s[0], 0)] = 1.0
            f_X[row_i, n_ops:] = s[1]
        f_y = np.array([s[2] for s in samples], dtype=np.float64)
        f_w = np.array([s[3] for s in samples], dtype=np.float64)

        s1 = d_in * h_dim
        s2 = s1 + h_dim
        s3 = s2 + h_dim

        def _loss_grad(p_vec: np.ndarray) -> tuple[float, np.ndarray]:
            W1 = p_vec[:s1].reshape(d_in, h_dim)
            b1 = p_vec[s1:s2]
            W2 = p_vec[s2:s3]
            b2 = p_vec[s3]
            Z1 = f_X @ W1 + b1
            H1 = np.tanh(Z1)
            logits = H1 @ W2 + b2
            ld = float(np.sum(f_w * (np.logaddexp(0.0, logits) - f_y * logits)))
            rg = 0.5 * l2_coef * float(np.sum(W1 * W1) + np.sum(W2 * W2))
            probs = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
            dlog = f_w * (probs - f_y)
            gW2 = H1.T @ dlog + l2_coef * W2
            gb2 = np.array([np.sum(dlog)], dtype=np.float64)
            dH1 = np.outer(dlog, W2) * (1.0 - H1 * H1)
            gW1 = f_X.T @ dH1 + l2_coef * W1
            gb1 = np.sum(dH1, axis=0)
            return ld + rg, np.concatenate([gW1.ravel(), gb1, gW2, gb2])

        rng = np.random.default_rng(seed)
        init_p = np.concatenate([
            rng.normal(0.0, 0.12, size=(d_in, h_dim)).ravel(),
            np.zeros(h_dim, dtype=np.float64),
            rng.normal(0.0, 0.12, size=(h_dim,)),
            np.array([0.0], dtype=np.float64),
        ])
        opt_m = minimize(_loss_grad, init_p, jac=True, method="L-BFGS-B", options={"maxiter": maxiter})
        return (
            opt_m.x[:s1].reshape(d_in, h_dim).copy(),
            opt_m.x[s1:s2].copy(),
            opt_m.x[s2:s3].copy(),
            float(opt_m.x[s3]),
            float(opt_m.fun),
        )

    full_samples: list[tuple[str, tuple[float, ...], float, float]] = []
    prop_rich_samples: list[tuple[str, tuple[float, ...], float, float]] = []
    for dag, pl in training_items:
        ctx = DAGGraphContext(dag)
        pos_eids = [k for k, v in pl.labels.items() if v.bucket == BUCKET_POSITIVE]
        conf_neg_eids = [k for k, v in pl.labels.items() if v.bucket == BUCKET_CONFIRMED_NEGATIVE]
        bg_eids = [
            k for k, v in pl.labels.items()
            if v.bucket in (BUCKET_CONFIRMED_NEGATIVE, BUCKET_UPSTREAM_BENIGN_EXCLUDED)
        ]
        rich_cache: dict[str, tuple[str, tuple[float, ...]]] = {}
        if pos_eids or bg_eids:
            w_p = (18.0 / len(pos_eids)) if pos_eids else 0.0
            w_n = (18.0 / len(bg_eids)) if bg_eids else 0.0
            for eid_k in pos_eids:
                ef = extract_rich_edge_feature(dag, dag.edges[eid_k], ctx)
                rich_cache[eid_k] = (ef.op_type, ef.vec)
                full_samples.append((ef.op_type, ef.vec, 1.0, w_p))
            for eid_k in bg_eids:
                ef = extract_rich_edge_feature(dag, dag.edges[eid_k], ctx)
                rich_cache[eid_k] = (ef.op_type, ef.vec)
                full_samples.append((ef.op_type, ef.vec, 0.0, w_n))
        if pos_eids or conf_neg_eids:
            wp_q = (12.0 / len(pos_eids)) if pos_eids else 0.0
            wn_q = (12.0 / len(conf_neg_eids)) if conf_neg_eids else 0.0
            for eid_k in pos_eids:
                ot, vec = rich_cache[eid_k]
                prop_rich_samples.append((ot, vec, 1.0, wp_q))
            for eid_k in conf_neg_eids:
                ot, vec = rich_cache[eid_k]
                prop_rich_samples.append((ot, vec, 0.0, wn_q))

    mlp_w1, mlp_b1, mlp_w2, mlp_b2, full_opt_loss = _fit_2layer_mlp(
        full_samples, h_dim=32, l2_coef=0.25, maxiter=max(1, int(full_mlp_maxiter)), seed=42
    )
    prop_w1, prop_b1, prop_w2, prop_b2, prop_mlp_loss = _fit_2layer_mlp(
        prop_rich_samples, h_dim=24, l2_coef=0.45, maxiter=max(1, int(prop_mlp_maxiter)), seed=7
    )

    return LearnedBNParams(
        op_types=op_types,
        theta_by_op=fitted_thetas,
        beta=fitted_beta,
        p_a_given_x=p_a_given_x,
        p_h_given_ax=p_h_given_ax,
        p_s_given_ahx=p_s_given_ahx,
        p_h_given_x=p_h_given_x,
        p_s_given_x=p_s_given_x,
        leak_by_category=leak_by_cat,
        bg_profile=bg,
        mlp_op_to_idx=dict(op_idx),
        mlp_w1=mlp_w1,
        mlp_b1=mlp_b1,
        mlp_w2=mlp_w2,
        mlp_b2=mlp_b2,
        prop_w1=prop_w1,
        prop_b1=prop_b1,
        prop_w2=prop_w2,
        prop_b2=prop_b2,
        fit_stats={
            "full_clf_loss": round(full_opt_loss, 4),
            "prop_mlp_loss": round(prop_mlp_loss, 4),
            "num_training_scenarios": len(training_items),
            "d_prop_samples": len(raw_samples),
            "d_prop_pos": sum(1 for s in raw_samples if s[2] > 0.5),
            "d_prop_neg": sum(1 for s in raw_samples if s[2] < 0.5),
            "node_obs_pos": cnt_x[1],
            "node_obs_neg": cnt_x[0],
            "opt_loss": round(opt_loss, 4),
        },
    )


MODEL_FORMAT_VERSION = 1
MODEL_TYPE = "attack_path_static_bn"


def _encode_tuple_table(table: Mapping[tuple[int, ...], float]) -> list[list[Any]]:
    return [[list(k), float(v)] for k, v in sorted(table.items())]


def _decode_tuple_table(entries: Sequence[Any], expected_arity: int) -> dict[Any, float]:
    out: dict[Any, float] = {}
    for key_list, val in entries:
        if len(key_list) != expected_arity:
            raise ValueError(f"条件概率表键维度不匹配：期望 {expected_arity}，实际 {key_list!r}")
        out[tuple(int(x) for x in key_list)] = float(val)
    return out


def _encode_array(arr: Optional[np.ndarray]) -> Optional[dict[str, Any]]:
    if arr is None:
        return None
    return {
        "shape": [int(d) for d in arr.shape],
        "dtype": str(arr.dtype),
        "data": arr.tolist(),
    }


def _decode_array(item: Optional[Mapping[str, Any]]) -> Optional[np.ndarray]:
    if item is None:
        return None
    dtype = np.dtype(str(item["dtype"]))
    expected_shape = tuple(int(d) for d in item["shape"])
    arr = np.asarray(item["data"], dtype=dtype)
    if arr.shape != expected_shape:
        raise ValueError(f"模型数组形状不匹配：期望 {expected_shape}，实际 {arr.shape}")
    return arr


def save_bn_params(
    params: LearnedBNParams,
    path: str | Path,
    *,
    metadata: Mapping[str, Any] | None = None,
) -> Path:
    """将拟合完成的 LearnedBNParams 原子保存为 JSON（支持 .json.gz 压缩）。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(params.to_dict(metadata=metadata), ensure_ascii=False, indent=2)
    raw_bytes = gzip.compress(text.encode("utf-8")) if target.name.endswith(".gz") else text.encode("utf-8")
    with NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp_path = Path(tmp.name)
        try:
            tmp.write(raw_bytes)
            tmp.flush()
            tmp.close()
            tmp_path.replace(target)
        finally:
            tmp_path.unlink(missing_ok=True)
    return target


def load_bn_params(path: str | Path) -> LearnedBNParams:
    """从磁盘 JSON（或 .json.gz）模型文件加载完整的 LearnedBNParams。"""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"模型文件不存在：{source}")
    if source.name.endswith(".gz"):
        with gzip.open(source, "rt", encoding="utf-8") as fh:
            payload = json.load(fh)
    else:
        payload = json.loads(source.read_text(encoding="utf-8"))
    return LearnedBNParams.from_dict(payload)
