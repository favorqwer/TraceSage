"""双向神经符号规则引擎在线控制平面（4 个主动控制点）。

控制点 1（分束前）：边级前置良性快通道（分束前排除确定的正常系统噪音，直接记入 rejected）。
控制点 2（提示词）：展示攻击规则、良性先验、异质束提示与核实的事件关系。
控制点 3（判定后）：复核各层的整组结论、规则引用与样本编号。
控制点 4（因果补全与碎片过滤）：良性防扩散守卫 + 残余未决边（unexcluded_kept）规则裁决。

关闭 --no-rules 时，enabled=False，上述 4 个控制点整体停用，保证消融实验边界绝对干净。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import threading
from typing import Any, Iterable, Mapping

import config_loader as cfg
from models import (
    ObservedRelations,
    build_pipe_peers,
    edge_key,
    incomplete_network,
    is_loopback,
    network_state,
    is_loopback_dns_resolver,
    parse_endpoint,
    pipe_peer_class,
    semantic_object_family,
)
from os_ontology import (
    AUTH_MARKERS,
    BROADCAST_BUS_HUBS,
    BROWSER_XDG_CACHE_MARKERS,
    DATA_IMPACT_BINS,
    MUTATION_SYSCALLS,
    OS_INFRA_DAEMONS,
    PERSIST_MARKERS,
    PKG_ADMIN_ALL,
    SYS_BIN_PREFIXES,
    TEMP_PREFIXES,
    WEB_APP_DIR_MARKERS,
    WEB_APP_USER_PREFIXES,
    base_bin,
    is_postinst_script,
)
from rule_engine.knowledge_base import (
    AttackMotifHit,
    EmpiricalBenignHit,
    PriorStat,
    Sig1,
    UnifiedRuleKB,
)
from rule_engine.review import render_relations, review
from rule_engine.semantics import (
    GraphSemantics,
    NOISE_OBJECT_FAMILIES,
    edge_signature_1hop,
    extract_graph_semantics,
)
from rule_engine.axioms import (
    AttackAxiomHit,
    BenignInvariantHit,
    classify_universal_benign,
    evaluate_attack_axioms,
)

# 统一在线与建库口径的超参常量（消除建库/在线与渲染/守卫门槛分裂）
HIGH_CONF_MOTIF_MIN_PRECISION = 0.70
HIGH_CONF_MOTIF_MIN_SUPPORT = 2
BENIGN_PRIOR_RATIO_THRESHOLD = 0.30


@dataclass
class EdgeRuleAssessment:
    """单条候选边的双向规则评估结果。"""
    sig1: Sig1
    object_family: str
    attack_axioms: list[AttackAxiomHit] = field(default_factory=list)
    attack_motifs: list[AttackMotifHit] = field(default_factory=list)
    universal_benign: BenignInvariantHit | None = None
    empirical_benign: EmpiricalBenignHit | None = None
    prior_stat: PriorStat | None = None

    @property
    def has_attack_evidence(self) -> bool:
        return bool(self.attack_axioms or self.attack_motifs)

    @property
    def has_high_conf_attack(self) -> bool:
        if any(ax.high_confidence for ax in self.attack_axioms):
            return True
        return any(
            m.precision >= HIGH_CONF_MOTIF_MIN_PRECISION
            and m.support_scenarios >= HIGH_CONF_MOTIF_MIN_SUPPORT
            for m in self.attack_motifs
        )

    @property
    def is_safe_benign(self) -> bool:
        return (self.universal_benign is not None) or (self.empirical_benign is not None)

    @property
    def benign_rule_id(self) -> str:
        if self.universal_benign is not None:
            return self.universal_benign.rule_id
        if self.empirical_benign is not None:
            return self.empirical_benign.rule_id
        return ""

    @property
    def benign_reason(self) -> str:
        if self.universal_benign is not None:
            return self.universal_benign.reason
        if self.empirical_benign is not None:
            return self.empirical_benign.reason
        return ""

    @property
    def has_high_benign_prior(self) -> bool:
        if self.is_safe_benign:
            return True
        ps = self.prior_stat
        return ps is not None and ps.attack_hits == 0 and ps.background_hits >= 20 and ps.support_bg_scenarios >= 2


@dataclass
class BundleRuleProfile:
    """单个候选束的聚合双向证据画像（供提示词渲染与全层级整组复核共用）。"""
    size: int
    attack_member_count: int
    high_conf_attack_member_count: int
    benign_prior_member_count: int
    object_families: tuple[str, ...]
    top_axioms: list[tuple[AttackAxiomHit, int]]
    top_motifs: list[tuple[AttackMotifHit, int]]
    max_bg_prior_hits: int
    max_bg_prior_scenarios: int
    is_heterogeneous_with_noise: bool

    @property
    def benign_prior_ratio(self) -> float:
        return (self.benign_prior_member_count / self.size) if self.size > 0 else 0.0

    @property
    def has_attack_evidence(self) -> bool:
        return bool(self.top_axioms or self.top_motifs)

    @property
    def has_high_conf_attack(self) -> bool:
        return self.high_conf_attack_member_count > 0


@dataclass(frozen=True)
class EvidenceIndex:
    """模块二对外产出的只读边级证据索引契约（解耦规则计算与下游图精炼）。"""
    assessments: Mapping[tuple[Any, ...], EdgeRuleAssessment]
    safe_benign_keys: frozenset[tuple[Any, ...]]
    semantics: GraphSemantics | None = None


class NeuroSymbolicRuleController:
    """双向神经符号规则引擎主控制器（单场景生命周期实例）。"""

    def __init__(
        self,
        *,
        enabled: bool = True,
        kb_path: Path | None = None,
        kb_mode: str = "full",
        scenario: str = "",
    ) -> None:
        self.enabled = bool(enabled)
        self.scenario = str(scenario or "")
        self.kb_mode = str(kb_mode or "full").strip().lower()
        self.kb: UnifiedRuleKB | None = (
            UnifiedRuleKB(kb_path=kb_path, kb_mode=self.kb_mode) if self.enabled else None
        )
        self.semantics: GraphSemantics | None = None
        self.pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
        self.anchor_keys: set[tuple[Any, ...]] = set()
        self.relations = ObservedRelations()
        self.assessments: dict[tuple[Any, ...], EdgeRuleAssessment] = {}
        self.evidence_index: EvidenceIndex = EvidenceIndex(assessments={}, safe_benign_keys=frozenset())
        self._stats_lock = threading.Lock()
        self.stats: dict[str, Any] = {
            "enabled": self.enabled,
            "kb_mode": self.kb_mode if self.enabled else "disabled",
            "fastpath_benign_pruned": 0,
            "fastpath_by_rule": {},
            "bundles_with_attack_proof": 0,
            "bundles_with_benign_prior": 0,
            "bundles_with_hetero_hint": 0,
            "guard_checked_none": 0,
            "guard_recall_downgraded": 0,
            "guard_checked_all": 0,
            "guard_precision_downgraded": 0,
            "residual_unconfirmed_pruned": 0,
        }
        if self.enabled and self.kb is not None and self.kb.check_in_sample(self.scenario):
            print(
                f"[IN_SAMPLE_WARNING] 当前测试场景 {self.scenario} 出现在知识库源场景列表中；"
                "本次使用完整规则库，请将该场景标为同源评测，并与未参与建库的场景分开汇总。",
                flush=True,
            )

    def analyze_pool(
        self,
        all_edges: Iterable[Mapping[str, Any]],
        anchor_keys: Iterable[tuple[Any, ...]],
        *,
        written_files: set[str] | frozenset[str] | None = None,
        consumed_files: set[str] | frozenset[str] | None = None,
    ) -> EvidenceIndex:
        """基于全量候选边构建图语义上下文与只读边级证据索引（支持复用单次计算的已写入文件集）。"""
        self.anchor_keys = set(anchor_keys)
        self.relations = ObservedRelations()
        if not self.enabled:
            self.semantics = None
            self.pipe_peers = {}
            self.assessments = {}
            self.evidence_index = EvidenceIndex(assessments={}, safe_benign_keys=frozenset(), semantics=None)
            return self.evidence_index

        edges_by_key: dict[tuple[Any, ...], Mapping[str, Any]] = {}
        for e in all_edges:
            k = edge_key(e)
            edges_by_key.setdefault(k, e)

        sem = extract_graph_semantics(edges_by_key.values(), precomputed_written_files=written_files)
        self.semantics = sem
        self.pipe_peers = build_pipe_peers(edges_by_key)

        sig1_by_key: dict[tuple[Any, ...], Sig1] = {
            k: edge_signature_1hop(e, sem) for k, e in edges_by_key.items()
        }
        motifs_by_key: dict[tuple[Any, ...], list[AttackMotifHit]] = (
            self.kb.match_2hop_attack_motifs(edges_by_key, sig1_by_key, sem)
            if self.kb is not None else {}
        )

        assessments: dict[tuple[Any, ...], EdgeRuleAssessment] = {}
        safe_benign_keys: set[tuple[Any, ...]] = set()
        for k, e in edges_by_key.items():
            s1 = sig1_by_key[k]
            ax_hits = evaluate_attack_axioms(e, sem)
            m_hits = motifs_by_key.get(k) or []
            u_ben = classify_universal_benign(e, sem, self.anchor_keys, consumed_files=consumed_files)
            e_ben = (
                self.kb.match_empirical_benign(e, s1, sem, self.anchor_keys)
                if (self.kb is not None and u_ben is None and not incomplete_network(e)) else None
            )
            prior = self.kb.get_prior_stat(s1) if self.kb is not None else None
            assessment = EdgeRuleAssessment(
                sig1=s1,
                object_family=semantic_object_family(e),
                attack_axioms=ax_hits,
                attack_motifs=m_hits,
                universal_benign=u_ben,
                empirical_benign=e_ben,
                prior_stat=prior,
            )
            assessments[k] = assessment
            if assessment.is_safe_benign and not assessment.has_attack_evidence:
                safe_benign_keys.add(k)
        self.assessments = assessments
        self.evidence_index = EvidenceIndex(
            assessments=assessments,
            safe_benign_keys=frozenset(safe_benign_keys),
            semantics=sem,
        )
        return self.evidence_index

    def assessment_of(self, edge_or_key: Any) -> EdgeRuleAssessment | None:
        if not self.enabled:
            return None
        key = edge_key(edge_or_key) if isinstance(edge_or_key, Mapping) else edge_or_key
        a = self.assessments.get(key)
        if a is None and isinstance(key, tuple) and len(key) >= 3:
            a = self.assessments.get(key[:3])
        return a

    # ---- 控制点 1：边级前置良性快通道（分束前执行） ----

    def filter_benign_fastpath(
        self,
        candidates: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """在进入 3 级分束与大模型前，直接排除物理可证明安全的良性候选边。"""
        if not self.enabled:
            return list(candidates), []

        remaining: list[dict[str, Any]] = []
        pruned: list[dict[str, Any]] = []
        rule_counts: dict[str, int] = self.stats["fastpath_by_rule"]

        for edge in candidates:
            a = self.assessment_of(edge)
            if a is not None and a.is_safe_benign and not a.has_attack_evidence:
                rid = a.benign_rule_id
                rule_counts[rid] = rule_counts.get(rid, 0) + 1
                rec = dict(edge)
                rec["origin"] = "excluded"
                rec["decision_source"] = "rule_benign_fastpath"
                rec["prune_stage"] = "rule_v2_benign"
                rec["rule_id"] = rid
                rec["reason"] = a.benign_reason
                pruned.append(rec)
            else:
                remaining.append(edge)

        self.stats["fastpath_benign_pruned"] += len(pruned)
        return remaining, pruned

    # ---- 控制点 2：分组结构参考、事件关系与渲染 ----

    def profile_bundle(
        self,
        item: Mapping[str, Any],
        records: Mapping[Any, Mapping[str, Any]],
    ) -> BundleRuleProfile:
        """聚合一个束内全部成员边的双向规则证据。"""
        members = list(item.get("members") or ())
        if not self.enabled or not members:
            return BundleRuleProfile(
                size=len(members), attack_member_count=0, high_conf_attack_member_count=0,
                benign_prior_member_count=0, object_families=(), top_axioms=[], top_motifs=[],
                max_bg_prior_hits=0, max_bg_prior_scenarios=0, is_heterogeneous_with_noise=False,
            )

        axiom_counts: dict[str, tuple[AttackAxiomHit, int]] = {}
        motif_counts: dict[str, tuple[AttackMotifHit, int]] = {}
        families: set[str] = set()
        atk_cnt = 0
        hi_atk_cnt = 0
        ben_prior_cnt = 0
        max_bg_hits = 0
        max_bg_scs = 0

        for triple in members:
            a = self.assessment_of(triple)
            if a is None:
                rec = records.get(triple)
                if rec is not None:
                    a = self.assessment_of(rec)
            if a is None:
                continue
            families.add(a.object_family)
            if a.has_attack_evidence:
                atk_cnt += 1
            if a.has_high_conf_attack:
                hi_atk_cnt += 1
            if a.has_high_benign_prior:
                ben_prior_cnt += 1
                if a.prior_stat is not None:
                    max_bg_hits = max(max_bg_hits, a.prior_stat.background_hits)
                    max_bg_scs = max(max_bg_scs, a.prior_stat.support_bg_scenarios)
            seen_ax: set[str] = set()
            for ax in a.attack_axioms:
                if ax.axiom_id in seen_ax:
                    continue
                seen_ax.add(ax.axiom_id)
                prev = axiom_counts.get(ax.axiom_id)
                axiom_counts[ax.axiom_id] = (ax, (prev[1] if prev else 0) + 1)
            seen_m: set[str] = set()
            for m in a.attack_motifs:
                if m.motif_id in seen_m:
                    continue
                seen_m.add(m.motif_id)
                prev = motif_counts.get(m.motif_id)
                motif_counts[m.motif_id] = (m, (prev[1] if prev else 0) + 1)

        top_axioms = sorted(
            axiom_counts.values(),
            key=lambda pair: (-pair[1], pair[0].axiom_id),
        )[:2]
        top_motifs = sorted(
            motif_counts.values(),
            key=lambda pair: (-pair[1], -pair[0].precision, -pair[0].llr, pair[0].motif_id),
        )[:2]

        sorted_fams = tuple(sorted(families))
        all_dirs = [str(d) for d in (item.get("all_dirs") or ())]
        has_mixed_pipe_peers = (
            any(d.startswith("自管道 ") for d in all_dirs)
            and any(d.startswith("管道对端 ") for d in all_dirs)
        )
        is_hetero = (
            int(item.get("level") or 0) <= 1
            and len(members) >= 4
            and (
                (len(sorted_fams) >= 2 and bool(families & NOISE_OBJECT_FAMILIES))
                or has_mixed_pipe_peers
            )
        )
        return BundleRuleProfile(
            size=len(members),
            attack_member_count=atk_cnt,
            high_conf_attack_member_count=hi_atk_cnt,
            benign_prior_member_count=ben_prior_cnt,
            object_families=sorted_fams,
            top_axioms=top_axioms,
            top_motifs=top_motifs,
            max_bg_prior_hits=max_bg_hits,
            max_bg_prior_scenarios=max_bg_scs,
            is_heterogeneous_with_noise=is_hetero,
        )

    def render_bundle_evidence(
        self,
        item: dict[str, Any],
        records: Mapping[Any, Mapping[str, Any]],
    ) -> list[str]:
        """生成面向大模型的分组结构参考与事件关系，并同步挂载审计元数据。"""
        if not self.enabled:
            item["_rag_rules"] = []
            item["_rule_profile"] = None
            return []

        profile = self.profile_bundle(item, records)
        item["_rule_profile"] = profile
        item["_rule_ids"] = []
        rag_rules: list[dict[str, Any]] = []
        lines: list[str] = []

        if profile.has_attack_evidence:
            with self._stats_lock:
                self.stats["bundles_with_attack_proof"] += 1
            lines.append(cfg.render_section(
                "evidence_rule.md", "attack_header",
                HIT=profile.attack_member_count, SIZE=profile.size,
            ))
            idx = 0
            for ax, cnt in profile.top_axioms:
                idx += 1
                rid = f"A{idx}"
                item["_rule_ids"].append(rid)
                rag_rules.append({
                    "rule_id": ax.axiom_id,
                    "motif_id": ax.axiom_id,
                    "source": "universal_axiom",
                    "tactic": ax.tactic,
                    "matched_members": cnt,
                })
                lines.append(cfg.render_section(
                    "evidence_rule.md", "axiom_row",
                    RID=rid, AXIOM=ax.axiom_id, TACTIC=ax.tactic,
                    TITLE=ax.title, COUNT=cnt, DETAIL=ax.detail,
                ))
            for m, cnt in profile.top_motifs:
                idx += 1
                rid = f"M{idx}"
                item["_rule_ids"].append(rid)
                rag_rules.append({
                    "rule_id": m.motif_id,
                    "motif_id": m.motif_id,
                    "source": "unified_kb_2hop",
                    "direction": m.direction,
                    "precision": round(m.precision, 4),
                    "lr": round(m.llr, 4),
                    "weighted_lr": round(m.llr, 4),
                    "llr": round(m.llr, 4),
                    "support_scenarios": m.support_scenarios,
                    "matched_members": cnt,
                })
                lines.append(cfg.render_section(
                    "evidence_rule.md", "motif_row",
                    RID=rid, MOTIF=m.motif_id, COUNT=cnt,
                    PRECISION=f"{m.precision:.2f}",
                    ATTACK=m.attack_hits, BACKGROUND=m.background_hits,
                    SCENARIOS=m.support_scenarios,
                    HOP1=f"{m.hop1[0]} --{m.hop1[1]}--> {m.hop1[2]}",
                    HOP2=f"{m.hop2[0]} --{m.hop2[1]}--> {m.hop2[2]}",
                    PARTNER=f"{m.partner_triple[0]} --{m.partner_triple[1]}--> {m.partner_triple[2]}",
                ))
        else:
            lines.append(cfg.render_section("evidence_rule.md", "attack_empty"))

        if profile.benign_prior_ratio >= BENIGN_PRIOR_RATIO_THRESHOLD and profile.max_bg_prior_hits > 0:
            with self._stats_lock:
                self.stats["bundles_with_benign_prior"] += 1
            lines.append(cfg.render_section(
                "evidence_rule.md", "benign_prior",
                PCT=int(round(profile.benign_prior_ratio * 100)),
                BACKGROUND=profile.max_bg_prior_hits,
                SCENARIOS=profile.max_bg_prior_scenarios,
            ))

        if profile.is_heterogeneous_with_noise:
            with self._stats_lock:
                self.stats["bundles_with_hetero_hint"] += 1
            lines.append(cfg.render_section(
                "evidence_rule.md", "hetero_warning",
                FAMILIES=" / ".join(profile.object_families[:5]),
            ))

        item["_rag_rules"] = rag_rules
        lines.extend(render_relations(self.relations, item["members"]))
        return lines

    # ---- 控制点 3：全层级整组复核 ----

    def verify_batch_verdicts(
        self,
        items: list[dict[str, Any]],
        verdicts: dict[str, dict[str, Any]],
        records: Mapping[Any, Mapping[str, Any]] | None = None,
        *,
        last_level: bool = False,
    ) -> dict[str, int]:
        """先对可细拆的多边束核验，再对所有层级检查证据冲突、引用和成员编号。"""
        batch_stats = self._verify_groups(items, verdicts, records, last_level=last_level)
        if self.enabled:
            extra = review(self, items, verdicts)
            batch_stats.update(extra)
            with self._stats_lock:
                for key, value in extra.items():
                    field = "guard_" + key
                    self.stats[field] = self.stats.get(field, 0) + value
        return batch_stats

    def _verify_groups(
        self, items: list[dict[str, Any]], verdicts: dict[str, dict[str, Any]],
        records: Mapping[Any, Mapping[str, Any]] | None, *, last_level: bool,
    ) -> dict[str, int]:
        """多边束的规则核验。
        1. Recall Guard（防漏报）：多边束（size > 1 且非最深层）判 none 但命中高置信攻击公理或高准 2 跳基模 → 降级 mixed 细拆复核；
        2. Precision Guard（防误报）：粗粒度大束（L0/L1, size >= 4 且非最深层）判 all 但对象语义异质
           或含高比例良性先验成员且零攻击命中 → 降级 mixed 拆开再判。
        """
        batch_stats = {
            "checked_none": 0,
            "recall_downgraded": 0,
            "checked_all": 0,
            "precision_downgraded": 0,
        }
        if not self.enabled or last_level:
            return batch_stats

        recs = records or {}
        for item in items:
            row = verdicts.get(item["id"])
            if not row:
                continue
            verdict = str(row.get("verdict") or "").lower()
            profile: BundleRuleProfile | None = item.get("_rule_profile")
            if profile is None:
                profile = self.profile_bundle(item, recs)
                item["_rule_profile"] = profile

            if verdict == "none":
                if profile.size <= 1:
                    continue
                batch_stats["checked_none"] += 1
                with self._stats_lock:
                    self.stats["guard_checked_none"] += 1
                if profile.has_high_conf_attack:
                    top_tag = (
                        profile.top_axioms[0][0].axiom_id
                        if profile.top_axioms
                        else (profile.top_motifs[0][0].motif_id if profile.top_motifs else "ATTACK_PROOF")
                    )
                    row["verdict"] = "mixed"
                    row["_rule_guard"] = f"recall_guard:{top_tag}"
                    batch_stats["recall_downgraded"] += 1
                    with self._stats_lock:
                        self.stats["guard_recall_downgraded"] += 1
            elif verdict == "all":
                batch_stats["checked_all"] += 1
                with self._stats_lock:
                    self.stats["guard_checked_all"] += 1
                lvl = int(item.get("level") or 0)
                if lvl <= 1 and profile.size >= 4:
                    if profile.is_heterogeneous_with_noise:
                        row["verdict"] = "mixed"
                        row["_rule_guard"] = f"precision_guard:hetero({','.join(profile.object_families[:3])})"
                        batch_stats["precision_downgraded"] += 1
                        with self._stats_lock:
                            self.stats["guard_precision_downgraded"] += 1
                    elif (
                        profile.benign_prior_ratio >= BENIGN_PRIOR_RATIO_THRESHOLD
                        and not profile.has_attack_evidence
                    ):
                        pct = int(round(profile.benign_prior_ratio * 100))
                        row["verdict"] = "mixed"
                        row["_rule_guard"] = f"precision_guard:benign_prior({pct}%)"
                        batch_stats["precision_downgraded"] += 1
                        with self._stats_lock:
                            self.stats["guard_precision_downgraded"] += 1

        return batch_stats

    # ---- 残余未决边（unexcluded_kept）规则裁决 ----

    def adjudicate_residual_unconfirmed(
        self,
        unexcluded_edges: list[dict[str, Any]],
        confirmed_map: Mapping[tuple[Any, ...], Mapping[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """对扇出/空拆等未获大模型确认的残余边做规则裁决，返回 (保留, 规则排除)。"""
        if not self.enabled:
            return list(unexcluded_edges), []

        confirmed_procs: set[str] = set()
        anchor_pairs: set[str] = set()
        for e in confirmed_map.values():
            ds = str(e.get("decision_source") or "")
            if ds in ("llm_all", "llm_witness", "anchor"):
                if str(e.get("src_label") or "") == "Process":
                    confirmed_procs.add(str(e.get("src") or ""))
                if str(e.get("dst_label") or "") == "Process":
                    confirmed_procs.add(str(e.get("dst") or ""))
            if ds == "anchor" or e.get("class") == "anchor":
                for ep in (str(e.get("src") or ""), str(e.get("dst") or "")):
                    hp = self._host_pair_of(ep)
                    if hp and not is_loopback(ep):
                        anchor_pairs.add(hp)

        kept: list[dict[str, Any]] = []
        pruned: list[dict[str, Any]] = []
        deferred_bind: list[dict[str, Any]] = []

        for edge in unexcluded_edges:
            key = edge_key(edge)
            if key in self.anchor_keys or edge.get("class") == "anchor":
                kept.append(edge)
                continue

            a = self.assessment_of(edge)
            # 1) 命中安全良性规则且无攻击证据 → 直接排除
            if a is not None and a.is_safe_benign and not a.has_attack_evidence:
                rec = dict(edge)
                rec["origin"] = "excluded"
                rec["prune_stage"] = "rule_v2_benign"
                rec["rule_id"] = a.benign_rule_id
                rec["reason"] = a.benign_reason
                pruned.append(rec)
                continue

            # 1.5) 监听套接字建立边延后裁决：同端点已有保留会话连接时保留
            if str(edge.get("syscall") or "") in ("bind", "listen"):
                deferred_bind.append(edge)
                continue

            # 2) 仅对 unexcluded_kept 做残余相关性裁决
            if self._is_unconfirmed_attack_relevant(
                edge, a, confirmed_procs, self.semantics, self.pipe_peers, anchor_pairs,
            ):
                kept.append(edge)
            else:
                rec = dict(edge)
                rec["origin"] = "excluded"
                rec["prune_stage"] = "rule_v2_residual"
                rec["reason"] = "规则裁决：未确认残余边无攻击公理/2跳命中，且不涉及高危物理动作或已确认攻击进程管道"
                pruned.append(rec)

        if deferred_bind:
            session_endpoints: set[str] = set()
            for item in list(confirmed_map.values()) + kept:
                for side in ("src", "dst"):
                    ep = str(item.get(side) or "")
                    if "->" in ep:
                        left, right = ep.split("->", 1)
                        session_endpoints.add(left.lower().removeprefix("::ffff:"))
                        session_endpoints.add(right.lower().removeprefix("::ffff:"))
            for edge in deferred_bind:
                endpoint = str(edge.get("dst") or "").strip().lower().removeprefix("::ffff:")
                if endpoint in session_endpoints:
                    kept.append(edge)
                else:
                    rec = dict(edge)
                    rec["origin"] = "excluded"
                    rec["prune_stage"] = "rule_v2_residual"
                    rec["reason"] = "规则裁决：未确认残余边无攻击公理/2跳命中，且不涉及高危物理动作或已确认攻击进程管道"
                    pruned.append(rec)

        self.stats["residual_unconfirmed_pruned"] += len(pruned)
        return kept, pruned

    @staticmethod
    def _host_pair_of(endpoint: str) -> str:
        if network_state(endpoint) == "unknown":
            return ""
        left, right = parse_endpoint(endpoint)
        if left and right and ":" in left and ":" in right:
            return "|".join(sorted((left.rsplit(":", 1)[0], right.rsplit(":", 1)[0])))
        return ""

    @staticmethod
    def _is_unconfirmed_attack_relevant(
        edge: Mapping[str, Any],
        assessment: EdgeRuleAssessment | None,
        confirmed_procs: set[str],
        sem: GraphSemantics | None = None,
        pipe_peers: Mapping[str, tuple[frozenset[str], frozenset[str]]] | None = None,
        anchor_pairs: set[str] | None = None,
    ) -> bool:
        if assessment is not None and assessment.has_attack_evidence:
            return True

        s = str(edge.get("src") or "")
        sc = str(edge.get("syscall") or "")
        d = str(edge.get("dst") or "")
        sl = str(edge.get("src_label") or "")
        dl = str(edge.get("dst_label") or "")
        s_low, d_low = s.lower(), d.lower()
        sb, db = base_bin(s), base_bin(d)

        # 1. 非底层基础设施守护进程的进程执行/派生/退出
        if sc in ("execve", "execveat", "clone", "fork", "vfork", "exit", "exit_group"):
            if sb not in OS_INFRA_DAEMONS and db not in OS_INFRA_DAEMONS:
                return True

        if incomplete_network(edge):
            return False

        # 2. 已确认攻击进程的非 DNS 网络通信（含外联与本地服务端口），或与锚点同主机对的非回环外联
        if ("->" in s and not is_loopback_dns_resolver(s)) or ("->" in d and not is_loopback_dns_resolver(d)):
            if s in confirmed_procs or d in confirmed_procs:
                return True
            if anchor_pairs:
                for ep in (s, d):
                    if "->" in ep and not is_loopback(ep):
                        hp = NeuroSymbolicRuleController._host_pair_of(ep)
                        if hp and hp in anchor_pairs:
                            return True

        # 3. 有效文件变更（含 p2f 创建写 open 与 postinst 写操作；排除日志/用户运行时/缓存/伪文件系统与匿名管道）
        is_p2f_open = sc in ("open", "openat", "openat2") and sl == "Process" and dl == "File"
        if sc in MUTATION_SYSCALLS or is_p2f_open:
            target = d_low if dl == "File" else s_low
            skip_mut_px = ("/var/log/", "/run/user/", "/var/run/user/", "/proc/", "/sys/", "/dev/", "pipe:")
            if not target.startswith(skip_mut_px) and not any(m in target for m in BROWSER_XDG_CACHE_MARKERS):
                if sc in MUTATION_SYSCALLS or is_postinst_script(s, d) or target.startswith(
                    WEB_APP_USER_PREFIXES + TEMP_PREFIXES + ("/usr/local/",)
                ):
                    return True

        # 4. 认证、持久化、/etc/hosts、临时空间、活跃服务套接字、业务/用户数据读取及数据收集工具读取
        if sc in ("read", "readv", "open", "openat", "openat2", "mmap", "recvfrom", "write"):
            skip_read_px = (
                "/var/log/", "/var/cache/", "/run/", "/var/run/",
                "/proc/", "/sys/", "/dev/", "/var/lib/dpkg/", "/var/lib/apt/",
            )
            if sem is not None and s in sem.written_files and sl != "Process":
                if not s_low.startswith(skip_read_px) and not any(m in s_low for m in BROWSER_XDG_CACHE_MARKERS):
                    return True
            skip_impact_px = SYS_BIN_PREFIXES + (
                "/usr/share/", "/proc/", "/sys/", "/dev/", "/var/cache/", "/run/", "/var/run/", "/etc/",
            )
            if db in DATA_IMPACT_BINS and d in confirmed_procs and s.startswith("/"):
                if not s_low.startswith(skip_impact_px):
                    return True
            for p_low in (s_low, d_low):
                if any(m in p_low for m in AUTH_MARKERS + PERSIST_MARKERS) or p_low == "/etc/hosts":
                    return True
                if p_low.endswith(".sock") and p_low not in BROADCAST_BUS_HUBS:
                    if s in confirmed_procs or d in confirmed_procs:
                        return True
                if p_low.startswith(TEMP_PREFIXES):
                    return True
                if p_low.startswith(WEB_APP_USER_PREFIXES) or any(m in p_low for m in WEB_APP_DIR_MARKERS):
                    if not any(m in p_low for m in BROWSER_XDG_CACHE_MARKERS):
                        if s in confirmed_procs or d in confirmed_procs or any(
                            tok in p_low for tok in ("passwd", "shadow", ".ssh")
                        ):
                            return True

        # 5. 已确认非守护/非包管理攻击进程的跨程序（或非守护悬空）匿名管道通信（严格排除同程序自管道）
        if s_low.startswith("pipe:") or d_low.startswith("pipe:"):
            actor = d if s_low.startswith("pipe:") else s
            if base_bin(actor) not in PKG_ADMIN_ALL and actor in confirmed_procs:
                p_cls = pipe_peer_class(edge, pipe_peers)
                if p_cls is None or not p_cls.startswith("自管道 "):
                    return True

        return False

    def audit_summary(self) -> dict[str, Any]:
        return {
            **self.stats,
            "relationship_audit": {
                "observed_exchanges": self.relations.exchanges,
                "context_keys": len(self.relations.notes),
                "review_keys": len(self.relations.connected),
            },
            "kb": self.kb.summary_dict(self.scenario) if self.kb is not None else None,
        }
