"""统一单文件知识库加载器与物理连续性 2 跳匹配引擎（零留一折、跨数据集便携）。

知识库格式（schema_version = "nsre-v2"）：
  output/rule-kg/v2/knowledge_base.json
由单一训练数据源一次性构建，包含：
  - attack_motifs_2hop: 11 类动作规范化 2 跳因果攻击基模（带训练查准率、跨场景支持数、对数似然比）
  - benign_patterns_1hop: 零攻击跨主机规范化良性行为基线（带物理安全守卫）
  - prior_stats_1hop: 全量 1 跳语义签名的历史攻击/背景统计（供提示词对比先验使用）
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Mapping

from models import edge_key, incomplete_network
from os_ontology import (
    AUTH_MARKERS,
    EXEC_SPAWN_SYSCALLS,
    MUTATION_SYSCALLS,
    PERSIST_MARKERS,
    edge_process_ids,
    is_postinst_script,
)
from rule_engine.semantics import (
    GraphSemantics,
    SAFE_EMPIRICAL_BENIGN_ROLES,
)

SCHEMA_VERSION = "nsre-v2"
HIGH_FANOUT_NET_HUB_THRESHOLD = 50
_NET_ONLY_ACTIONS: frozenset[str] = frozenset({"NET_IN", "NET_OUT"})

Sig1 = tuple[str, str, str]
Sig2 = tuple[str, Sig1, Sig1]


@dataclass(frozen=True)
class AttackMotifHit:
    """命中的一条单库 2 跳因果攻击基模及当前图中的物理证据边。"""
    motif_id: str
    direction: str          # "F2" (当前边为第1跳) | "B2" (当前边为第2跳)
    hop1: Sig1
    hop2: Sig1
    precision: float
    llr: float
    support_scenarios: int
    attack_hits: int
    background_hits: int
    partner_triple: tuple[str, str, str]


@dataclass(frozen=True)
class EmpiricalBenignHit:
    """命中的一条单库零攻击良性基线规则。"""
    rule_id: str
    sig1: Sig1
    background_hits: int
    support_scenarios: int
    reason: str


@dataclass(frozen=True)
class PriorStat:
    """单条 1 跳语义签名在源知识库中的历史对比统计。"""
    sig1: Sig1
    attack_hits: int
    background_hits: int
    support_bg_scenarios: int

    @property
    def benign_rate(self) -> float:
        tot = self.attack_hits + self.background_hits
        return (self.background_hits / tot) if tot > 0 else 0.0


class _TemporalTop2Bucket:
    """单桶时间极值摘要（每桶最多保留 4 条代表边，将 2 跳匹配最坏复杂度从 O(N^2) 降至 O(N) 且结果严格等价）。

    - keep_max=True（用于 F2 第 2 跳）：保留最多 2 条 pt1<=0 边 + pt1 最大的前 2 条边。
      任意查询 (k, t0) 存在满足 pk!=k 且 (t0<=0 or pt1<=0 or pt1>=t0) 的边，当且仅当这 4 条中存在一条满足。
    - keep_max=False（用于 B2 第 1 跳）：保留最多 2 条 pt0<=0 边 + pt0 最小的前 2 条边。
      任意查询 (k, t1) 存在满足 pk!=k 且 (pt0<=0 or t1<=0 or pt0<=t1) 的边，当且仅当这 4 条中存在一条满足。
    """

    __slots__ = ("keep_max", "zero_items", "pos_items")

    def __init__(self, keep_max: bool) -> None:
        self.keep_max = keep_max
        self.zero_items: list[tuple[tuple[Any, ...], tuple[str, str, str]]] = []
        self.pos_items: list[tuple[int, tuple[Any, ...], tuple[str, str, str]]] = []

    def add(self, pk: tuple[Any, ...], ptriple: tuple[str, str, str], ts: int) -> None:
        if ts <= 0:
            if len(self.zero_items) < 2 and all(x[0] != pk for x in self.zero_items):
                self.zero_items.append((pk, ptriple))
            return
        for existing in self.pos_items:
            if existing[1] == pk:
                return
        self.pos_items.append((ts, pk, ptriple))
        if self.keep_max:
            self.pos_items.sort(key=lambda x: (-x[0], x[2]))
        else:
            self.pos_items.sort(key=lambda x: (x[0], x[2]))
        if len(self.pos_items) > 2:
            del self.pos_items[2:]

    def find_partner(
        self,
        self_k: tuple[Any, ...],
        self_ts: int,
    ) -> tuple[str, str, str] | None:
        for pk, ptriple in self.zero_items:
            if pk != self_k:
                return ptriple
        for ts, pk, ptriple in self.pos_items:
            if pk == self_k:
                continue
            if self.keep_max:
                if self_ts > 0 and self_ts > ts:
                    break
            else:
                if self_ts > 0 and ts > self_ts:
                    break
            return ptriple
        return None


class _NodeSigIndex:
    """单个 (顶点类型, 顶点名, 1跳签名) 下的三层压缩索引：全量桶、无 PID 桶、按 PID 分桶。"""

    __slots__ = ("keep_max", "any_bucket", "nopid_bucket", "by_pid")

    def __init__(self, keep_max: bool) -> None:
        self.keep_max = keep_max
        self.any_bucket = _TemporalTop2Bucket(keep_max)
        self.nopid_bucket = _TemporalTop2Bucket(keep_max)
        self.by_pid: dict[str, _TemporalTop2Bucket] = {}

    def add(
        self,
        pk: tuple[Any, ...],
        ptriple: tuple[str, str, str],
        ts: int,
        ppids: set[str],
    ) -> None:
        self.any_bucket.add(pk, ptriple, ts)
        if not ppids:
            self.nopid_bucket.add(pk, ptriple, ts)
            return
        for pid in ppids:
            b = self.by_pid.get(pid)
            if b is None:
                b = _TemporalTop2Bucket(self.keep_max)
                self.by_pid[pid] = b
            b.add(pk, ptriple, ts)

    def find_partner(
        self,
        self_k: tuple[Any, ...],
        self_ts: int,
        need_pid: bool,
        my_pids: set[str],
    ) -> tuple[str, str, str] | None:
        if not need_pid or not my_pids:
            return self.any_bucket.find_partner(self_k, self_ts)
        hit = self.nopid_bucket.find_partner(self_k, self_ts)
        if hit is not None:
            return hit
        if not self.by_pid:
            return None
        # 迭代较小集合，避免大 PID 集无谓扫描
        if len(my_pids) <= len(self.by_pid):
            for pid in sorted(my_pids):
                b = self.by_pid.get(pid)
                if b is not None:
                    hit = b.find_partner(self_k, self_ts)
                    if hit is not None:
                        return hit
        else:
            for pid in sorted(self.by_pid):
                if pid in my_pids:
                    hit = self.by_pid[pid].find_partner(self_k, self_ts)
                    if hit is not None:
                        return hit
        return None


def build_2hop_node_indices(
    edges_by_key: Mapping[tuple[Any, ...], Mapping[str, Any]],
    sig1_by_key: Mapping[tuple[Any, ...], Sig1],
    *,
    valid_h1: set[Sig1] | None = None,
    valid_h2: set[Sig1] | None = None,
) -> tuple[
    dict[tuple[str, str], dict[Sig1, _NodeSigIndex]],
    dict[tuple[str, str], dict[Sig1, _NodeSigIndex]],
]:
    """构建按 (顶点类型, 实体名) 与 1 跳签名分组的线性压缩出/入邻接索引（离线建库与在线匹配共用）。"""
    out_index: dict[tuple[str, str], dict[Sig1, _NodeSigIndex]] = defaultdict(dict)
    in_index: dict[tuple[str, str], dict[Sig1, _NodeSigIndex]] = defaultdict(dict)

    for k, e in edges_by_key.items():
        if incomplete_network(e):
            continue
        s1 = sig1_by_key[k]
        s = str(e.get("src") or "")
        sc = str(e.get("syscall") or "")
        d = str(e.get("dst") or "")
        sl = str(e.get("src_label") or "")
        dl = str(e.get("dst_label") or "")
        t0 = int(e.get("t0") or 0)
        t1 = int(e.get("t1") or 0)
        triple = (s, sc, d)
        if valid_h2 is None or s1 in valid_h2:
            src_pids = edge_process_ids(e, "src") or edge_process_ids(e, "any")
            node_map = out_index[(sl, s)]
            idx = node_map.get(s1)
            if idx is None:
                idx = _NodeSigIndex(keep_max=True)
                node_map[s1] = idx
            idx.add(k, triple, t1, src_pids)
        if valid_h1 is None or s1 in valid_h1:
            dst_pids = edge_process_ids(e, "dst") or edge_process_ids(e, "any")
            node_map = in_index[(dl, d)]
            idx = node_map.get(s1)
            if idx is None:
                idx = _NodeSigIndex(keep_max=False)
                node_map[s1] = idx
            idx.add(k, triple, t0, dst_pids)

    return out_index, in_index


class UnifiedRuleKB:
    """单文件双极性知识库（支持 full 与 universal 两种加载模式，无留一折）。"""

    def __init__(
        self,
        *,
        kb_path: Path | None = None,
        kb_mode: str = "full",
    ) -> None:
        mode = str(kb_mode or "full").strip().lower()
        if mode not in ("full", "universal"):
            raise ValueError(f"不支持的知识库模式：{kb_mode!r}（仅支持 'full' 或 'universal'）")
        self.kb_mode = mode
        self.kb_path = Path(kb_path) if kb_path is not None else None
        self.schema_version: str = SCHEMA_VERSION
        self.source_scenarios: tuple[str, ...] = ()
        self.attack_motifs_2hop: dict[Sig2, dict[str, Any]] = {}
        self.benign_patterns_1hop: dict[Sig1, dict[str, Any]] = {}
        self.prior_stats_1hop: dict[Sig1, PriorStat] = {}
        self.meta: dict[str, Any] = {}

        if self.kb_mode == "full":
            if self.kb_path is None:
                raise ValueError("完整模式必须提供知识库路径，禁止在没有经验规则时静默运行")
            self._load(self.kb_path)

    def _load(self, path: Path) -> None:
        if not path.is_file():
            raise FileNotFoundError(
                f"统一规则知识库文件缺失：{path}（请先运行 tools/build_rule_kg_v2.py 构建）"
            )
        payload = json.loads(path.read_text(encoding="utf-8"))
        if str(payload.get("schema_version") or "") != SCHEMA_VERSION:
            raise ValueError(
                f"知识库版本不匹配：期望 {SCHEMA_VERSION}，实测 {payload.get('schema_version')!r}"
            )
        self.meta = dict(payload.get("meta") or {})
        self.source_scenarios = tuple(str(s) for s in (payload.get("source_scenarios") or ()))

        for rec in payload.get("attack_motifs_2hop") or ():
            direction = str(rec["direction"])
            h1 = tuple(str(x) for x in rec["hop1"])
            h2 = tuple(str(x) for x in rec["hop2"])
            if len(h1) != 3 or len(h2) != 3:
                continue
            if h1[1] in _NET_ONLY_ACTIONS and h2[1] in _NET_ONLY_ACTIONS:
                continue
            sig2: Sig2 = (direction, h1, h2)  # type: ignore[assignment]
            self.attack_motifs_2hop[sig2] = dict(rec)

        for rec in payload.get("benign_patterns_1hop") or ():
            s1 = tuple(str(x) for x in rec["sig1"])
            if len(s1) != 3:
                continue
            self.benign_patterns_1hop[s1] = dict(rec)  # type: ignore[index]

        for rec in payload.get("prior_stats_1hop") or ():
            s1 = tuple(str(x) for x in rec["sig1"])
            if len(s1) != 3:
                continue
            self.prior_stats_1hop[s1] = PriorStat(  # type: ignore[index]
                sig1=s1,  # type: ignore[arg-type]
                attack_hits=int(rec.get("attack_hits") or 0),
                background_hits=int(rec.get("background_hits") or 0),
                support_bg_scenarios=int(rec.get("support_bg_scenarios") or 0),
            )

        if not (self.attack_motifs_2hop or self.benign_patterns_1hop):
            raise ValueError(f"完整模式未加载任何有效攻击或良性经验规则，请检查知识库：{path}")

    def check_in_sample(self, scenario: str) -> bool:
        """检查目标场景是否出现在当前单库的训练源清单中（用于显式诚实告警）。"""
        return self.kb_mode == "full" and bool(scenario) and (scenario in self.source_scenarios)

    def match_empirical_benign(
        self,
        edge: Mapping[str, Any],
        sig1: Sig1,
        sem: GraphSemantics,
        anchor_keys: set[tuple[Any, ...]] | frozenset[tuple[Any, ...]],
    ) -> EmpiricalBenignHit | None:
        """在严格物理安全守卫下匹配单库零攻击良性基线。"""
        if self.kb_mode != "full" or not self.benign_patterns_1hop:
            return None
        rec = self.benign_patterns_1hop.get(sig1)
        if rec is None:
            return None

        key = edge_key(edge)
        if key in anchor_keys or (isinstance(key, tuple) and key[:3] in anchor_keys) or edge.get("class") == "anchor":
            return None

        s = str(edge.get("src") or "")
        sc = str(edge.get("syscall") or "")
        d = str(edge.get("dst") or "")
        if is_postinst_script(s, d):
            return None
        if sc in EXEC_SPAWN_SYSCALLS or sc in MUTATION_SYSCALLS:
            return None
        if s in sem.written_files or d in sem.written_files:
            return None
        s_low, d_low = s.lower(), d.lower()
        if any(m in s_low or m in d_low for m in AUTH_MARKERS + PERSIST_MARKERS):
            return None

        sr, act, dr = sig1
        if act not in ("READ", "PROBE"):
            return None
        if "N:ext" in sr or "N:ext" in dr or ":W" in sr or ":W" in dr:
            return None
        if sr not in SAFE_EMPIRICAL_BENIGN_ROLES and dr not in SAFE_EMPIRICAL_BENIGN_ROLES:
            return None

        bg_hits = int(rec.get("background_hits") or 0)
        sup = int(rec.get("support_scenarios") or 0)
        rid = str(rec.get("rule_id") or "KB_BENIGN")
        return EmpiricalBenignHit(
            rule_id=rid,
            sig1=sig1,
            background_hits=bg_hits,
            support_scenarios=sup,
            reason=f"知识库良性基线({rid})：源库 {sup} 个场景纯背景 {bg_hits} 次且攻击 0 次（无污染只读）",
        )

    def get_prior_stat(self, sig1: Sig1) -> PriorStat | None:
        if self.kb_mode != "full":
            return None
        return self.prior_stats_1hop.get(sig1)

    def match_2hop_attack_motifs(
        self,
        edges_by_key: Mapping[tuple[Any, ...], Mapping[str, Any]],
        sig1_by_key: Mapping[tuple[Any, ...], Sig1],
        sem: GraphSemantics,
    ) -> dict[tuple[Any, ...], list[AttackMotifHit]]:
        """在当前候选图上执行带物理时序、进程实例连续性与高扇出枢纽防爆炸约束的 O(N) 2 跳匹配。"""
        out: dict[tuple[Any, ...], list[AttackMotifHit]] = defaultdict(list)
        if self.kb_mode != "full" or not self.attack_motifs_2hop:
            return out

        # 按 (顶点类型, 实体名) 建压缩邻接索引，杜绝 Process 路径与 File 路径同名串跳，并将最坏复杂度压至 O(N)
        valid_h1: set[Sig1] = {sig2[1] for sig2 in self.attack_motifs_2hop}
        valid_h2: set[Sig1] = {sig2[2] for sig2 in self.attack_motifs_2hop}
        out_index, in_index = build_2hop_node_indices(
            edges_by_key, sig1_by_key, valid_h1=valid_h1, valid_h2=valid_h2,
        )

        # 预建立 (direction, self_sig) -> list[partner_sig]
        f2_partners: dict[Sig1, list[tuple[Sig1, dict[str, Any]]]] = defaultdict(list)
        b2_partners: dict[Sig1, list[tuple[Sig1, dict[str, Any]]]] = defaultdict(list)
        for (direction, h1, h2), rec in self.attack_motifs_2hop.items():
            if direction == "F2":
                f2_partners[h1].append((h2, rec))
            elif direction == "B2":
                b2_partners[h2].append((h1, rec))

        for k, e in edges_by_key.items():
            s1 = sig1_by_key[k]
            u = str(e.get("src") or "")
            v = str(e.get("dst") or "")
            sl = str(e.get("src_label") or "")
            dl = str(e.get("dst_label") or "")
            t0 = int(e.get("t0") or 0)
            t1 = int(e.get("t1") or 0)
            my_dst_pids = edge_process_ids(e, "dst") or edge_process_ids(e, "any")
            my_src_pids = edge_process_ids(e, "src") or edge_process_ids(e, "any")

            hits_for_edge: list[AttackMotifHit] = []
            seen_mids: set[str] = set()

            # 1) F2: 当前边为第 1 跳 (u -> v)，寻找后继第 2 跳 (v -> w)
            dst_node = (dl, v)
            if s1 in f2_partners and dst_node in out_index:
                is_proc_bridge = (dl == "Process") and (s1[1] not in ("EXEC", "SPAWN"))
                # 高扇出进程枢纽防爆炸约束：防止浏览器的 1 次写文件把 1 万条无关外网连接广播成 2 跳命中
                skip_f2_hub = (
                    is_proc_bridge
                    and s1[1] in _NET_ONLY_ACTIONS
                    and sem.proc_ext_net_degree.get(v, 0) >= HIGH_FANOUT_NET_HUB_THRESHOLD
                )
                if not skip_f2_hub:
                    v_out = out_index[dst_node]
                    for h2, rec in f2_partners[s1]:
                        sig_idx = v_out.get(h2)
                        if sig_idx is None:
                            continue
                        mid = str(rec["motif_id"])
                        if mid in seen_mids:
                            continue
                        partner_triple = sig_idx.find_partner(k, t0, is_proc_bridge, my_dst_pids)
                        if partner_triple is not None:
                            seen_mids.add(mid)
                            hits_for_edge.append(AttackMotifHit(
                                motif_id=mid,
                                direction="F2",
                                hop1=s1,
                                hop2=h2,
                                precision=float(rec.get("precision") or 0.0),
                                llr=float(rec.get("llr") or 0.0),
                                support_scenarios=int(rec.get("support_scenarios") or 0),
                                attack_hits=int(rec.get("attack_hits") or 0),
                                background_hits=int(rec.get("background_hits") or 0),
                                partner_triple=partner_triple,
                            ))

            # 2) B2: 当前边为第 2 跳 (u -> v)，寻找前驱第 1 跳 (x -> u)
            src_node = (sl, u)
            if s1 in b2_partners and src_node in in_index:
                is_proc_bridge = (sl == "Process")
                skip_b2_hub = (
                    is_proc_bridge
                    and s1[1] in _NET_ONLY_ACTIONS
                    and sem.proc_ext_net_degree.get(u, 0) >= HIGH_FANOUT_NET_HUB_THRESHOLD
                )
                if not skip_b2_hub:
                    u_in = in_index[src_node]
                    for h1, rec in b2_partners[s1]:
                        sig_idx = u_in.get(h1)
                        if sig_idx is None:
                            continue
                        mid = str(rec["motif_id"])
                        if mid in seen_mids:
                            continue
                        need_pid = is_proc_bridge and (h1[1] not in ("EXEC", "SPAWN"))
                        partner_triple = sig_idx.find_partner(k, t1, need_pid, my_src_pids)
                        if partner_triple is not None:
                            seen_mids.add(mid)
                            hits_for_edge.append(AttackMotifHit(
                                motif_id=mid,
                                direction="B2",
                                hop1=h1,
                                hop2=s1,
                                precision=float(rec.get("precision") or 0.0),
                                llr=float(rec.get("llr") or 0.0),
                                support_scenarios=int(rec.get("support_scenarios") or 0),
                                attack_hits=int(rec.get("attack_hits") or 0),
                                background_hits=int(rec.get("background_hits") or 0),
                                partner_triple=partner_triple,
                            ))

            if hits_for_edge:
                hits_for_edge.sort(key=lambda h: (-h.precision, -h.llr, -h.support_scenarios, h.motif_id))
                out[k] = hits_for_edge

        return out

    def summary_dict(self, scenario: str = "") -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kb_mode": self.kb_mode,
            "kb_path": str(self.kb_path) if self.kb_path else None,
            "source_scenarios": list(self.source_scenarios),
            "attack_motifs_2hop_count": len(self.attack_motifs_2hop),
            "benign_patterns_1hop_count": len(self.benign_patterns_1hop),
            "prior_stats_1hop_count": len(self.prior_stats_1hop),
            "in_sample_warning": self.check_in_sample(scenario),
        }
