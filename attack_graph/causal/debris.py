"""静态只读初筛与后置结构碎片过滤（整合原阶段 2 与阶段 6 剪枝逻辑）。"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from models import classify_physical_benign, edge_key, is_loopback_dns_resolver, process_identity_variants
from os_ontology import (
    AUTH_OR_CONFIG,
    BROADCAST_BUS_HUBS,
    CGROUP_KERNEL_PREFIXES,
    DIR_ENUM_SYSCALLS,
    PERSISTENCE_PREFIXES,
    PKG_CATALOG_SINKS,
    PKG_DEBRIS_MANAGERS,
    PKG_DEBRIS_SINKS,
    PROBE_SYSCALLS,
    PSEUDO_PREFIXES as FACT_PSEUDO_PREFIXES,
    SHELL_BINS,
    TEMP_PREFIXES,
    WEB_APP_USER_PREFIXES,
    base_bin,
    is_infra_daemon,
)
from models import CandidatePool, PipelineContext, TopologyFacts, incomplete_network, network_state
from causal.heal import collect_written_paths, is_passive_kernel_runtime_edge

_USER_DATA_PREFIXES = WEB_APP_USER_PREFIXES + TEMP_PREFIXES
_INTERACTIVE_SHELL_BINS = SHELL_BINS | {"sshd"}
PSEUDO_PREFIXES = FACT_PSEUDO_PREFIXES + ("/dev/",)
_SYSTEM_BIN_DIRS = frozenset({"", "/", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"})
_PKG_ALL_DEBRIS_MANAGERS = PKG_DEBRIS_MANAGERS | frozenset({"apt-get"})
_PKG_ARCHIVE_SUFFIXES = (".deb", ".rpm", ".apk", ".tar.gz", ".tgz")


class PreFilter:
    """模块一统一物理前置约简：单次执行 2 类通用 POSIX 物理良性不变式 + 非用户目录无污染枚举约简。"""

    def __init__(self, topology_facts: TopologyFacts, anchor_keys: set[tuple[Any, ...]] | None = None):
        self.tf = topology_facts
        self.anchor_keys: set[tuple[Any, ...]] = set(anchor_keys or ())

    def apply(self, edges: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        kept: list[dict[str, Any]] = []
        moved: list[dict[str, Any]] = []
        written_files = self.tf.written_files
        consumed_files = self.tf.consumed_files
        for e in edges:
            hit = classify_physical_benign(e, written_files, self.anchor_keys, consumed_files=consumed_files)
            if hit is not None:
                rid, reason = hit
                rec = dict(e)
                rec["origin"] = "excluded"
                rec["prune_stage"] = "s2_prefilter"
                rec["rule_id"] = rid
                rec["reason"] = reason
                moved.append(rec)
                continue
            sc = str(e.get("syscall") or "")
            src = str(e.get("src") or "")
            if sc in DIR_ENUM_SYSCALLS and not self.tf.is_tainted(src):
                if not src.lower().startswith(_USER_DATA_PREFIXES):
                    rec = dict(e)
                    rec["origin"] = "excluded"
                    rec["prune_stage"] = "s2_prefilter"
                    rec["reason"] = "物理约简：非用户业务目录的无污染只读目录枚举，归入排除"
                    moved.append(rec)
                    continue
            kept.append(e)
        return kept, moved


def run_prefilter(
    raw_edges: list[dict[str, Any]],
    anchor_keys: set[tuple[Any, ...]],
    tf: Any,
    anchor_processes: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    channel_input = [e for e in raw_edges if edge_key(e) not in anchor_keys]
    kept, moved = PreFilter(tf, anchor_keys=anchor_keys).apply(channel_input)
    # 对端缺失不能作为安全判据。只让有独立告警实例依据的未知通信进入后续复核。
    seeds = anchor_processes or set()
    ready = []
    for e in kept:
        if incomplete_network(e) and seeds.isdisjoint(e.get("member_processes") or ()):
            moved.append({**e, "origin": "excluded", "prune_stage": "incomplete_network",
                          "reason": "网络端点信息不足，未关联告警进程实例，保留原始记录待核查"})
        else:
            ready.append(e)
    return ready, moved


class DebrisPrune:
    """后置剪枝：包管理碎片、死端读取、本地 DNS 伪连接、自派生空转边。"""

    def __init__(self, poi_anchors: list[tuple[Any, Any, Any]] | None = None):
        self.poi_dirs: set[str] = set()
        self.anchor_keys: set[tuple[Any, Any, Any]] = set()
        if poi_anchors:
            for item in poi_anchors:
                s, sc, d = item[0], item[1], item[2]
                self.anchor_keys.add((s, sc, d))
                for node in (str(s), str(d)):
                    if "/" in node and not node.startswith("unix:") and "->" not in node:
                        parent_dir = "/".join(node.split("/")[:-1]) or "/"
                        if parent_dir not in _SYSTEM_BIN_DIRS:
                            self.poi_dirs.add(parent_dir)

    def is_operational_debris(self, edge: dict[str, Any]) -> bool:
        s = str(edge.get("src", ""))
        d = str(edge.get("dst", ""))
        sc = str(edge.get("syscall", ""))
        prog_s = base_bin(s)
        prog_d = base_bin(d)

        if sc in ("execve", "clone", "fork") or "postinst" in s.lower() or "postinst" in d.lower():
            return False
        if any(p.startswith(p_dir + "/") for p_dir in self.poi_dirs for p in (s, d)):
            return False
        if any(sink in s or sink in d for sink in PKG_CATALOG_SINKS):
            return True
        if (is_infra_daemon(s) or is_infra_daemon(d)) and (
            any(p.startswith(px) for px in CGROUP_KERNEL_PREFIXES for p in (s, d))
            or s in BROADCAST_BUS_HUBS
            or d in BROADCAST_BUS_HUBS
        ):
            return True
        if prog_s in _PKG_ALL_DEBRIS_MANAGERS or prog_d in _PKG_ALL_DEBRIS_MANAGERS:
            other = d if prog_s in _PKG_ALL_DEBRIS_MANAGERS else s
            if other.lower().endswith(_PKG_ARCHIVE_SUFFIXES):
                return False
            if any(sink in other for sink in PKG_DEBRIS_SINKS) or other.startswith("pipe:"):
                return True
            if sc in PROBE_SYSCALLS or sc == "mmap":
                return True
        return False

    @staticmethod
    def _build_topology_signals(
        candidate_pool: list[dict[str, Any]],
        confirmed_map: dict[tuple[Any, Any, Any], dict[str, Any]],
    ) -> tuple[
        set[str],
        set[str],
        dict[str, set[str]],
        dict[str, dict[str, set[str]]],
        set[str],
        set[str],
    ]:
        """从候选池与已确认集构建管道读写、网络流向、父子血缘与交互会话拓扑索引。"""
        proc_has_net_inbound: set[str] = set()
        proc_has_net_outbound: set[str] = set()
        proc_has_high_impact_mutation: set[str] = set()
        parent_of: dict[str, set[str]] = defaultdict(set)
        children_of: dict[str, set[str]] = defaultdict(set)
        pipe_io: dict[str, dict[str, set[str]]] = defaultdict(
            lambda: {"writers": set(), "readers": set()}
        )

        for e in candidate_pool:
            sc = str(e.get("syscall") or "")
            pid = str(e.get("process_id") or "")
            s, d = str(e.get("src") or ""), str(e.get("dst") or "")

            if sc == "write" and d.startswith("pipe:"):
                if pid:
                    pipe_io[d]["writers"].add(pid)
                if s:
                    pipe_io[d]["writers"].add(s)
            if sc in ("read", "open") and s.startswith("pipe:"):
                if pid:
                    pipe_io[s]["readers"].add(pid)
                if d:
                    pipe_io[s]["readers"].add(d)

            if sc in ("connect", "sendto", "write") and network_state(d) == "external":
                if pid:
                    proc_has_net_outbound.add(pid)
                if s:
                    proc_has_net_outbound.add(s)
            if sc in ("accept", "recvfrom", "read") and network_state(s) == "external":
                if pid:
                    proc_has_net_inbound.add(pid)
                if d:
                    proc_has_net_inbound.add(d)

            if sc in ("write", "create", "rename", "chmod", "chown", "symlink"):
                is_pseudo = d.startswith(PSEUDO_PREFIXES) or d.startswith("/dev/")
                is_persist = d.startswith(PERSISTENCE_PREFIXES)
                is_auth = d in AUTH_OR_CONFIG or "authorized_keys" in d
                if not is_pseudo or is_persist or is_auth:
                    if pid:
                        proc_has_high_impact_mutation.add(pid)
                    if s:
                        proc_has_high_impact_mutation.add(s)

            if sc in ("execve", "clone", "fork"):
                for _, p in e.get("src_identities", []):
                    for pv in process_identity_variants(p):
                        for cid in process_identity_variants(pid) | {d}:
                            if cid:
                                parent_of[cid].add(pv)
                                children_of[pv].add(cid)
                if s and d and s != d:
                    parent_of[d].add(s)
                    children_of[s].add(d)

        interactive_session_procs: set[str] = set()
        for e in confirmed_map.values():
            s = str(e.get("src") or "")
            d = str(e.get("dst") or "")
            pid = str(e.get("process_id") or "")
            if base_bin(s) in _INTERACTIVE_SHELL_BINS:
                interactive_session_procs.add(s)
                if pid:
                    interactive_session_procs.update(process_identity_variants(pid))
            if base_bin(d) in SHELL_BINS:
                interactive_session_procs.add(d)
                if pid:
                    interactive_session_procs.update(process_identity_variants(pid))

        proc_has_any_delivery = set(proc_has_net_outbound | proc_has_high_impact_mutation)
        while True:
            added = 0
            for p, ch_set in children_of.items():
                if p not in proc_has_any_delivery and any(c in proc_has_any_delivery for c in ch_set):
                    proc_has_any_delivery.add(p)
                    added += 1
            if added == 0:
                break

        return (
            proc_has_net_inbound,
            proc_has_net_outbound,
            parent_of,
            pipe_io,
            interactive_session_procs,
            proc_has_any_delivery,
        )

    def apply(
        self,
        confirmed_map: dict[tuple[Any, Any, Any], dict[str, Any]],
        candidate_pool: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[tuple[Any, Any, Any], dict[str, Any]], list[dict[str, Any]]]:
        """基于候选图拓扑信号过滤包管理碎片、本地 DNS 伪桥接与死端认证读取。"""
        filtered: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
        moved: list[dict[str, Any]] = []

        if not candidate_pool:
            for key, edge in confirmed_map.items():
                if edge.get("class") == "anchor" or key in self.anchor_keys:
                    filtered[key] = edge
                elif self.is_operational_debris(edge):
                    moved.append({**edge, "origin": "excluded", "reason": "因果路由器：包管理内部死端伴生碎片，归入排除"})
                else:
                    filtered[key] = edge
            return filtered, moved

        (
            proc_has_net_inbound,
            proc_has_net_outbound,
            parent_of,
            pipe_io,
            interactive_session_procs,
            proc_has_any_delivery,
        ) = self._build_topology_signals(candidate_pool, confirmed_map)

        for key, edge in confirmed_map.items():
            if edge.get("class") == "anchor" or key in self.anchor_keys:
                filtered[key] = edge
                continue

            s = str(edge.get("src") or "")
            sc = str(edge.get("syscall") or "")
            d = str(edge.get("dst") or "")
            pid = str(edge.get("process_id") or "")

            if is_loopback_dns_resolver(s) or is_loopback_dns_resolver(d):
                moved.append({**edge, "origin": "excluded", "reason": "因果路由器：排除系统内部本地DNS存根解析伪桥接"})
                continue

            if s.startswith("pipe:") or d.startswith("pipe:"):
                p_id = s if s.startswith("pipe:") else d
                pipe_info = pipe_io.get(p_id, {"writers": set(), "readers": set()})
                has_net_writer = any(
                    w in proc_has_net_outbound or w in proc_has_net_inbound or base_bin(w) in ("curl", "wget")
                    for w in pipe_info["writers"]
                )
                has_exec_reader = any(base_bin(r) in SHELL_BINS for r in pipe_info["readers"])
                if has_net_writer and (has_exec_reader or sc == "write"):
                    filtered[key] = edge
                    continue

            if sc in ("read", "open", "sendfile") and s in AUTH_OR_CONFIG:
                reader_has_delivery = (pid in proc_has_any_delivery or d in proc_has_any_delivery)
                is_sshd_auth = ("authorized_keys" in s and base_bin(d) == "sshd")
                parents = parent_of.get(pid, set()) | parent_of.get(d, set())
                is_interactive_recon = (
                    any(p in interactive_session_procs for p in parents)
                    or (pid in interactive_session_procs or d in interactive_session_procs)
                )
                if not reader_has_delivery and not is_sshd_auth and not is_interactive_recon:
                    moved.append({**edge, "origin": "excluded", "reason": "因果路由器：死端认证读取 (无信息流交付且非会话侦察)"})
                    continue

            if self.is_operational_debris(edge):
                moved.append({**edge, "origin": "excluded", "reason": "因果路由器：包管理内部死端伴生碎片，归入排除"})
                continue

            filtered[key] = edge

        return filtered, moved


def _drop_unconfirmed_reason(
    edge: dict[str, Any],
    debris_prune: DebrisPrune,
    written_paths: set[str],
) -> str | None:
    """判定待复核候选是否应归入排除，返回原因或 None。"""
    if str(edge.get("verdict") or "").lower() == "none":
        return "模型已判整束无关"
    if str(edge.get("syscall") or "") in PROBE_SYSCALLS:
        return "待复核纯只读元数据探测或被动内存映射，归入排除"
    if is_passive_kernel_runtime_edge(edge, written_paths=written_paths):
        return "待复核被动共享库或运行时只读伴随，归入排除"
    if debris_prune.is_operational_debris(edge):
        return "待复核包管理内部或基础设施伴生碎片，归入排除"
    return None


def run_post_pruning(
    ctx: PipelineContext,
    purified_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    pool: CandidatePool,
    unpromoted_ambiguous: list[dict[str, Any]],
    pruned_background: list[dict[str, Any]],
    remaining_ambiguous: list[dict[str, Any]],
    excluded_edges: list[dict[str, Any]],
    rule_fastpath_excluded: list[dict[str, Any]] | None = None,
) -> tuple[
    dict[tuple[Any, ...], dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    debris_prune = DebrisPrune(ctx.anchor_triples)
    final_confirmed_map, debris_pruned = debris_prune.apply(
        purified_confirmed, candidate_pool=pool.raw
    )

    rejected: dict[tuple[Any, ...], dict[str, Any]] = {}
    stage_groups = (
        ("rule_v2_benign", rule_fastpath_excluded or ()),
        ("s4_llm_none", excluded_edges),
        ("s2_prefilter", pruned_background),
        ("s5_demoted", unpromoted_ambiguous),
        ("s6_debris", debris_pruned),
    )
    for default_stage, group in stage_groups:
        for edge in group:
            key = edge_key(edge)
            if key not in final_confirmed_map:
                rejected[key] = {
                    **edge,
                    "origin": "excluded",
                    "prune_stage": str(edge.get("prune_stage") or default_stage),
                }

    # 仅保留真正未决且非被动探测/包管理内部碎片的待复核候选（直接复用 pool.facts 单次计算的写入集）。
    written_paths = set(pool.facts.written_files) | collect_written_paths(final_confirmed_map.values())
    final_unexcluded: list[dict[str, Any]] = []
    seen_unexcluded: set[tuple[Any, ...]] = set()
    for edge in remaining_ambiguous:
        key = edge_key(edge)
        if key in final_confirmed_map or key in seen_unexcluded:
            continue
        drop_reason = _drop_unconfirmed_reason(edge, debris_prune, written_paths)
        if drop_reason:
            p_stage = "s4_llm_none" if str(edge.get("verdict") or "").lower() == "none" else "s6_unconfirmed_filter"
            rejected[key] = {**edge, "origin": "excluded", "prune_stage": p_stage, "reason": drop_reason}
            continue
        seen_unexcluded.add(key)
        rec = {**edge, "origin": "kept"}
        rec.setdefault("decision_source", "unexcluded_kept")
        rec.pop("prune_stage", None)
        final_unexcluded.append(rec)
        rejected.pop(key, None)

    for edge in pool.raw:
        key = edge_key(edge)
        if key in final_confirmed_map or key in seen_unexcluded or key in rejected:
            continue
        drop_reason = _drop_unconfirmed_reason(edge, debris_prune, written_paths)
        if drop_reason:
            p_stage = "s4_llm_none" if str(edge.get("verdict") or "").lower() == "none" else "s6_unconfirmed_filter"
            rejected[key] = {**edge, "origin": "excluded", "prune_stage": p_stage, "reason": drop_reason}
            continue
        seen_unexcluded.add(key)
        rec = {**edge, "origin": "kept"}
        rec.setdefault("decision_source", "unexcluded_kept")
        rec.pop("prune_stage", None)
        final_unexcluded.append(rec)

    # 控制点 4B：规则引擎残余未决边（unexcluded_kept）安全裁决
    controller = getattr(ctx, "rule_controller", None)
    if controller is not None and getattr(controller, "enabled", False) and final_unexcluded:
        final_unexcluded, residual_pruned = controller.adjudicate_residual_unconfirmed(
            final_unexcluded, final_confirmed_map
        )
        for edge in residual_pruned:
            key = edge_key(edge)
            if key not in final_confirmed_map:
                rejected[key] = {
                    **edge,
                    "origin": "excluded",
                    "prune_stage": str(edge.get("prune_stage") or "rule_v2_residual"),
                }

    return final_confirmed_map, debris_pruned, final_unexcluded, list(rejected.values())
