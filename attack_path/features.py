"""研究点二第三阶段模块二：节点观测证据、因果边特征与富图上下文特征提取（问题 18～20）。

全部特征均基于通用操作系统类别、图拓扑度数、实体版本数、连续时间间隔、研究点一通用判定与规则似然比，
不包含任何针对特定场景名称的白名单或人工硬编码规则。
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import math
from typing import Optional

from attack_path.dag import LogicEdge, VersionNode, VersionedDAG

_SYS_BIN_PREFIXES = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")
_SYS_LIB_PREFIXES = ("/usr/lib/", "/lib/", "/lib64/", "/usr/lib64/", "/etc/ld.so", "/usr/share/")
_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_WEB_KEYWORDS = ("/www/", "wp-content", "/uploads/", "/webapps/", ".php", ".jsp", ".war")
_CRED_KEYWORDS = ("authorized_keys", "/etc/shadow", "/etc/passwd", "/etc/cron", "ld.so.preload", "/.ssh/")
_BIZ_PREFIXES = ("/srv/", "/opt/", "/home/")

_SHELL_PROCS = frozenset({"sh", "bash", "dash", "zsh", "ash"})
_NET_TRANSFER_PROCS = frozenset({
    "curl", "wget", "ssh", "scp", "nc", "ncat", "socat", "tar", "gzip", "chmod", "rm", "setsid", "dd",
})
_DAEMON_PROCS = frozenset({
    "sshd", "nginx", "apache2", "httpd", "mysqld", "postgres", "java",
    "php-fpm", "php-fpm8.1", "redis-server", "redis-check-rdb", "vsftpd", "systemd", "cron", "dockerd", "runc",
})
_POSITIVE_LLM_VERDICTS = frozenset({"all", "partial", "witness_confirmed", "malicious", "attack", "suspicious", "high"})

# 将进程间匿名管道（pipe_ipc）与常驻多路复用套接字（unix_sock）明确拆分为独立通用实体类别
ENTITY_CATEGORIES = (
    "net_ext",
    "proc_shell",
    "proc_tool",
    "proc_daemon",
    "proc_other",
    "pipe_ipc",
    "unix_sock",
    "sys_bin",
    "sys_lib",
    "cred_persist_file",
    "tmp_file",
    "web_file",
    "biz_or_home_file",
    "sys_config",
    "sys_runtime_file",
    "other_file",
)
_CAT_TO_IDX = {c: i for i, c in enumerate(ENTITY_CATEGORIES)}

FEATURE_DIM = 18
# 富边特征维数：18 基础特征 + 16(src_cat) + 16(dst_cat) + 14(全局实体度/版本数/连续时间/决策源/交互特征) = 64
RICH_FEATURE_DIM = FEATURE_DIM + len(ENTITY_CATEGORIES) * 2 + 14


@dataclass(frozen=True)
class NodeObservation:
    """事件级节点三类离散观测证据向量 o_i = [a_i, h_i, s_i]（式 2-13）及同束元信息（问题 20）。"""

    op_id: str
    a_anomaly: int
    h_threat_intel: int
    s_semantic: int
    max_rag_lr: float
    bundle_id: str
    bundle_size: int


@dataclass(frozen=True)
class EdgeFeatureVector:
    """因果边操作类型 r_{ij} 与特征向量。"""

    op_id: str
    op_type: str
    vec: tuple[float, ...]


class DAGGraphContext:
    """单张 VersionedDAG 的预计算实体级拓扑与时间统计（O(V+E) 一次性计算，避免重复扫描）。"""

    def __init__(self, dag: VersionedDAG) -> None:
        self.entity_versions: Counter[str] = Counter()
        self.entity_op_edges: Counter[str] = Counter()
        self.min_ns: int = 0
        self.max_ns: int = 1
        self.node_min_out_ns: dict[str, int] = {}
        self.node_max_in_ns: dict[str, int] = {}
        self.rich_feature_cache: dict[str, EdgeFeatureVector] = {}
        self.mlp_prob_cache: dict[tuple[int, str], float] = {}
        self.prop_q_cache: dict[tuple[int, str], float] = {}
        ns_vals: list[int] = []

        for node in dag.nodes.values():
            self.entity_versions[node.entity_id] += 1

        for ed in dag.edges.values():
            if ed.edge_kind == "op":
                sn = dag.nodes.get(ed.src_node_id)
                dn = dag.nodes.get(ed.dst_node_id)
                if sn is not None:
                    self.entity_op_edges[sn.entity_id] += 1
                if dn is not None:
                    self.entity_op_edges[dn.entity_id] += 1
                if ed.start_ns > 0:
                    st_ns = int(ed.start_ns)
                    ns_vals.append(st_ns)
                    prev_out = self.node_min_out_ns.get(ed.src_node_id)
                    if prev_out is None or st_ns < prev_out:
                        self.node_min_out_ns[ed.src_node_id] = st_ns
                    prev_in = self.node_max_in_ns.get(ed.dst_node_id)
                    if prev_in is None or st_ns > prev_in:
                        self.node_max_in_ns[ed.dst_node_id] = st_ns

        if ns_vals:
            self.min_ns = min(ns_vals)
            self.max_ns = max(ns_vals)
        self.span_ns = max(1, self.max_ns - self.min_ns)


class BackgroundProfile:
    """正常背景行为频次统计（用于计算节点异常特征 a_i）。"""

    def __init__(self, counts: Optional[Counter[tuple[str, str, str, str]]] = None, total: int = 0) -> None:
        self.counts: Counter[tuple[str, str, str, str]] = counts or Counter()
        self.total: int = total

    def add_edge(self, dag: VersionedDAG, edge: LogicEdge) -> None:
        sig = edge_behavior_signature(dag, edge)
        self.counts[sig] += 1
        self.total += 1

    def anomaly_bucket(self, dag: VersionedDAG, edge: LogicEdge) -> int:
        sig = edge_behavior_signature(dag, edge)
        c = self.counts.get(sig, 0)
        denom = max(1, self.total + len(self.counts) + 1)
        rarity = -math.log((c + 1.0) / denom)
        if c == 0 or rarity >= 8.0:
            return 2
        if rarity >= 5.2:
            return 1
        return 0


def _proc_basename(node: Optional[VersionNode]) -> str:
    if node is None:
        return ""
    if node.entity_attr is not None:
        exe = node.entity_attr.exe_path or node.entity_attr.name or node.entity_attr.content or ""
        if exe:
            return exe.rsplit("/", 1)[-1].lower()
    return node.key.rsplit("|", 1)[0].rsplit("/", 1)[-1].lower()


def is_sys_bin_key(key: str) -> bool:
    """判断路径是否属于系统标准可执行程序目录。"""
    return any(key.startswith(p) for p in _SYS_BIN_PREFIXES)


def is_readonly_sys_lib_key(key: str) -> bool:
    """判断路径是否属于只读系统共享库或公共静态资源目录。"""
    return any(key.startswith(p) for p in _SYS_LIB_PREFIXES)


def is_pipe_ipc_key(key: str) -> bool:
    """判断文件键是否为匿名管道或内存匿名文件通道。"""
    return key.startswith(("pipe:", "memfd:"))


def is_unix_sock_key(key: str) -> bool:
    """判断文件键是否为本地 Unix 域套接字。"""
    return key.startswith("unix:") or key.endswith(".sock")


def has_positive_llm_verdict(edge: LogicEdge) -> bool:
    """判断操作边是否包含研究点一正向大模型语义判决。"""
    return any(v.lower() in _POSITIVE_LLM_VERDICTS for v in edge.llm_verdicts if v)


def is_file_write_edge(edge: LogicEdge) -> bool:
    """判断操作边是否为进程向文件实体写入内容的操作。"""
    return edge.rel == "p2f" and ("write" in edge.actions or "file_write" in edge.actions)


def classify_entry_node(dag: VersionedDAG, node_id: str) -> str:
    """按通用实体语义将候选入口节点归类为标准入口类别。"""
    node = dag.nodes.get(node_id)
    if node is None:
        return "unknown"
    if node.kind == "NetworkIn":
        return "external_network"
    if node.kind == "Process":
        return "process_root"
    if node.kind == "File":
        if is_pipe_ipc_key(node.key):
            return "pipe_ipc"
        if is_unix_sock_key(node.key):
            return "unix_sock"
        if is_readonly_sys_lib_key(node.key):
            return "readonly_sys_file"
        if is_sys_bin_key(node.key):
            return "sys_bin_exec"
        return "data_file"
    return node.kind.lower()


def edge_file_role(dag: VersionedDAG, edge: LogicEdge) -> str:
    """返回进程-文件交互边（p2f/f2p）关联文件实体的通用角色；非文件交互边返回空串。"""
    if edge.rel not in ("p2f", "f2p"):
        return ""
    fnode = dag.nodes.get(edge.dst_node_id if edge.rel == "p2f" else edge.src_node_id)
    if fnode is None or fnode.kind != "File":
        return ""
    k = fnode.key
    if is_pipe_ipc_key(k):
        return "pipe_ipc"
    if is_unix_sock_key(k):
        return "unix_sock"
    if is_readonly_sys_lib_key(k):
        return "readonly_sys"
    if is_sys_bin_key(k):
        return "sys_bin"
    return "data_file"


def classify_entity_category(node: Optional[VersionNode]) -> str:
    if node is None:
        return "other_file"
    if node.kind in ("NetworkIn", "NetworkOut", "Network"):
        return "net_ext"
    if node.kind == "Process":
        base = _proc_basename(node)
        if base in _SHELL_PROCS:
            return "proc_shell"
        if base in _NET_TRANSFER_PROCS:
            return "proc_tool"
        if base in _DAEMON_PROCS or any(base.startswith(d) for d in ("php-fpm", "apache", "postgres", "redis")):
            return "proc_daemon"
        return "proc_other"
    if node.kind == "File":
        k = node.key
        if is_pipe_ipc_key(k):
            return "pipe_ipc"
        if is_unix_sock_key(k):
            return "unix_sock"
        if is_sys_bin_key(k):
            return "sys_bin"
        if is_readonly_sys_lib_key(k):
            return "sys_lib"
        if any(w in k for w in _CRED_KEYWORDS):
            return "cred_persist_file"
        if any(k.startswith(p) for p in _TMP_PREFIXES):
            return "tmp_file"
        if any(w in k for w in _WEB_KEYWORDS):
            return "web_file"
        if any(k.startswith(p) for p in _BIZ_PREFIXES):
            return "biz_or_home_file"
        if k.startswith("/etc/"):
            return "sys_config"
        if k.startswith(("/var/log/", "/run/", "/var/run/", "/proc/", "/sys/")):
            return "sys_runtime_file"
        return "other_file"
    return "other_file"


def edge_behavior_signature(dag: VersionedDAG, edge: LogicEdge) -> tuple[str, str, str, str]:
    src_cat = classify_entity_category(dag.nodes.get(edge.src_node_id))
    dst_cat = classify_entity_category(dag.nodes.get(edge.dst_node_id))
    return (edge.rel, canonical_op_type(edge), src_cat, dst_cat)


def canonical_op_type(edge: LogicEdge) -> str:
    rel = edge.rel
    act = edge.primary_action
    if rel == "n2p":
        return "n2p:net_recv"
    if rel == "p2n":
        return "p2n:net_send"
    if rel == "p2p":
        if act in ("exec", "execve"):
            return "p2p:exec"
        if act in ("clone", "fork", "vfork"):
            return "p2p:clone"
        if act == "exit":
            return "p2p:exit"
        return "p2p:other"
    if rel == "p2f":
        if act in ("file_write", "write", "create", "send"):
            return "p2f:write"
        if act in ("rename", "chmod"):
            return "p2f:chmod_rename"
        if act in ("unlink", "truncate"):
            return "p2f:delete"
        return "p2f:other"
    if rel == "f2p":
        if act == "exec":
            return "f2p:exec"
        if act in ("mmap_read", "mmap_exec"):
            return "f2p:mmap"
        if act in ("read", "recv", "rename"):
            return "f2p:read"
        return "f2p:other"
    return f"{rel}:other"


def _has_strong_signal(edge: LogicEdge) -> bool:
    if edge.is_poi:
        return True
    if edge.confirmed_count > 0 and has_positive_llm_verdict(edge):
        return True
    for r in edge.rag_rules:
        if r.get("source") == "universal_axiom" or float(r.get("weighted_lr") or r.get("lr") or 0.0) >= 2.0:
            return True
    return False


def extract_node_observation(
    dag: VersionedDAG,
    edge: LogicEdge,
    bg_profile: Optional[BackgroundProfile] = None,
) -> NodeObservation:
    a_val = bg_profile.anomaly_bucket(dag, edge) if bg_profile is not None else 1

    max_lr = 0.0
    max_prec = 0.0
    has_universal_axiom = False
    for r in edge.rag_rules:
        if r.get("source") == "universal_axiom":
            has_universal_axiom = True
        wlr = float(r.get("weighted_lr") or r.get("lr") or 0.0)
        prec = float(r.get("precision") or 0.0)
        if wlr > max_lr:
            max_lr = wlr
        if prec > max_prec:
            max_prec = prec
    if has_universal_axiom or max_lr >= 10.0 or (max_lr >= 4.0 and max_prec >= 0.7):
        h_val = 2
    elif max_lr >= 2.0 or (len(edge.rag_rules) > 0 and max_lr > 0.0):
        h_val = 1
    else:
        h_val = 0

    has_strong_llm = (
        edge.is_poi
        or has_positive_llm_verdict(edge)
        or any(d in ("llm_all", "llm_witness", "anchor") for d in edge.decision_sources)
    )
    if has_strong_llm and edge.confirmed_count > 0:
        s_val = 2
    elif edge.confirmed_count > 0:
        s_val = 1
    else:
        s_val = 0

    bid = edge.llm_bundle_ids[0] if edge.llm_bundle_ids else ""
    bsize = max(edge.llm_bundle_sizes) if edge.llm_bundle_sizes else 1

    return NodeObservation(
        op_id=edge.edge_id,
        a_anomaly=a_val,
        h_threat_intel=h_val,
        s_semantic=s_val,
        max_rag_lr=round(max_lr, 4),
        bundle_id=bid,
        bundle_size=int(bsize),
    )


def _min_upstream_delta_ns(dag: VersionedDAG, edge: LogicEdge) -> int:
    in_eids = dag.in_edges.get(edge.src_node_id, ())
    if not in_eids:
        return 0
    best = None
    for ie in in_eids:
        ied = dag.edges[ie]
        dt = max(0, int(edge.start_ns) - int(ied.start_ns))
        if best is None or dt < best:
            best = dt
    return int(best or 0)


def _min_downstream_delta_ns(dag: VersionedDAG, edge: LogicEdge) -> int:
    out_eids = dag.out_edges.get(edge.dst_node_id, ())
    if not out_eids:
        return 0
    best = None
    for oe in out_eids:
        oed = dag.edges[oe]
        dt = max(0, int(oed.start_ns) - int(edge.start_ns))
        if best is None or dt < best:
            best = dt
    return int(best or 0)


def extract_edge_feature(
    dag: VersionedDAG,
    edge: LogicEdge,
    *,
    delta_ns_override: Optional[int] = None,
) -> EdgeFeatureVector:
    """提取 18 维基础因果边特征向量。"""
    src_node = dag.nodes.get(edge.src_node_id)
    dst_node = dag.nodes.get(edge.dst_node_id)
    src_cat = classify_entity_category(src_node)
    dst_cat = classify_entity_category(dst_node)
    op_type = canonical_op_type(edge)

    # 仅将系统动态库/资源（sys_lib）或非 exec 的系统二进制普通读视为只读系统文件
    is_exec_bin = (op_type == "f2p:exec" and src_cat == "sys_bin")
    is_sys_readonly = 1.0 if (
        src_cat == "sys_lib"
        or dst_cat == "sys_lib"
        or (not is_exec_bin and (src_cat == "sys_bin" or dst_cat == "sys_bin"))
    ) else 0.0
    is_sensitive_or_tmp = 1.0 if (
        src_cat in ("cred_persist_file", "tmp_file", "web_file", "biz_or_home_file")
        or dst_cat in ("cred_persist_file", "tmp_file", "web_file", "biz_or_home_file")
    ) else 0.0
    # 匿名管道（pipe_ipc）是确定性进程间数据流，与常驻多路套接字（unix_sock）区分
    is_pipe_ipc = 1.0 if (src_cat == "pipe_ipc" or dst_cat == "pipe_ipc") else 0.0
    is_ext_net = 1.0 if (src_cat == "net_ext" or dst_cat == "net_ext") else 0.0
    is_shell_or_tool = 1.0 if (
        src_cat in ("proc_shell", "proc_tool") or dst_cat in ("proc_shell", "proc_tool")
    ) else 0.0
    is_daemon = 1.0 if (src_cat == "proc_daemon" or dst_cat == "proc_daemon") else 0.0
    log_bytes = min(1.0, math.log1p(max(0, int(edge.total_bytes))) / 20.0)

    max_lr = max((float(r.get("weighted_lr") or r.get("lr") or 0.0) for r in edge.rag_rules), default=0.0)
    has_univ_ax = any(r.get("source") == "universal_axiom" for r in edge.rag_rules)
    has_rag_strong = 1.0 if (has_univ_ax or max_lr >= 2.0) else 0.0
    has_llm_conf = 1.0 if (
        edge.confirmed_count > 0
        and any(v.lower() in _POSITIVE_LLM_VERDICTS for v in edge.llm_verdicts if v)
    ) else 0.0

    dt = _min_upstream_delta_ns(dag, edge) if delta_ns_override is None else max(0, int(delta_ns_override))
    if dt <= 10_000_000_000:
        time_prox = 1.0
    elif dt <= 300_000_000_000:
        time_prox = 0.5
    else:
        time_prox = 0.0

    src_out_deg = len(dag.out_edges.get(edge.src_node_id, ()))
    dst_in_deg = len(dag.in_edges.get(edge.dst_node_id, ()))
    src_out_deg_norm = min(1.0, math.log1p(src_out_deg) / 6.0)
    dst_in_deg_norm = min(1.0, math.log1p(dst_in_deg) / 6.0)

    bsize = max(edge.llm_bundle_sizes) if edge.llm_bundle_sizes else 1
    log_bundle_size_norm = min(1.0, math.log1p(max(1, int(bsize))) / 8.0)
    log_event_cnt_norm = min(1.0, math.log1p(max(1, int(edge.event_count))) / 6.0)
    is_confirmed = 1.0 if edge.confirmed_count > 0 else 0.0
    rag_max_lr_norm = min(1.0, math.log1p(max(0.0, max_lr)) / 5.0)

    up_sig = 0.0
    for ie in dag.in_edges.get(edge.src_node_id, ()):
        ied = dag.edges[ie]
        if ied.edge_kind == "op" and (ied.rel == "n2p" or _has_strong_signal(ied)):
            up_sig = 1.0
            break
    dn_sig = 1.0 if edge.is_poi else 0.0
    if dn_sig == 0.0:
        for oe in dag.out_edges.get(edge.dst_node_id, ()):
            oed = dag.edges[oe]
            if oed.edge_kind == "op" and _has_strong_signal(oed):
                dn_sig = 1.0
                break

    vec = (
        is_sys_readonly,
        is_sensitive_or_tmp,
        is_pipe_ipc,
        is_ext_net,
        is_shell_or_tool,
        is_daemon,
        round(log_bytes, 4),
        has_rag_strong,
        has_llm_conf,
        time_prox,
        round(src_out_deg_norm, 4),
        round(dst_in_deg_norm, 4),
        round(log_bundle_size_norm, 4),
        round(log_event_cnt_norm, 4),
        is_confirmed,
        round(rag_max_lr_norm, 4),
        up_sig,
        dn_sig,
    )
    return EdgeFeatureVector(op_id=edge.edge_id, op_type=op_type, vec=vec)


def extract_rich_edge_feature(
    dag: VersionedDAG,
    edge: LogicEdge,
    ctx: Optional[DAGGraphContext] = None,
) -> EdgeFeatureVector:
    """提取 64 维富边特征向量（优先命中 DAGGraphContext 缓存，避免同图重复构建）。"""
    if ctx is not None:
        cached = ctx.rich_feature_cache.get(edge.edge_id)
        if cached is not None:
            return cached
    base = extract_edge_feature(dag, edge)
    sn = dag.nodes.get(edge.src_node_id)
    dn = dag.nodes.get(edge.dst_node_id)
    sc = classify_entity_category(sn)
    dc = classify_entity_category(dn)

    src_oh = [0.0] * len(ENTITY_CATEGORIES)
    dst_oh = [0.0] * len(ENTITY_CATEGORIES)
    src_oh[_CAT_TO_IDX.get(sc, len(ENTITY_CATEGORIES) - 1)] = 1.0
    dst_oh[_CAT_TO_IDX.get(dc, len(ENTITY_CATEGORIES) - 1)] = 1.0

    if ctx is not None:
        s_vers = ctx.entity_versions.get(sn.entity_id, 1) if sn else 1
        d_vers = ctx.entity_versions.get(dn.entity_id, 1) if dn else 1
        s_eops = ctx.entity_op_edges.get(sn.entity_id, 1) if sn else 1
        d_eops = ctx.entity_op_edges.get(dn.entity_id, 1) if dn else 1
        rel_time = max(0.0, min(1.0, (int(edge.start_ns) - ctx.min_ns) / ctx.span_ns)) if edge.start_ns > 0 else 0.5
    else:
        s_vers = d_vers = s_eops = d_eops = 1
        rel_time = 0.5

    s_ver_norm = min(1.0, math.log1p(s_vers) / 8.0)
    d_ver_norm = min(1.0, math.log1p(d_vers) / 8.0)
    s_eop_norm = min(1.0, math.log1p(s_eops) / 9.0)
    d_eop_norm = min(1.0, math.log1p(d_eops) / 9.0)

    is_llm_all = 1.0 if "llm_all" in edge.decision_sources else 0.0
    is_llm_witness = 1.0 if ("llm_witness" in edge.decision_sources or "anchor" in edge.decision_sources) else 0.0
    is_s5_heal = 1.0 if "s5_causal_heal" in edge.decision_sources else 0.0

    inter_write_sens = 1.0 if (edge.rel == "p2f" and dc in ("cred_persist_file", "tmp_file", "web_file", "biz_or_home_file")) else 0.0
    inter_read_sens = 1.0 if (edge.rel == "f2p" and sc in ("cred_persist_file", "tmp_file", "web_file", "biz_or_home_file")) else 0.0

    # 连续时间接近度（毫秒级到小时级平滑编码）+ 匿名管道数据流 + 程序执行
    up_dt = _min_upstream_delta_ns(dag, edge)
    dn_dt = _min_downstream_delta_ns(dag, edge)
    up_dt_norm = min(1.0, math.log1p(up_dt / 1_000_000.0) / 15.0)
    dn_dt_norm = min(1.0, math.log1p(dn_dt / 1_000_000.0) / 15.0)
    is_pipe_df = 1.0 if (sc == "pipe_ipc" or dc == "pipe_ipc") else 0.0
    is_exec_op = 1.0 if base.op_type in ("p2p:exec", "f2p:exec") else 0.0

    extra = (
        round(s_ver_norm, 4),
        round(d_ver_norm, 4),
        round(s_eop_norm, 4),
        round(d_eop_norm, 4),
        round(rel_time, 4),
        is_llm_all,
        is_llm_witness,
        is_s5_heal,
        inter_write_sens,
        inter_read_sens,
        round(up_dt_norm, 4),
        round(dn_dt_norm, 4),
        is_pipe_df,
        is_exec_op,
    )
    res = EdgeFeatureVector(
        op_id=edge.edge_id,
        op_type=base.op_type,
        vec=base.vec + tuple(src_oh) + tuple(dst_oh) + extra,
    )
    if ctx is not None:
        ctx.rich_feature_cache[edge.edge_id] = res
    return res


def compute_bn_logit_reward(
    prob: float,
    *,
    margin: float,
    step_pen: float,
    df_boost: float = 0.0,
    pos_cap: Optional[float] = 2.2,
) -> float:
    """通用静态贝叶斯对数几率收益函数（供全图解码与事件图重解码共用）。"""
    pc = max(0.005, min(0.995, float(prob)))
    lv = math.log(pc / (1.0 - pc))
    raw_pos = max(0.0, lv - margin)
    pos_part = min(pos_cap, raw_pos) if pos_cap is not None else raw_pos
    neg_part = min(0.0, lv - margin)
    return pos_part + neg_part - step_pen + df_boost


@dataclass(frozen=True)
class PathDataflowSummary:
    """候选路径的实体对去重正增益、同文件写后执行闭包与独立确认密度汇总。"""

    sat_pos_gain: float
    dataflow_closed_count: int
    meta_only_exec_count: int
    conf_extra_density: float


def analyze_path_dataflow_and_support(
    dag: VersionedDAG,
    op_ids: tuple[str, ...],
    node_logits: list[float],
) -> PathDataflowSummary:
    """统一统计路径的实体对去重正支撑、同文件写后执行闭环、纯元数据执行及多源确认密度。"""
    pair_counts: Counter[tuple[str, str, bool]] = Counter()
    pos_sum = 0.0
    written_file_entities: set[str] = set()
    meta_file_entities: set[str] = set()
    dataflow_closed_count = 0
    meta_only_exec_count = 0
    conf_extra_sum = 0.0

    for u_id, lv in zip(op_ids, node_logits):
        u_ed = dag.edges[u_id]
        se_node = dag.nodes.get(u_ed.src_node_id)
        de_node = dag.nodes.get(u_ed.dst_node_id)
        se_id = se_node.entity_id if se_node is not None else u_ed.src_node_id
        de_id = de_node.entity_id if de_node is not None else u_ed.dst_node_id
        is_io_pair = (u_ed.rel in ("p2f", "f2p")) and (u_ed.primary_action in ("send", "recv", "read", "write"))
        pk = (min(se_id, de_id), max(se_id, de_id), is_io_pair)
        repeat_idx = pair_counts[pk]
        pair_counts[pk] += 1
        step_w = (0.05 ** repeat_idx) if repeat_idx > 0 else 1.0
        pos_sum += step_w * max(0.0, lv - 0.45)

        if is_file_write_edge(u_ed):
            written_file_entities.add(de_id)
        elif u_ed.rel == "p2f" and any(a in ("chmod", "rename", "create") for a in u_ed.actions):
            meta_file_entities.add(de_id)
        elif u_ed.rel == "f2p":
            if se_id in written_file_entities and u_ed.primary_action in ("exec", "read", "recv"):
                dataflow_closed_count += 1
            elif u_ed.primary_action == "exec" and se_id in meta_file_entities:
                meta_only_exec_count += 1

        if u_ed.confirmed_count > 1:
            conf_extra_sum += math.log1p(min(4, u_ed.confirmed_count - 1))

    return PathDataflowSummary(
        sat_pos_gain=math.log1p(pos_sum),
        dataflow_closed_count=dataflow_closed_count,
        meta_only_exec_count=meta_only_exec_count,
        conf_extra_density=conf_extra_sum / max(1, len(op_ids)),
    )


def path_stage_diversity(dag: VersionedDAG, op_edge_ids: tuple[str, ...]) -> int:
    stages: set[int] = set()
    for oid in op_edge_ids:
        ed = dag.edges.get(oid)
        if ed is None:
            continue
        if ed.rel == "n2p":
            stages.add(1)
        if ed.rel in ("p2f", "f2p"):
            fn = dag.nodes.get(ed.dst_node_id if ed.rel == "p2f" else ed.src_node_id)
            fcat = classify_entity_category(fn)
            if fcat in ("cred_persist_file", "tmp_file", "web_file", "biz_or_home_file", "pipe_ipc"):
                stages.add(2)
        if ed.rel == "p2p" and ed.primary_action in ("clone", "exec", "execve"):
            stages.add(3)
        if ed.is_poi or ed.rel == "p2n" or ed.primary_action in ("unlink", "truncate"):
            stages.add(4)
    return len(stages)
