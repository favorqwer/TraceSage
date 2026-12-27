"""图模型基础契约：边关系方向、候选边键规范、进程/路径拆装与网络回环判定。

本文件不依赖任何上层业务模块，为全系统提供唯一的图语义与键值契约。
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from ipaddress import ip_address
import re
import threading
import time
from typing import Any, Iterable, Mapping

import config_loader as cfg
from os_ontology import (
    AUTH_MARKERS,
    BROADCAST_BUS_HUBS,
    BROWSER_XDG_CACHE_MARKERS,
    CGROUP_KERNEL_PREFIXES,
    DEV_PROC_PREFIXES,
    EXEC_SPAWN_SYSCALLS,
    INFRA_DAEMON_PATHS,
    LOG_RUN_CACHE_PREFIXES,
    MUTATION_SYSCALLS,
    OS_INFRA_DAEMONS,
    PASSIVE_STARTUP_CFG_PREFIXES,
    PERSISTENCE_PREFIXES,
    PERSIST_MARKERS,
    PKG_DEBRIS_MANAGERS,
    PKG_INTERNAL_SUFFIXES,
    PKG_UNPACK_BINS,
    PURE_META_PROBE_SYSCALLS,
    READ_OPEN_SYSCALLS,
    SHLIB_OR_PYC_RE,
    STATELESS_DEV_PREFIXES,
    SYS_CACHE_CATALOG_MARKERS,
    SYS_STATIC_DOC_PREFIXES,
    TEMP_PREFIXES,
    USER_XDG_CACHE_MARKERS,
    WEB_APP_USER_PREFIXES,
    base_bin,
    edge_file_endpoints,
    is_file_mutation_target,
    is_ldconfig_cache_update,
    is_p2f_open,
    normalize_mount_view_path,
)

# ==== 1. 边方向与关系契约 ====

RELATION_LABELS: dict[str, tuple[str, str]] = {
    "p2f": ("Process", "File"),
    "f2p": ("File", "Process"),
    "p2n": ("Process", "Network"),
    "n2p": ("Network", "Process"),
    "p2p": ("Process", "Process"),
}

ALL_RELS = tuple(RELATION_LABELS)
PRODUCER_RELS = ("p2f", "p2n")
CONSUMER_RELS = ("f2p", "n2p")
DERIVATION_REL = "p2p"

VERTEX_KINDS = ("Process", "File", "Network")
SCENARIO_KIND_LABELS = {"file": "File", "network": "Network"}
CHANNEL_BITS = {"Process": 1, "File": 2, "Network": 4, "seed": 8}


def _full_name(rel: str) -> str:
    src, dst = RELATION_LABELS[rel]
    return f"{src}To{dst}"


REL_NORM: dict[str, str] = {rel: rel for rel in ALL_RELS}
REL_NORM.update({_full_name(rel): rel for rel in ALL_RELS})


def normalize_rel(rel: str) -> str:
    return REL_NORM.get(rel, rel)


def labels_of(rel: str) -> tuple[str, str]:
    return RELATION_LABELS.get(normalize_rel(rel), ("Process", "Process"))


def owner_is_source(rel: str) -> bool:
    return normalize_rel(rel) in PRODUCER_RELS


def is_derivation(rel: str) -> bool:
    return normalize_rel(rel) == DERIVATION_REL


def content_triple_of(rel: str, syscall: str, owner: str, other: str) -> tuple[str, str, str, str]:
    src_label, _dst_label = labels_of(rel)
    src, dst = (owner, other) if owner_is_source(rel) else (other, owner)
    return src, syscall, dst, src_label


def endpoints_of(rel: str, src: str, dst: str) -> tuple[str, str, str]:
    src_label, dst_label = labels_of(rel)
    if owner_is_source(rel):
        return src, dst, dst_label
    return dst, src, src_label


def instance_edge_key(
    contents: tuple[str, str, str],
    source: tuple[str, str],
    target: tuple[str, str],
    src_host: str,
    dst_host: str,
) -> tuple[str, ...]:
    """为内容三元组附加物理端点实例键。"""
    return (*contents, f"{source[0]}:{src_host}:{source[1]}", f"{target[0]}:{dst_host}:{target[1]}")


def edge_key(edge: dict[str, Any]) -> tuple[Any, ...]:
    """提取调查期间候选边的唯一键（优先 candidate_key，回退三元组）。"""
    if key := edge.get("candidate_key"):
        return tuple(key)
    return (edge.get("src"), edge.get("syscall"), edge.get("dst"))


def triple(edge: dict[str, Any]) -> tuple[str, ...]:
    if key := edge.get("candidate_key"):
        return tuple(key)
    return (edge.get("src", ""), edge.get("syscall", ""), edge.get("dst", ""))


# ==== 2. 路径、容器与进程键拆装 ====

_PROCESS_ID = re.compile(r"^[^|]*\|[^|]*\|\d+\|\d+(?:\|[^|]+)?$")


def split_container(content: Any) -> tuple[str, str]:
    """文件内容 →（容器, 纯路径）。恰好一个 `|` 且两侧非空时才认容器前缀。"""
    s = "" if content is None else str(content)
    if s.count("|") == 1:
        container, path = s.split("|", 1)
        if container and path:
            return container, path
    return "host", s


def path_part(content: Any) -> str:
    """文件内容的纯路径部分（剥掉容器前缀）。"""
    return split_container(content)[1]


def process_content_or_na(content: Any, process_id: str | None = None) -> str:
    """进程端点内容：取不到可执行文件时统一写 `<NA>`。"""
    s = "" if content is None else str(content)
    if not s:
        return "<NA>"
    if process_id is not None and s == str(process_id):
        return "<NA>"
    if _PROCESS_ID.match(s):
        return "<NA>"
    return s


def split_process_key(key: Any) -> tuple[str, str, int, int] | None:
    """进程顶点键 `主机|容器|pid|启动时刻` →（主机, 容器, pid, 启动纳秒）。"""
    parts = str(key or "").split("|")
    if len(parts) < 4:
        return None
    try:
        return parts[0], (parts[1] or "host"), int(parts[2]), int(parts[3])
    except ValueError:
        return None


def process_identity_variants(pid_raw: Any) -> set[str]:
    """进程键的全部等价标识：自身 + 去掉启动纳秒的三段前缀。"""
    if not pid_raw:
        return set()
    s = str(pid_raw).strip()
    if not s or s == "<NA>":
        return set()
    variants = {s}
    if "|" in s:
        parts = s.split("|")
        if len(parts) in (3, 4):
            variants.add(f"{parts[0]}|{parts[1]}|{parts[2]}")
    return variants


# ==== 3. 网络端点解析与回环判定 ====

def parse_endpoint(value: Any) -> tuple[str, str]:
    """连接对象 `lip:lport->rip:rport` →（左端, 右端）；不是连接对象返回空串。"""
    s = str(value or "")
    if "->" not in s:
        return "", ""
    left, _, right = s.partition("->")
    return left, right


@lru_cache(maxsize=65536)
def _semantic_object_family_str(obj: str) -> str:
    if "->" in obj:
        return {"external": "N:ext", "loopback": "N:loop", "unknown": "N:unknown"}[network_state(obj)]
    if obj.startswith("pipe:"):
        return "F:pipe"
    if obj.startswith(("unix:", "socket:")):
        return "F:unix"
    low = normalize_mount_view_path(obj).lower()
    if any(m in low for m in AUTH_MARKERS):
        return "F:auth"
    if any(m in low for m in PERSIST_MARKERS):
        return "F:persist"
    if low.startswith(TEMP_PREFIXES):
        return "F:tmp"
    if any(m in low for m in BROWSER_XDG_CACHE_MARKERS):
        return "F:cache"
    if SHLIB_OR_PYC_RE.search(low) or low.startswith(SYS_STATIC_DOC_PREFIXES):
        return "F:sys_ro"
    if low.startswith(WEB_APP_USER_PREFIXES):
        return "F:app_usr"
    if low.startswith("/etc/"):
        return "F:etc"
    if low.startswith(DEV_PROC_PREFIXES):
        return "F:dev_proc"
    if low.startswith(LOG_RUN_CACHE_PREFIXES):
        return "F:log_run"
    return "F:other"


def semantic_object_family(edge: Mapping[str, Any]) -> str:
    """提取候选边对象端点的粗粒度语义家族（供查准守卫检测粗粒度异质混杂束）。"""
    sl = str(edge.get("src_label") or "")
    dl = str(edge.get("dst_label") or "")
    if sl == "Process" and dl == "Process":
        return "P:proc"
    obj = str(edge.get("dst") or "") if sl == "Process" else (
        str(edge.get("src") or "") if dl == "Process" else str(edge.get("dst") or "")
    )
    if "Network" in (sl, dl):
        if is_local_socket(obj, str(edge.get("syscall"))):
            return "N:local_socket"
        if network_state(obj) == "unknown":
            return "N:unknown"
    return _semantic_object_family_str(obj)


@dataclass
class ObservedRelations:
    """按候选边索引的事件关系。只供展示和复核，不改变边的确认状态。"""

    notes: dict[tuple, set[str]] = field(default_factory=dict)
    connected: set[tuple] = field(default_factory=set)
    partners: dict[tuple, set[tuple[str, str]]] = field(default_factory=dict)
    exchanges: int = 0


def _host_state(host: str) -> str:
    host = host.lower().removesuffix(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host in {"", "na", "local", "unknown", "none", "null", "0"}:
        return "unknown"
    if host == "localhost":
        return "loopback"
    try:
        ip = ip_address(host)
    except ValueError:
        if re.fullmatch(r"[\d.]+", host) or len(host) > 253:
            return "unknown"
        valid = all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))
        return "external" if valid else "unknown"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified:
        return "unknown"
    return "loopback" if ip.is_loopback else "external"


@lru_cache(maxsize=65536)
def network_state(endpoint: str) -> str:
    """两端地址及端口完整时区分回环、非回环。未知地址不证明已外联或无害。"""
    states = []
    for part in parse_endpoint(endpoint):
        host, _, port = part.rpartition(":")
        if not re.fullmatch("[0-9]{1,5}", port) or not 0 < int(port) <= 65535:
            return "unknown"
        states.append(_host_state(host))
    if "unknown" in states:
        return "unknown"
    # 任一端为外网即按外联处理，只有两端都在本机回环时才判为回环。
    return "external" if "external" in states else "loopback"


def is_local_socket(value: str, syscall: str) -> bool:
    """绑定和监听只描述本机地址，通配地址合法，无须远端。"""
    if syscall not in {"bind", "listen"} or "->" in value:
        return False
    host, _, port = value.rpartition(":")
    if not re.fullmatch("[0-9]{1,5}", port) or int(port) > 65535:
        return False
    return host in {"0.0.0.0", "::", "[::]", "*"} or _host_state(host) != "unknown"


def incomplete_network(edge: Mapping[str, Any]) -> bool:
    for side in ("src", "dst"):
        label = edge.get(side + "_label")
        value = str(edge.get(side) or "")
        if label == "Network" or (not label and "->" in value and not value.startswith("/")):
            return network_state(value) == "unknown" and not is_local_socket(value, str(edge.get("syscall")))
    return False


def is_loopback(net: Any) -> bool:
    return network_state(str(net or "")) == "loopback"


def is_loopback_host(host_pair: Any) -> bool:
    return any(_host_state(h) == "loopback" for h in str(host_pair).removeprefix("主机对 ").split("|"))


def is_loopback_dns_resolver(node: Any) -> bool:
    s = str(node or "")
    return is_loopback(s) and any(
        part.endswith(":53") and _host_state(part.rsplit(":", 1)[0]) == "loopback"
        for part in parse_endpoint(s)
    )


def is_loopback_dns(net: Any) -> bool:
    return is_loopback_dns_resolver(net)


# ==== 1. 通用文本截断与相对时间 ====

def short(text: Any, limit: Any = None) -> str:
    """一句话摘要：换行压成空格并截断；默认长度取参数文件。"""
    if limit is None:
        limit = cfg.log_text_limit()
    return str(text or "").replace("\n", " ")[:int(limit)]


def rel_time(value: Any, ref_t: Any) -> str:
    """相对终点事件的秒数。"""
    try:
        t = int(value or 0)
    except (TypeError, ValueError):
        return "?"
    if not ref_t or not t:
        return str(t)
    return f"{(t - int(ref_t)) / 1e9:+.1f}s"


# ==== 2. LLM 调用预算与限额异常 ====

class LlmRequestLimit(RuntimeError):
    """模型请求次数达到批准上限时抛出的阻断异常。"""


@dataclass
class LlmBudget:
    """Token / 调用次数 / 每次调用耗时记账。"""

    calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    failures: int = 0
    by_node: dict[str, int] = field(default_factory=dict)
    by_node_ms: dict[str, float] = field(default_factory=dict)
    by_node_failures: dict[str, int] = field(default_factory=dict)
    by_node_prompt_chars: dict[str, int] = field(default_factory=dict)
    by_node_out_chars: dict[str, int] = field(default_factory=dict)
    log: list[dict[str, Any]] = field(default_factory=list)
    run_nodes: dict[Any, str] = field(default_factory=dict)
    request_limit: int | None = None
    request_attempts: int = 0
    request_lock: Any = field(default_factory=threading.Lock, repr=False)

    def reserve_request(self) -> None:
        with self.request_lock:
            if self.request_limit is not None and self.request_attempts >= self.request_limit:
                raise LlmRequestLimit(f"模型请求已达到批准上限 {self.request_limit}，停止本次运行")
            self.request_attempts += 1

    def charge(
        self,
        node: str,
        tokens_in: int,
        tokens_out: int,
        ms: float = 0.0,
        ok: bool = True,
        error: str = "",
        prompt_chars: int = 0,
        out_chars: int = 0,
    ) -> None:
        with self.request_lock:
            if ok:
                self.calls += 1
                self.tokens_in += tokens_in
                self.tokens_out += tokens_out
                self.by_node[node] = self.by_node.get(node, 0) + 1
                self.by_node_ms[node] = self.by_node_ms.get(node, 0.0) + ms
                self.by_node_prompt_chars[node] = self.by_node_prompt_chars.get(node, 0) + prompt_chars
                self.by_node_out_chars[node] = self.by_node_out_chars.get(node, 0) + out_chars
            else:
                self.failures += 1
                self.by_node_failures[node] = self.by_node_failures.get(node, 0) + 1
            if len(self.log) < cfg.diagnostic_keep():
                self.log.append({
                    "node": node, "ms": round(ms, 1), "ok": ok,
                    "tokens_in": tokens_in, "tokens_out": tokens_out,
                    "prompt_chars": prompt_chars, "out_chars": out_chars,
                    "error": short(error) if error else "",
                })

    @property
    def tokens_total(self) -> int:
        with self.request_lock:
            return self.tokens_in + self.tokens_out

    @property
    def total_ms(self) -> float:
        with self.request_lock:
            return sum(self.by_node_ms.values())

    def slowest(self, n: Any = None) -> list[dict[str, Any]]:
        if n is None:
            n = cfg.audit_sample_n()
        with self.request_lock:
            log_snapshot = list(self.log)
        return sorted((r for r in log_snapshot if r["ok"]), key=lambda r: -r["ms"])[:n]

    def to_dict(self) -> dict[str, Any]:
        with self.request_lock:
            by_node = dict(self.by_node)
            by_node_ms = {k: round(v, 1) for k, v in self.by_node_ms.items()}
            by_node_prompt_chars = dict(self.by_node_prompt_chars)
            by_node_out_chars = dict(self.by_node_out_chars)
            by_node_failures = dict(self.by_node_failures)
            calls = self.calls
            failures = self.failures
            tokens_in = self.tokens_in
            tokens_out = self.tokens_out
            total_ms = round(sum(self.by_node_ms.values()), 1)
        return {
            "calls": calls,
            "failures": failures,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "tokens_total": tokens_in + tokens_out,
            "total_ms": total_ms,
            "by_node": by_node,
            "by_node_ms": by_node_ms,
            "by_node_prompt_chars": by_node_prompt_chars,
            "by_node_out_chars": by_node_out_chars,
            "prompt_chars_total": sum(by_node_prompt_chars.values()),
            "out_chars_total": sum(by_node_out_chars.values()),
            "by_node_failures": by_node_failures,
            "slowest": self.slowest(),
        }


# ==== 3. 调查状态与候选池 ====

@dataclass
class Investigation:
    """闭包与仲裁阶段共用的单次调查状态容器。"""

    run_id: str
    scenario: str
    database: str = ""
    poi_process: str = ""
    poi_owner: str = ""
    poi_instances: int = 0
    poi_t0: int = 0
    poi_t1: int = 0
    poi_rows: list[dict[str, Any]] = field(default_factory=list)
    by_instance: bool = False
    process_context: dict[str, dict[str, Any]] = field(default_factory=dict)
    closure_events: list[Any] = field(default_factory=list)
    tsg_path: str = ""
    raw_events: list[dict[str, Any]] = field(default_factory=list)
    vertex_attrs: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: dict[tuple[str, ...], dict[str, Any]] = field(default_factory=dict)
    origin: dict[tuple[str, ...], str] = field(default_factory=dict)
    confirmed: dict[tuple[str, ...], dict[str, Any]] = field(default_factory=dict)
    kept: dict[tuple[str, ...], dict[str, Any]] = field(default_factory=dict)
    excluded: dict[tuple[str, ...], dict[str, Any]] = field(default_factory=dict)

    def mark(self, keys: Iterable[tuple[str, ...]], origin: str) -> None:
        if origin not in ("confirmed", "kept", "excluded"):
            raise ValueError(f"未知来路 {origin!r}")
        for key in keys:
            if origin == "kept" and self.origin.get(key) == "confirmed":
                continue
            self.origin[key] = origin

    def settle(self) -> None:
        self.confirmed = {}
        self.kept = {}
        self.excluded = {}
        for key, edge in self.edges.items():
            origin = self.origin.get(key, "kept")
            bucket = {"confirmed": self.confirmed, "excluded": self.excluded}.get(origin, self.kept)
            bucket[key] = edge

    def unexcluded(self) -> dict[tuple[str, ...], dict[str, Any]]:
        return {**self.confirmed, **self.kept}


_AUTH_PERSIST_MARKERS: tuple[str, ...] = AUTH_MARKERS + PERSIST_MARKERS + PERSISTENCE_PREFIXES
_STATELESS_PSEUDO_PREFIXES: tuple[str, ...] = ("/proc/", "/sys/") + STATELESS_DEV_PREFIXES
_USER_TEMP_PREFIXES: tuple[str, ...] = WEB_APP_USER_PREFIXES + TEMP_PREFIXES
_PKG_ARCHIVE_SUFFIXES: tuple[str, ...] = (".deb", ".rpm", ".apk", ".tar.gz", ".tgz")
_PKG_INTERNAL_MANAGERS: frozenset[str] = PKG_DEBRIS_MANAGERS | frozenset({"apt-get"})
_SYS_CACHE_CATALOG_PREFIXES: tuple[str, ...] = SYS_CACHE_CATALOG_MARKERS + ("/var/cache/apt/", "/var/lib/apt/lists/")
_MOTD_PREFIXES: tuple[str, ...] = (
    "/etc/update-motd.d/", "/usr/lib/update-notifier/", "/run/motd.dynamic", "/var/run/motd",
)
_SYSTEMD_RUNTIME_PREFIXES: tuple[str, ...] = ("/run/systemd/", "/run/udev/", "/dev/log") + CGROUP_KERNEL_PREFIXES
_INFRA_DNS_NTP_BINS: frozenset[str] = frozenset({"systemd-resolved", "systemd-timesyncd"})
_USER_SYSTEMD_RUN_RE = re.compile(r"^/(?:var/)?run/user/[0-9]+/systemd/")
_PYC_CACHE_RE = re.compile(r"/__pycache__/[^/]+\.pyc(\.[0-9a-zA-Z_-]+)?$")
_POSIX_PKG_UNPACK_PREFIXES: tuple[str, ...] = (
    "/usr/", "/lib/", "/lib64/",
    "/var/lib/dpkg/", "/var/cache/apt/", "/var/cache/man/",
    "/var/lib/apt/", "/var/lib/swcatalog/", "/var/lib/app-info/",
    "/var/cache/apparmor/", "/etc/bash_completion.d/", "/etc/fonts/",
)
_POSIX_RO_STATIC_PREFIXES: tuple[str, ...] = (
    "/lib/", "/lib64/", "/usr/lib/", "/usr/share/", "/usr/include/", "/etc/locale", "/etc/fonts/",
) + PASSIVE_STARTUP_CFG_PREFIXES + SYS_STATIC_DOC_PREFIXES


def _is_pkg_dead_unpack(
    s: str,
    sc: str,
    d: str,
    file_endpoints: list[str],
    consumed_files: set[str] | frozenset[str],
) -> bool:
    """判定标准包管理器写入/重命名落盘且全图无任何下游读取或执行的死端静态文件。"""
    if not file_endpoints or sc in EXEC_SPAWN_SYSCALLS:
        return False
    if base_bin(s) not in PKG_UNPACK_BINS and base_bin(d) not in PKG_UNPACK_BINS:
        return False
    for fp in file_endpoints:
        fp_low = normalize_mount_view_path(fp).lower()
        if fp in consumed_files or fp_low.endswith(_PKG_ARCHIVE_SUFFIXES) or fp_low.startswith(_USER_TEMP_PREFIXES):
            return False
        if not (fp_low.startswith(_POSIX_PKG_UNPACK_PREFIXES) or fp_low.endswith(PKG_INTERNAL_SUFFIXES)):
            return False
    return True


def _classify_pkg_and_cache_benign(
    s: str,
    sc: str,
    d: str,
    file_endpoints: list[str],
    consumed_files: set[str] | frozenset[str],
) -> tuple[str, str] | None:
    """不变式 3：无后续消费的包管理器解包/内部状态与系统/字节码/XDG 死端缓存内务。"""
    if sc in EXEC_SPAWN_SYSCALLS:
        return None
    if _is_pkg_dead_unpack(s, sc, d, file_endpoints, consumed_files):
        return ("B5_PKG_DEAD_UNPACK", "良性不变式：包管理器落盘且全图无后续读取或执行的死端静态文件")
    if file_endpoints and all(
        any(m in normalize_mount_view_path(fp).lower() for m in _SYS_CACHE_CATALOG_PREFIXES)
        and not fp.lower().endswith(_PKG_ARCHIVE_SUFFIXES)
        for fp in file_endpoints
    ):
        return ("B4_SYS_CACHE_CATALOG", "良性不变式：POSIX 系统缓存与软件包目录元数据非执行读写")
    ps, pd = base_bin(s), base_bin(d)
    if ps in _PKG_INTERNAL_MANAGERS or pd in _PKG_INTERNAL_MANAGERS:
        other = d if ps in _PKG_INTERNAL_MANAGERS else s
        other_low = normalize_mount_view_path(other).lower()
        if other.startswith("pipe:") or (
            ("/var/lib/apt/" in other_low or "/var/cache/apt/" in other_low)
            and not other_low.endswith(_PKG_ARCHIVE_SUFFIXES)
        ):
            return ("B5_PKG_INTERNAL_IPC", "良性不变式：包管理器内部匿名管道或非归档状态目录交互")
    if file_endpoints and not any(fp in consumed_files for fp in file_endpoints):
        if all(_PYC_CACHE_RE.search(normalize_mount_view_path(fp)) for fp in file_endpoints):
            return ("B4_DEAD_CACHE_OBJ", "良性不变式：无后续消费的 Python 字节码缓存文件")
        if all(
            any(m in normalize_mount_view_path(fp).lower() for m in USER_XDG_CACHE_MARKERS)
            for fp in file_endpoints
        ):
            return ("B4_DEAD_CACHE_OBJ", "良性不变式：无后续消费的标准 XDG 用户缓存文件")
    return None


def _classify_os_infra_benign(
    s: str,
    sc: str,
    d: str,
    s_low: str,
    d_low: str,
    file_endpoints: list[str],
    written_files: set[str] | frozenset[str],
    consumed_files: set[str] | frozenset[str],
) -> tuple[str, str] | None:
    """不变式 4：操作系统底层基础设施守护进程本地非执行内务、systemd 运行时与未污染登录横幅。"""
    if any(p.startswith(_MOTD_PREFIXES) for p in (s, d)) or "update-motd" in s_low or "update-motd" in d_low:
        if not any(fp in written_files for fp in file_endpoints if not fp.startswith(("/run/motd", "/var/run/motd"))):
            return ("B9_UNTAINTED_MOTD", "良性不变式：未受写入污染的系统登录横幅例行生成")
    if sc in EXEC_SPAWN_SYSCALLS:
        return None
    ps, pd = base_bin(s), base_bin(d)
    is_daemon = ps in OS_INFRA_DAEMONS or pd in OS_INFRA_DAEMONS or s in INFRA_DAEMON_PATHS or d in INFRA_DAEMON_PATHS
    if is_daemon and not any(fp in consumed_files and fp in written_files for fp in file_endpoints):
        return ("B9_INFRA_DAEMON_LOCAL", "良性不变式：系统底层基础设施守护进程纯本地非执行内务")
    if any(_USER_SYSTEMD_RUN_RE.match(p) for p in (s, d)):
        return ("B10_SYSTEMD_RUNTIME", "良性不变式：systemd 用户态运行时目录非执行内务")
    if ps == "systemd" or pd == "systemd" or s in INFRA_DAEMON_PATHS or d in INFRA_DAEMON_PATHS:
        if any(p.startswith(_SYSTEMD_RUNTIME_PREFIXES) for p in (s, d)):
            return ("B10_SYSTEMD_RUNTIME", "良性不变式：systemd 运行时目录与内核控制组非执行内务")
        if (
            sc in ("read", "open", "openat")
            and file_endpoints
            and all(fp not in written_files for fp in file_endpoints)
        ):
            return ("B10_SYSTEMD_RUNTIME", "良性不变式：systemd 未污染静态配置只读加载")
    return None


def classify_physical_benign(
    edge: dict[str, Any] | Any,
    written_files: set[str] | frozenset[str],
    anchor_keys: set[tuple[Any, ...]] | frozenset[tuple[Any, ...]],
    *,
    consumed_files: set[str] | frozenset[str] | None = None,
) -> tuple[str, str] | None:
    """单一真源：通用 POSIX 物理良性不变式（无载荷/无状态操作、未污染只读静态资源与无下游消费包解包死端写）。

    命中返回 (rule_id, reason)，未命中返回 None；绝不依赖具体桌面软件或发行版黑名单。
    """
    key = edge_key(edge)
    if key in anchor_keys or (isinstance(key, tuple) and key[:3] in anchor_keys) or edge.get("class") == "anchor":
        return None

    s = str(edge.get("src") or "")
    sc = str(edge.get("syscall") or "")
    d = str(edge.get("dst") or "")
    sl = str(edge.get("src_label") or "")
    dl = str(edge.get("dst_label") or "")
    s_low, d_low = s.lower(), d.lower()

    if incomplete_network(edge):
        return None
    if is_loopback_dns_resolver(s) or is_loopback_dns_resolver(d):
        return ("B2_LOOPBACK_DNS", "良性不变式：本机回环 DNS 存根解析")
    if consumed_files is not None and (base_bin(s) in _INFRA_DNS_NTP_BINS or base_bin(d) in _INFRA_DNS_NTP_BINS):
        if ":53" in s or ":53" in d or ":123" in s or ":123" in d:
            return ("B3_INFRA_DNS_NTP", "良性不变式：系统解析与校时守护进程标准端口例行通信")
    if network_state(s) == "external" or network_state(d) == "external":
        return None

    if sc in PURE_META_PROBE_SYSCALLS:
        return ("B6_PURE_PROBE", "良性不变式：无数据载荷的纯元数据探针调用")

    s_norm_low = normalize_mount_view_path(s).lower()
    d_norm_low = normalize_mount_view_path(d).lower()
    file_endpoints = edge_file_endpoints(edge)
    if any(m in p for m in _AUTH_PERSIST_MARKERS for p in (s_low, d_low, s_norm_low, d_norm_low)):
        return None

    if consumed_files is not None:
        hit = _classify_pkg_and_cache_benign(s, sc, d, file_endpoints, consumed_files)
        if hit is not None:
            return hit
        hit = _classify_os_infra_benign(
            s, sc, d, s_norm_low, d_norm_low, file_endpoints, written_files, consumed_files,
        )
        if hit is not None:
            return hit

    if any(fp in written_files for fp in file_endpoints):
        return None

    if file_endpoints and all(
        normalize_mount_view_path(fp).lower().startswith(_STATELESS_PSEUDO_PREFIXES)
        or normalize_mount_view_path(fp).lower() in BROADCAST_BUS_HUBS
        for fp in file_endpoints
    ):
        return ("B8_STATELESS_SINK", "良性不变式：无状态内核伪对象或系统广播总线交互")

    if sc in READ_OPEN_SYSCALLS:
        both_unlabeled = (sl == "" and dl == "")
        if sl == "File" or (both_unlabeled and s.startswith("/")):
            if SHLIB_OR_PYC_RE.search(s_norm_low):
                return ("B7_UNTAINTED_SHLIB", "良性不变式：未污染动态共享库或字节码只读加载")
            if s_norm_low.startswith(_POSIX_RO_STATIC_PREFIXES):
                return ("B7_UNTAINTED_OS_ASSET", "良性不变式：未污染系统只读静态资源加载")

    return None


class TopologyFacts:
    """图内真实文件写入与消费事实唯一真源（全流程单次计算，只读共享给约简、规则引擎、分束与后置纯化）。"""

    def __init__(self, edges: list[dict[str, Any]]):
        self.written_objects: set[str] = set()
        self.consumed_objects: set[str] = set()
        for e in edges:
            sc = str(e.get("syscall") or "")
            src = str(e.get("src") or "")
            dst = str(e.get("dst") or "")
            sl = str(e.get("src_label") or "")
            dl = str(e.get("dst_label") or "")
            rels = set(e.get("rels") or ())

            if sc in EXEC_SPAWN_SYSCALLS:
                if src:
                    self.consumed_objects.add(src)
                if dst:
                    self.consumed_objects.add(dst)
            elif sc in READ_OPEN_SYSCALLS and src:
                is_f2p = (sl == "File") or ("f2p" in rels and "p2f" not in rels)
                if is_f2p and base_bin(dst) not in PKG_UNPACK_BINS:
                    self.consumed_objects.add(src)

            if sc not in MUTATION_SYSCALLS and not is_p2f_open(e):
                continue

            dst_p = path_part(dst)
            if (
                is_file_mutation_target(e)
                and not is_ldconfig_cache_update(e)
                and dst_p not in BROADCAST_BUS_HUBS
                and not dst_p.startswith(("/dev/", "/proc/", "/sys/", "pipe:"))
            ):
                self.written_objects.add(dst)
            if sc in ("rename", "renameat", "renameat2", "symlink", "symlinkat"):
                src_is_file = (
                    (sl == "File")
                    if sl
                    else (dl != "File" and not (rels and "p2f" in rels and "f2p" not in rels))
                )
                src_p = path_part(src)
                if (
                    src_is_file
                    and src_p not in BROADCAST_BUS_HUBS
                    and not src_p.startswith(("/dev/", "/proc/", "/sys/", "pipe:"))
                ):
                    self.written_objects.add(src)
        self.written_files: frozenset[str] = frozenset(self.written_objects)
        self.consumed_files: frozenset[str] = frozenset(self.consumed_objects)

    def is_tainted(self, target_path: str) -> bool:
        return target_path in self.written_objects


class CandidatePool:
    """单场景候选边轻量容器。"""

    def __init__(self, edges: list[dict[str, Any]], facts: TopologyFacts | None = None):
        self.raw = list(edges)
        self.facts = facts if facts is not None else TopologyFacts(self.raw)


def build_pipe_peers(records: Mapping[Any, Mapping[str, Any]]) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """从图内全部边构建匿名管道拓扑对端索引：{pipe_id: (写端程序集, 读端程序集)}。"""
    writers: dict[str, set[str]] = defaultdict(set)
    readers: dict[str, set[str]] = defaultdict(set)
    for rec in records.values():
        s = str(rec.get("src") or "")
        d = str(rec.get("dst") or "")
        if d.startswith("pipe:") and s:
            writers[d].add(s)
        if s.startswith("pipe:") and d:
            readers[s].add(d)
    all_pipes = set(writers) | set(readers)
    return {p: (frozenset(writers.get(p) or ()), frozenset(readers.get(p) or ())) for p in all_pipes}


def pipe_peer_class(
    record: Mapping[str, Any],
    pipe_peers: Mapping[str, tuple[frozenset[str], frozenset[str]]] | None,
) -> str | None:
    """按图内真实对端程序对匿名管道分类：自管道 / 管道对端 / 悬空管道；非管道或未提供索引返回 None。"""
    if pipe_peers is None:
        return None
    s = str(record.get("src") or "")
    d = str(record.get("dst") or "")
    if d.startswith("pipe:"):
        pipe_id, me = d, s
        peers = (pipe_peers.get(pipe_id) or (frozenset(), frozenset()))[1]
    elif s.startswith("pipe:"):
        pipe_id, me = s, d
        peers = (pipe_peers.get(pipe_id) or (frozenset(), frozenset()))[0]
    else:
        return None
    if not peers:
        return "悬空管道"
    me_bin = base_bin(me)
    if all(base_bin(p) == me_bin for p in peers):
        return f"自管道 {me}"
    cross = sorted(p for p in peers if base_bin(p) != me_bin)
    return "管道对端 " + "/".join(cross[:2])


# ==== 4. 流水线配置、上下文与结果分区 ====

@dataclass
class PipelineConfig:
    """流水线配置参数。"""
    variant: str = "nsre_v2_hier"
    rules_enabled: bool = True
    kb_mode: str = "full"
    prompt_file: str = "system_judge.md"


@dataclass
class PipelineContext:
    """单场景调查运行时的完整生命周期上下文（杜绝模块级全局变量）。"""
    scenario: str
    out_path: str
    kb_path: str | None = None
    replay_trace: str | None = None
    config: PipelineConfig = field(default_factory=PipelineConfig)
    budget: LlmBudget = field(default_factory=LlmBudget)
    t0: float = field(default_factory=time.time)
    score_triplets: bool = True
    resume_trace: str | None = None

    # 运行期状态
    rule_controller: Any | None = None
    rule_fastpath_excluded: list[dict[str, Any]] = field(default_factory=list)
    parent_map: dict[str, str] = field(default_factory=dict)
    anchor_keys: set[tuple[Any, ...]] = field(default_factory=set)
    anchor_triples: list[tuple[Any, ...]] = field(default_factory=list)
    audit: dict[str, Any] = field(default_factory=dict)


@dataclass
class RouteOutcome:
    """一次调查或判定的最终三段式分区结果与审计信息。"""
    confirmed: dict[tuple[Any, Any, Any], dict[str, Any]]
    unexcluded: list[dict[str, Any]]
    excluded: list[dict[str, Any]]
    audit: dict[str, Any] = field(default_factory=dict)
