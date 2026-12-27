"""跨数据集动作原语归一化与图内客观行为语义摘要。

底层 POSIX/Linux 程序与路径本体词表统一引用自 `os_ontology`，
本模块专注将采集器事件归一化为 11 类动作原语并提取图内客观语义（0 标注输入）。
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable, Mapping

from models import is_local_socket, network_state
from models import semantic_object_family  # noqa: F401 供规则模块沿用原导入路径
from os_ontology import (
    AUTH_MARKERS,
    BROWSER_XDG_CACHE_MARKERS,
    DEV_PROC_PREFIXES,
    DIR_ENUM_SYSCALLS,
    EXEC_SPAWN_SYSCALLS,
    LOG_RUN_CACHE_PREFIXES,
    OS_INFRA_DAEMONS,
    PERSIST_MARKERS,
    PKG_UNPACK_BINS,
    PURE_META_PROBE_SYSCALLS,
    SHELL_BINS,
    SHLIB_OR_PYC_RE,
    SYS_STATIC_DOC_PREFIXES,
    TEMP_PREFIXES,
    WEB_APP_USER_PREFIXES,
    base_bin,
    edge_process_ids,
    mutated_file_target,
    normalize_mount_view_path,
)

SAFE_EMPIRICAL_BENIGN_ROLES: frozenset[str] = frozenset({
    "F:shlib:R", "F:sys_bin_ro:R", "F:sys_static:R", "F:log_cache:R",
    "F:dev_proc:R", "F:xdg_cache:R", "F:unix", "N:loopback",
})

CANONICAL_ACTIONS: tuple[str, ...] = (
    "READ", "WRITE", "RENAME", "DELETE", "PRIV",
    "EXEC", "SPAWN", "NET_IN", "NET_OUT", "EXIT", "PROBE",
)

NOISE_OBJECT_FAMILIES: frozenset[str] = frozenset({
    "F:pipe", "F:sys_ro", "F:cache", "F:log_run", "F:dev_proc",
})


_USER_BIN_PREFIXES: tuple[str, ...] = TEMP_PREFIXES + WEB_APP_USER_PREFIXES
_SYS_BIN_RO_PREFIXES: tuple[str, ...] = ("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/boot/")
_PKG_EXTRA_BINS: frozenset[str] = PKG_UNPACK_BINS | frozenset({"apt", "apt-get", "apt-cache"})


@lru_cache(maxsize=4096)
def _canonical_action_cached(sc: str, sl: str, dl: str, is_net: bool) -> str:
    if sc in ("execve", "execveat"):
        return "EXEC"
    if sc in ("clone", "fork", "vfork"):
        return "SPAWN"
    if sc in ("exit", "exit_group"):
        return "EXIT"
    if sc in ("chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown", "setuid", "setgid"):
        return "PRIV"
    if sc in ("unlink", "unlinkat", "rmdir"):
        return "DELETE"
    if sc in ("rename", "renameat", "renameat2", "link", "symlink", "symlinkat"):
        return "RENAME"
    if is_net:
        if sc in ("accept", "accept4", "recv", "recvfrom", "recvmsg", "recvmmsg", "read", "readv", "pread", "pread64"):
            return "NET_IN"
        if sc in (
            "connect", "send", "sendto", "sendmsg", "sendmmsg",
            "sendfile", "write", "writev", "pwrite", "pwrite64",
        ):
            return "NET_OUT"
    if sc in ("open", "openat", "openat2"):
        if sl == "Process" and dl == "File":
            return "WRITE"
        return "READ"
    if sc in ("write", "writev", "pwrite", "pwrite64", "creat", "create", "truncate", "ftruncate", "mkdir"):
        return "WRITE"
    if sc in ("read", "readv", "pread", "pread64", "mmap", "sendfile"):
        return "READ"
    if sc in PURE_META_PROBE_SYSCALLS or sc in DIR_ENUM_SYSCALLS:
        return "PROBE"
    return f"OTHER:{sc}"


def canonical_action(
    syscall: str,
    src_label: str = "",
    dst_label: str = "",
    src: str = "",
    dst: str = "",
) -> str:
    """将不同操作系统/采集器的原始系统调用统一映射为规范动作原语。"""
    sc = (syscall if type(syscall) is str else str(syscall or "")).strip().lower()
    sl = src_label if type(src_label) is str else str(src_label or "")
    dl = dst_label if type(dst_label) is str else str(dst_label or "")
    is_net = (
        sl == "Network"
        or dl == "Network"
        or "->" in (src if type(src) is str else str(src or ""))
        or "->" in (dst if type(dst) is str else str(dst or ""))
    )
    return _canonical_action_cached(sc, sl, dl, is_net)


@dataclass(frozen=True)
class GraphSemantics:
    """当前候选图的客观行为语义摘要（纯图内物理事实，含进程实例与时间先后索引，0 标注输入）。"""
    written_files: frozenset[str] = field(default_factory=frozenset)
    executed_files: frozenset[str] = field(default_factory=frozenset)
    ext_net_procs: frozenset[str] = field(default_factory=frozenset)
    mutating_procs: frozenset[str] = field(default_factory=frozenset)
    shell_children: frozenset[str] = field(default_factory=frozenset)
    net_spawned_shells: frozenset[str] = field(default_factory=frozenset)
    proc_ext_net_degree: dict[str, int] = field(default_factory=dict)
    file_first_write_t: dict[str, int] = field(default_factory=dict)
    file_last_exec_t: dict[str, int] = field(default_factory=dict)
    pid_first_ext_net_t: dict[str, int] = field(default_factory=dict)
    shell_child_pids: frozenset[str] = field(default_factory=frozenset)

    @property
    def dropped_and_executed(self) -> frozenset[str]:
        return frozenset(
            f for f in (self.written_files & self.executed_files)
            if (
                self.file_first_write_t.get(f, 0) == 0
                or self.file_last_exec_t.get(f, 0) == 0
                or self.file_first_write_t[f] <= self.file_last_exec_t[f]
            )
        )

    def is_file_written_before(self, path: str, ts: int) -> bool:
        if path not in self.written_files:
            return False
        wt = self.file_first_write_t.get(path, 0)
        return wt == 0 or ts == 0 or wt <= ts

    def pid_had_ext_net_before(self, pids: set[str], ts: int) -> bool:
        for pid in pids:
            nt = self.pid_first_ext_net_t.get(pid)
            if nt is not None and (nt == 0 or ts == 0 or nt <= ts):
                return True
        return False


def extract_graph_semantics(
    edges: Iterable[Mapping[str, Any]],
    *,
    precomputed_written_files: set[str] | frozenset[str] | None = None,
) -> GraphSemantics:
    """从当前候选边集合提取客观物理行为上下文（支持复用候选池单次计算的已写入文件集）。"""
    edge_list = list(edges)
    written_files: set[str] = set(precomputed_written_files) if precomputed_written_files is not None else set()
    executed_files: set[str] = set()
    ext_net_procs: set[str] = set()
    mutating_procs: set[str] = set()
    shell_children: set[str] = set()
    shell_child_pids: set[str] = set()
    proc_ext_eps: dict[str, set[str]] = defaultdict(set)
    file_first_write_t: dict[str, int] = {}
    file_last_exec_t: dict[str, int] = {}
    pid_first_ext_net_t: dict[str, int] = {}

    for e in edge_list:
        s = str(e.get("src") or "")
        sc = str(e.get("syscall") or "")
        d = str(e.get("dst") or "")
        sl = str(e.get("src_label") or "")
        dl = str(e.get("dst_label") or "")
        t0 = int(e.get("t0") or 0)
        t1 = int(e.get("t1") or t0)
        target_file = mutated_file_target(e)
        if target_file:
            written_files.add(target_file)
            prev_w = file_first_write_t.get(target_file)
            if prev_w is None or (t0 > 0 and (prev_w == 0 or t0 < prev_w)):
                file_first_write_t[target_file] = t0
            if sl == "Process" or not sl:
                mutating_procs.add(s)
        if sc in ("execve", "execveat"):
            if d.startswith("/"):
                executed_files.add(d)
                prev_e = file_last_exec_t.get(d)
                if prev_e is None or t1 > prev_e:
                    file_last_exec_t[d] = t1
            if s.startswith("/") and sl != "Process":
                executed_files.add(s)
                prev_e = file_last_exec_t.get(s)
                if prev_e is None or t1 > prev_e:
                    file_last_exec_t[s] = t1
            if base_bin(s) in SHELL_BINS and d:
                shell_children.add(d)
                shell_child_pids.update(edge_process_ids(e, "dst", include_members=True))
        if network_state(d) == "external" and sl == "Process":
            ext_net_procs.add(s)
            proc_ext_eps[s].add(d)
            for pid in edge_process_ids(e, "src", include_members=True):
                prev_n = pid_first_ext_net_t.get(pid)
                if prev_n is None or (t0 > 0 and (prev_n == 0 or t0 < prev_n)):
                    pid_first_ext_net_t[pid] = t0
        if network_state(s) == "external" and dl == "Process":
            ext_net_procs.add(d)
            proc_ext_eps[d].add(s)
            for pid in edge_process_ids(e, "dst", include_members=True):
                prev_n = pid_first_ext_net_t.get(pid)
                if prev_n is None or (t0 > 0 and (prev_n == 0 or t0 < prev_n)):
                    pid_first_ext_net_t[pid] = t0

    net_spawned_shells: set[str] = set()
    for e in edge_list:
        s = str(e.get("src") or "")
        sc = str(e.get("syscall") or "")
        d = str(e.get("dst") or "")
        if sc in EXEC_SPAWN_SYSCALLS and s in ext_net_procs and base_bin(d) in SHELL_BINS:
            net_spawned_shells.add(d)

    return GraphSemantics(
        written_files=frozenset(written_files),
        executed_files=frozenset(executed_files),
        ext_net_procs=frozenset(ext_net_procs),
        mutating_procs=frozenset(mutating_procs),
        shell_children=frozenset(shell_children),
        net_spawned_shells=frozenset(net_spawned_shells),
        proc_ext_net_degree={p: len(eps) for p, eps in proc_ext_eps.items()},
        file_first_write_t=file_first_write_t,
        file_last_exec_t=file_last_exec_t,
        pid_first_ext_net_t=pid_first_ext_net_t,
        shell_child_pids=frozenset(shell_child_pids),
    )


@lru_cache(maxsize=32768)
def _static_process_class(name: str) -> str:
    low = name.lower()
    if low.startswith(_USER_BIN_PREFIXES):
        return "user_bin"
    b = base_bin(name)
    if b in SHELL_BINS:
        return "shell"
    if b in OS_INFRA_DAEMONS or b.startswith("systemd-"):
        return "infra"
    if b in _PKG_EXTRA_BINS:
        return "pkg"
    return ""


def classify_process_role(name: str, sem: GraphSemantics) -> str:
    """跨数据集进程语义角色（融合功能分类与客观物理行为状态，无计数分箱）。"""
    s = name if type(name) is str else str(name or "")
    cls = _static_process_class(s)
    if not cls:
        if s in sem.ext_net_procs:
            cls = "net_proc"
        elif s in sem.shell_children:
            cls = "shell_child"
        else:
            cls = "tool"
    mut_tag = "mut" if s in sem.mutating_procs else "ro"
    return f"P:{cls}:{mut_tag}"


@lru_cache(maxsize=65536)
def _classify_file_cat(p: str) -> str:
    if p.startswith("pipe:"):
        return "F:pipe"
    if p.startswith(("unix:", "socket:")):
        return "F:unix"
    low = normalize_mount_view_path(p).lower()
    if any(m in low for m in AUTH_MARKERS):
        return "auth"
    if any(m in low for m in PERSIST_MARKERS):
        return "persist"
    if low.startswith(TEMP_PREFIXES):
        return "tmp"
    if low.startswith(DEV_PROC_PREFIXES):
        return "dev_proc"
    if any(m in low for m in BROWSER_XDG_CACHE_MARKERS):
        return "xdg_cache"
    if low.startswith(LOG_RUN_CACHE_PREFIXES):
        return "log_cache"
    if low.startswith("/etc/"):
        return "etc_cfg"
    if SHLIB_OR_PYC_RE.search(low):
        return "shlib"
    if low.startswith(WEB_APP_USER_PREFIXES):
        return "app_usr"
    if low.startswith(SYS_STATIC_DOC_PREFIXES):
        return "sys_static"
    if low.startswith(_SYS_BIN_RO_PREFIXES):
        return "sys_bin_ro"
    return "other"


def classify_file_role(path: str, sem: GraphSemantics) -> str:
    """跨数据集文件/管道/套接字语义角色（含图内写入污染标记 W/R）。"""
    p = path if type(path) is str else str(path or "")
    cat = _classify_file_cat(p)
    if cat.startswith("F:"):
        return cat
    return f"F:{cat}:{'W' if p in sem.written_files else 'R'}"


def classify_network_role(net: str) -> str:
    return {"external": "N:ext", "loopback": "N:loopback", "unknown": "N:unknown"}[network_state(net)]


def classify_endpoint(value: str, label: str, sem: GraphSemantics) -> str:
    lbl = (label if type(label) is str else str(label or "")).lower()
    val = value if type(value) is str else str(value or "")
    if lbl == "network" or (not lbl and "->" in val):
        return classify_network_role(val)
    if lbl == "process":
        return classify_process_role(val, sem)
    return classify_file_role(val, sem)


def edge_signature_1hop(edge: Mapping[str, Any], sem: GraphSemantics) -> tuple[str, str, str]:
    """将一条候选边映射为规范化的 (源语义角色, 规范动作原语, 目标语义角色) 1 跳签名。"""
    s = str(edge.get("src") or "")
    sc = str(edge.get("syscall") or "")
    d = str(edge.get("dst") or "")
    sl = str(edge.get("src_label") or "")
    dl = str(edge.get("dst_label") or "")
    if dl == "Network" and is_local_socket(d, sc):
        return classify_endpoint(s, sl, sem), canonical_action(sc, sl, dl, s, d), "N:local_socket"
    sr = classify_endpoint(s, sl, sem)
    dr = classify_endpoint(d, dl, sem)
    act = canonical_action(sc, sl, dl, s, d)
    return (sr, act, dr)
