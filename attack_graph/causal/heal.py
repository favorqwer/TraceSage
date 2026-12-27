"""通用因果公理推导与伴随边纯化规则集。

定义操作系统执行级因果公理：
- 进程树派生传播 (execve / clone)：基于进程 ID->程序路径映射过滤系统监督/登录横幅/包管理维护源
- 临时空间载荷与配置文件落地 (/tmp, /var/tmp, /dev/shm)
- 写后读 (RAW) 污染装载闭环：强制方向 (File->Process) 与物理时序 (t_read_end >= t_write_start)
- 匿名管道双端对齐闭合：严格尊重阶段 4 大模型排除结论，阻断无害工具管道扩散
- 被动动态加载与悬空管道纯化：仅核验 File 端污染，豁免 ldconfig 例行缓存重建
"""
from __future__ import annotations

from typing import Any, Callable, Iterable

from collections import defaultdict
from models import build_pipe_peers, edge_key, network_state, pipe_peer_class
from os_ontology import (
    CASCADE_SHELL_BINS,
    EXEC_SPAWN_SYSCALLS,
    LOGIN_MACHINERY_PREFIXES,
    NON_PROPAGATING_BINS,
    PASSIVE_STARTUP_CFG_PREFIXES,
    PROBE_SYSCALLS,
    READ_OPEN_SYSCALLS,
    SHLIB_OR_PYC_RE,
    base_bin,
    edge_file_endpoints,
    edge_process_ids,
    is_file_mutation_target,
    is_ldconfig_cache_update,
    is_p2f_open,
)

PASSIVE_STARTUP_CONFIG_PREFIXES = PASSIVE_STARTUP_CFG_PREFIXES + ("/usr/lib/locale/",)
PASSIVE_RUNTIME_PREFIXES = PASSIVE_STARTUP_CONFIG_PREFIXES + (
    "/usr/share/",
    "/var/cache/",
)

PASSIVE_SYSCALLS = frozenset({"mmap"}) | (PROBE_SYSCALLS - {"ioctl"})
_RUNTIME_LOAD_SYSCALLS = PASSIVE_SYSCALLS | READ_OPEN_SYSCALLS
_FILE_MUTATION_SYSCALLS = frozenset({
    "write", "creat", "create", "truncate", "rename", "chmod", "chown", "symlink", "mkdir",
})

SYSTEM_SUPERVISOR_NAMES = ("systemd", "/sbin/init", "/usr/lib/systemd/systemd")

# 管道闭合中不得自动提拔的纯本地格式化与环境辅助小工具（不含侦察命令）
_NOISY_PIPE_HELPER_BINS = frozenset({
    "date", "locale", "mktemp", "basename", "dirname", "realpath",
    "lesspipe", "expr", "tr", "cut", "wc", "stat", "awk",
    "sed", "grep", "egrep", "fgrep", "cat", "find",
    "pulseaudio", "systemctl",
})

# RAW 写后读公理排除的系统维护/包管理/日志/运行态目录（绝不排除 /etc/systemd/system 等持久化与业务目录）
_RAW_EXCLUDED_DIR_PREFIXES = (
    "/dev/", "/proc/", "/sys/", "/var/cache/", "/usr/share/",
    "/var/lib/dpkg/", "/var/lib/apt/", "/var/lib/rpm/", "/var/lib/dnf/",
    "/var/log/", "/run/", "/var/run/",
    "/usr/lib/", "/lib/", "/lib64/",
)

# 高危落盘路径前缀/关键字（用于允许被阶段 5 从候选池精准补齐 RAW 读取）
_HIGH_RISK_RAW_MARKERS = (
    "/tmp/", "/var/tmp/", "/dev/shm/", "/srv/", "/var/www/", "/opt/",
    "/home/", "/root/", "/etc/systemd/system/", "/etc/cron", "/var/spool/cron",
    "authorized_keys", "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/usr/local/",
)

_NON_SYS_EXEC_PREFIXES = (
    "/tmp/", "/var/tmp/", "/dev/shm/", "/usr/local/", "/opt/", "/srv/", "/var/www/", "/home/", "/root/",
)


def collect_written_paths(edges: Iterable[dict[str, Any]]) -> set[str]:
    """收集图中曾被任何进程创建、写入或修改过的文件路径（豁免 ldconfig 例行更新 /etc/ld.so.cache*）。"""
    written: set[str] = set()
    for edge in edges:
        sc = str(edge.get("syscall") or "")
        if sc not in _FILE_MUTATION_SYSCALLS or not is_file_mutation_target(edge):
            continue
        if is_ldconfig_cache_update(edge):
            continue
        dst = str(edge.get("dst") or "")
        if dst.startswith("/"):
            written.add(dst)
    return written


def is_passive_kernel_runtime_edge(
    edge: dict[str, Any],
    written_paths: set[str] | None = None,
) -> bool:
    """通用判定：是否属于 Linux 设备控制或进程启动时只读被动加载/探测伴随边。"""
    sc = str(edge.get("syscall") or "")
    if sc == "ioctl":
        return True
    if sc not in _RUNTIME_LOAD_SYSCALLS:
        return False

    file_eps = edge_file_endpoints(edge)
    if written_paths and any(fp in written_paths for fp in file_eps):
        return False

    for path in file_eps:
        if SHLIB_OR_PYC_RE.search(path):
            return True
        if any(path.startswith(p) for p in PASSIVE_STARTUP_CONFIG_PREFIXES):
            return True
        if sc in PASSIVE_SYSCALLS and any(path.startswith(p) for p in PASSIVE_RUNTIME_PREFIXES):
            return True
    return False


def _build_pid_exe_map(edges: Iterable[dict[str, Any]]) -> dict[str, str]:
    """从图内客观候选边建立 进程实例 ID -> 可执行程序路径 映射表。"""
    pid_exe: dict[str, str] = {}
    for e in edges:
        src = str(e.get("src") or "")
        dst = str(e.get("dst") or "")
        sl = str(e.get("src_label") or "")
        dl = str(e.get("dst_label") or "")
        rels = set(e.get("rels") or ())
        src_is_proc = (sl == "Process") or (not sl and bool(rels & {"p2f", "p2n", "p2p"}))
        dst_is_proc = (dl == "Process") or (not dl and bool(rels & {"f2p", "n2p", "p2p"}))
        if src_is_proc and src:
            for item in e.get("src_identities") or ():
                if isinstance(item, (list, tuple)) and len(item) >= 2 and item[1]:
                    pid_exe.setdefault(str(item[1]), src)
        if dst_is_proc and dst:
            for item in e.get("dst_identities") or ():
                if isinstance(item, (list, tuple)) and len(item) >= 2 and item[1]:
                    pid_exe.setdefault(str(item[1]), dst)
        p_id = str(e.get("process_id") or "")
        if p_id and p_id not in pid_exe:
            if src_is_proc and not dst_is_proc and src:
                pid_exe[p_id] = src
            elif dst_is_proc and not src_is_proc and dst:
                pid_exe[p_id] = dst
    return pid_exe


def _is_non_propagating_exe(exe: str) -> bool:
    """判定该可执行程序是否属于禁止级联扩散的系统监督、登录横幅或维护工具。"""
    if not exe:
        return False
    low = exe.lower()
    if "postinst" in low:
        return False
    if any(low.startswith(px) for px in LOGIN_MACHINERY_PREFIXES):
        return True
    if any(sup in low for sup in SYSTEM_SUPERVISOR_NAMES):
        return True
    b = base_bin(exe)
    if b in NON_PROPAGATING_BINS or b.startswith(("update-motd", "systemd-")):
        return True
    return False


def _is_non_propagating_pid(pid: str, pid_exe: dict[str, str]) -> bool:
    if not pid:
        return True
    if any(sup in pid for sup in SYSTEM_SUPERVISOR_NAMES):
        return True
    exe = pid_exe.get(pid, "")
    return _is_non_propagating_exe(exe)


def _is_cascade_shell_exe(exe: str) -> bool:
    if not exe:
        return False
    low = exe.lower()
    if "postinst" in low:
        return True
    if low.startswith(_NON_SYS_EXEC_PREFIXES):
        return True
    return base_bin(exe) in CASCADE_SHELL_BINS


def _is_pkg_internal_script(path: str) -> bool:
    """识别标准系统包内部脚本（如 /var/lib/dpkg/info/rsyslog.postinst），仅在已确认时参与，不跨包盲目扩散。"""
    low = str(path or "").lower()
    return low.startswith("/var/lib/dpkg/info/")


def _is_valid_exec_target(dst: str) -> bool:
    """判定进程派生目标是否为有效程序名或路径（兼容 POSIX 路径与 DARPA 无斜杠程序名，排除管道/套接字/网络端点）。"""
    if not dst or dst == "<NA>":
        return False
    if dst.startswith(("pipe:", "unix:", "socket:", "anon:", "memfd:")) or "->" in dst:
        return False
    return True


def extract_confirmed_entities(
    edges: Iterable[dict[str, Any]],
    pid_exe: dict[str, str] | None = None,
) -> tuple[set[str], dict[str, int]]:
    """从已确认边集合中提取失陷进程 ID 集合与已写入文件最早时间戳映射。"""
    confirmed_procs: set[str] = set()
    written_files_t0: dict[str, int] = {}
    exe_map = pid_exe or {}

    for e in edges:
        sc = str(e.get("syscall") or "")
        src = str(e.get("src") or "")
        dst = str(e.get("dst") or "")

        # 管理控制与生命周期信号类系统调用（kill, signal, wait 等）不得将发起方逆向标记为失陷
        is_mgmt_signal = sc in ("kill", "signal", "tkill", "tgkill", "wait", "wait4", "waitpid")

        for m in e.get("member_processes") or ():
            m_str = str(m)
            if not _is_non_propagating_pid(m_str, exe_map):
                if not (is_mgmt_signal and src == m_str):
                    confirmed_procs.add(m_str)

        for item in e.get("dst_identities") or []:
            if isinstance(item, (list, tuple)) and len(item) > 1 and str(item[0]) == "Process":
                p_dst = str(item[1])
                if not _is_non_propagating_pid(p_dst, exe_map):
                    confirmed_procs.add(p_dst)

        if not is_mgmt_signal:
            for item in e.get("src_identities") or []:
                if isinstance(item, (list, tuple)) and len(item) > 1 and str(item[0]) == "Process":
                    p_src = str(item[1])
                    if not _is_non_propagating_pid(p_src, exe_map):
                        confirmed_procs.add(p_src)

            p_id = e.get("process_id")
            if p_id and not _is_non_propagating_pid(str(p_id), exe_map):
                confirmed_procs.add(str(p_id))

        if (
            (sc in ("write", "creat", "create", "truncate", "rename") or is_p2f_open(e))
            and is_file_mutation_target(e)
            and dst.startswith("/")
        ):
            if not is_ldconfig_cache_update(e) and not dst.startswith(_RAW_EXCLUDED_DIR_PREFIXES):
                t0 = int(e.get("t0") or 0)
                prev_t0 = written_files_t0.get(dst)
                if prev_t0 is None or (t0 > 0 and (prev_t0 == 0 or t0 < prev_t0)):
                    written_files_t0[dst] = t0

    return confirmed_procs, written_files_t0


def _is_key_in(k: tuple[Any, ...], key_set: set[tuple[Any, ...]]) -> bool:
    return k in key_set or (isinstance(k, tuple) and len(k) >= 3 and k[:3] in key_set)


def _proc_ids_from_identities(edge: dict[str, Any], field: str) -> set[str]:
    return {
        str(item[1])
        for item in (edge.get(field) or ())
        if isinstance(item, (list, tuple)) and len(item) > 1 and str(item[0]) == "Process"
    }


def _promote_healed_edge(
    edge: dict[str, Any],
    key: tuple[Any, ...],
    reason: str,
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    promoted_keys: set[tuple[Any, ...]],
) -> None:
    rec = dict(edge)
    rec["origin"] = "confirmed"
    rec["class"] = "story"
    rec["decision_source"] = "s5_causal_heal"
    rec["reason"] = reason
    final_confirmed[key] = rec
    promoted_keys.add(key)


def _collect_pool_written_t0(
    non_benign_pool: list[dict[str, Any]],
    written_files_t0: dict[str, int],
    llm_none_keys: set[tuple[Any, ...]],
) -> dict[str, int]:
    """收集非良性候选池中对非系统可执行目录的真实写入时间，供公理 A 识别落盘持久化程序。"""
    pool_written_t0 = dict(written_files_t0)
    for e in non_benign_pool:
        if _is_key_in(edge_key(e), llm_none_keys):
            continue
        sc = str(e.get("syscall") or "")
        dst = str(e.get("dst") or "")
        if (sc in ("write", "creat", "create", "truncate", "rename") or is_p2f_open(e)) and is_file_mutation_target(e):
            if dst.lower().startswith(_NON_SYS_EXEC_PREFIXES):
                t0 = int(e.get("t0") or 0)
                if dst not in pool_written_t0 or (t0 > 0 and (pool_written_t0[dst] == 0 or t0 < pool_written_t0[dst])):
                    pool_written_t0[dst] = t0
    return pool_written_t0


def _heal_process_tree_and_tmp(
    pool_candidates: list[dict[str, Any]],
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    promoted_keys: set[tuple[Any, ...]],
    confirmed_procs: set[str],
    written_files_t0: dict[str, int],
    pool_written_t0: dict[str, int],
    llm_none_keys: set[tuple[Any, ...]],
    pid_exe: dict[str, str],
    is_blocked_benign: Callable[[dict[str, Any]], bool],
) -> None:
    """公理 A/B：失陷进程树受控 2 跳派生（含 systemd 落盘程序特例）与临时空间载荷落地。"""
    active_spawn_sources = set(confirmed_procs)
    for round_idx in range(2):
        promoted_this_round = 0
        next_round_sources: set[str] = set()
        for e in pool_candidates:
            k = edge_key(e)
            if _is_key_in(k, promoted_keys):
                continue
            src = str(e.get("src") or "")
            dst = str(e.get("dst") or "")
            sc = str(e.get("syscall") or "")

            # 公理 A 特例：systemd 启动图内已落盘的非系统持久化可执行文件
            if (
                round_idx == 0
                and sc in ("execve", "clone")
                and dst in pool_written_t0
                and dst.lower().startswith(_NON_SYS_EXEC_PREFIXES)
                and not is_blocked_benign(e)
            ):
                _promote_healed_edge(e, k, "通用因果闭包：失陷进程树发起的子命令派生", final_confirmed, promoted_keys)
                promoted_this_round += 1
                for p in _proc_ids_from_identities(e, "dst_identities"):
                    if not _is_non_propagating_pid(p, pid_exe):
                        confirmed_procs.add(p)
                        next_round_sources.add(p)
                continue

            if _is_non_propagating_exe(src):
                continue
            if not (_proc_ids_from_identities(e, "src_identities") & active_spawn_sources):
                continue

            if sc in EXEC_SPAWN_SYSCALLS and _is_valid_exec_target(dst):
                if is_blocked_benign(e) or _is_non_propagating_exe(dst):
                    continue
                dst_pids = _proc_ids_from_identities(e, "dst_identities")
                if e.get("process_id"):
                    dst_pids.add(str(e.get("process_id")))
                both_ends_confirmed = bool(dst_pids & confirmed_procs)
                if _is_pkg_internal_script(dst) and dst not in pool_written_t0 and not both_ends_confirmed:
                    continue
                if _is_key_in(k, llm_none_keys) and not (
                    both_ends_confirmed
                    or _is_cascade_shell_exe(src)
                    or _is_cascade_shell_exe(dst)
                    or dst.lower().startswith(_NON_SYS_EXEC_PREFIXES)
                ):
                    continue
                _promote_healed_edge(e, k, "通用因果闭包：失陷进程树发起的子命令派生", final_confirmed, promoted_keys)
                promoted_this_round += 1
                dst_pids_new = dst_pids | {str(m) for m in (e.get("member_processes") or ())}
                for p in dst_pids_new:
                    if not _is_non_propagating_pid(p, pid_exe):
                        confirmed_procs.add(p)
                        if _is_cascade_shell_exe(dst):
                            next_round_sources.add(p)
                continue

            if (
                sc in ("mkdir", "chmod", "write", "open")
                and is_file_mutation_target(e)
                and dst.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
                and not is_blocked_benign(e)
            ):
                _promote_healed_edge(e, k, "通用因果闭包：失陷进程临时空间载荷与环境配置", final_confirmed, promoted_keys)
                promoted_this_round += 1
                if dst.startswith("/"):
                    t0 = int(e.get("t0") or 0)
                    prev_t0 = written_files_t0.get(dst)
                    if prev_t0 is None or (t0 > 0 and (prev_t0 == 0 or t0 < prev_t0)):
                        written_files_t0[dst] = t0

        if promoted_this_round == 0 or not next_round_sources:
            break
        active_spawn_sources = next_round_sources


def _heal_dual_end_bridges(
    pool_candidates: list[dict[str, Any]],
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    promoted_keys: set[tuple[Any, ...]],
    confirmed_procs: set[str],
    pool_written_t0: dict[str, int],
    pid_exe: dict[str, str],
    is_blocked_benign: Callable[[dict[str, Any]], bool],
) -> None:
    """公理 A 补充：纯双端已确诊进程实例桥接闭合（不向未确诊子进程单向扩散）。"""
    for _ in range(2):
        bridged = 0
        for e in pool_candidates:
            k = edge_key(e)
            if _is_key_in(k, promoted_keys):
                continue
            src = str(e.get("src") or "")
            dst = str(e.get("dst") or "")
            sc = str(e.get("syscall") or "")
            if sc not in EXEC_SPAWN_SYSCALLS or not _is_valid_exec_target(dst):
                continue
            if _is_non_propagating_exe(src) or is_blocked_benign(e) or _is_non_propagating_exe(dst):
                continue
            if not (_proc_ids_from_identities(e, "src_identities") & confirmed_procs):
                continue
            dst_pids = _proc_ids_from_identities(e, "dst_identities")
            if e.get("process_id"):
                dst_pids.add(str(e.get("process_id")))
            if not (dst_pids & confirmed_procs) and not _is_cascade_shell_exe(dst):
                continue
            if _is_pkg_internal_script(dst) and dst not in pool_written_t0 and not (dst_pids & confirmed_procs):
                continue
            _promote_healed_edge(e, k, "通用因果闭包：失陷进程树发起的子命令派生", final_confirmed, promoted_keys)
            bridged += 1
            for p in dst_pids:
                if not _is_non_propagating_pid(p, pid_exe):
                    confirmed_procs.add(p)
        if bridged == 0:
            break


def _heal_raw_reads(
    non_benign_pool: list[dict[str, Any]],
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    promoted_keys: set[tuple[Any, ...]],
    written_files_t0: dict[str, int],
    llm_none_keys: set[tuple[Any, ...]],
    is_blocked_benign: Callable[[dict[str, Any]], bool],
) -> None:
    """公理 RAW：写后读污染装载闭环（强制 File->Process 方向、物理时序连续、排除系统维护目录）。"""
    for e in non_benign_pool:
        k = edge_key(e)
        if _is_key_in(k, promoted_keys):
            continue
        src = str(e.get("src") or "")
        dst = str(e.get("dst") or "")
        sc = str(e.get("syscall") or "")
        if sc not in ("read", "open", "mmap") or src not in written_files_t0:
            continue
        sl = str(e.get("src_label") or "")
        dl = str(e.get("dst_label") or "")
        rels = set(e.get("rels") or ())
        if (sl and sl != "File") or (dl and dl != "Process") or (not sl and rels and "f2p" not in rels):
            continue
        if src.startswith(_RAW_EXCLUDED_DIR_PREFIXES):
            continue
        w_t0 = written_files_t0[src]
        r_t1 = int(e.get("t1") or e.get("t0") or 0)
        if w_t0 > 0 and r_t1 > 0 and r_t1 < w_t0:
            continue
        if _is_key_in(k, llm_none_keys) and not any(m in src.lower() for m in _HIGH_RISK_RAW_MARKERS):
            continue
        if is_passive_kernel_runtime_edge(e) or is_blocked_benign(e):
            continue
        if _is_non_propagating_exe(dst) and not src.startswith("/etc/systemd/system/"):
            continue
        _promote_healed_edge(e, k, "通用因果公理：前序失陷会话落盘载荷的读取与装载 (RAW)", final_confirmed, promoted_keys)


def _analyze_and_heal_pipes(
    non_benign_pool: list[dict[str, Any]],
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    promoted_keys: set[tuple[Any, ...]],
    confirmed_procs: set[str],
    direct_confirmed_procs: set[str],
    llm_none_keys: set[tuple[Any, ...]],
    is_blocked_benign: Callable[[dict[str, Any]], bool],
) -> set[str]:
    """公理 Pipe：计算有效双端匿名管道集合，并将确诊命令向有效管道的回传写纳入确认。"""
    pipe_writers: dict[str, set[str]] = {}
    pipe_readers: dict[str, set[str]] = {}
    pipe_write_t0: dict[str, int] = {}
    pipe_read_t1: dict[str, int] = {}
    reader_mutations: dict[str, bool] = {}

    for e in list(non_benign_pool) + list(final_confirmed.values()):
        src = str(e.get("src") or "")
        dst = str(e.get("dst") or "")
        sc = str(e.get("syscall") or "")
        rels = set(e.get("rels") or ())

        if "pipe:" in dst and sc in ("write", "sendto", "sendmsg", "ioctl") and not _is_non_propagating_exe(src):
            pipe_writers.setdefault(dst, set()).update(edge_process_ids(e, "src", include_members=True))
            t0 = int(e.get("t0") or 0)
            if t0 > 0 and (dst not in pipe_write_t0 or t0 < pipe_write_t0[dst]):
                pipe_write_t0[dst] = t0

        if "pipe:" in src and sc in ("read", "recvfrom", "recvmsg", "ioctl") and not _is_non_propagating_exe(dst):
            pipe_readers.setdefault(src, set()).update(edge_process_ids(e, "dst", include_members=True))
            t1 = int(e.get("t1") or e.get("t0") or 0)
            if t1 > 0 and (src not in pipe_read_t1 or t1 > pipe_read_t1[src]):
                pipe_read_t1[src] = t1

        is_ext_mutation = (
            bool(rels & {"p2n"}) or sc in ("connect", "sendto", "sendmsg") or "->" in dst
            or sc in EXEC_SPAWN_SYSCALLS
            or (
                (bool(rels & {"p2f"}) or sc in ("write", "creat", "create", "truncate"))
                and is_file_mutation_target(e)
                and dst.startswith("/")
                and not dst.startswith(("/dev/null", "/dev/zero", "/dev/tty", "pipe:"))
            )
        )
        if is_ext_mutation:
            for p in edge_process_ids(e, "src", include_members=True):
                reader_mutations[p] = True

    valid_pipes: set[str] = set()
    for pipe in set(pipe_writers.keys()) & set(pipe_readers.keys()):
        w_t0, r_t1 = pipe_write_t0.get(pipe, 0), pipe_read_t1.get(pipe, 0)
        if w_t0 > 0 and r_t1 > 0 and r_t1 < w_t0:
            continue
        if (
            bool(pipe_writers[pipe] & confirmed_procs)
            and bool(pipe_readers[pipe] & confirmed_procs)
            and any(reader_mutations.get(r, False) for r in pipe_readers[pipe])
        ):
            valid_pipes.add(pipe)

    all_pipe_edges = list(non_benign_pool) + list(final_confirmed.values())
    pipe_peers = build_pipe_peers({edge_key(e): e for e in all_pipe_edges})
    for e in non_benign_pool:
        k = edge_key(e)
        if _is_key_in(k, promoted_keys) or _is_key_in(k, llm_none_keys):
            continue
        src, dst, sc = str(e.get("src") or ""), str(e.get("dst") or ""), str(e.get("syscall") or "")
        if dst not in valid_pipes or sc not in ("write", "sendto", "sendmsg"):
            continue
        if _is_non_propagating_exe(src) or base_bin(src) in _NOISY_PIPE_HELPER_BINS:
            continue
        p_cls = pipe_peer_class(e, pipe_peers)
        if p_cls is not None and p_cls.startswith("自管道 "):
            continue
        caller_procs = edge_process_ids(e, "src", include_members=True)
        if bool(caller_procs & direct_confirmed_procs) and bool(pipe_readers[dst] & direct_confirmed_procs):
            if not is_blocked_benign(e):
                _promote_healed_edge(e, k, "通用因果公理：失陷命令向有效管道回传输出", final_confirmed, promoted_keys)

    return valid_pipes


def _heal_compromised_network(
    non_benign_pool: list[dict[str, Any]],
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    promoted_keys: set[tuple[Any, ...]],
    pid_exe: dict[str, str],
    is_blocked_benign: Callable[[dict[str, Any]], bool],
) -> None:
    """公理 Net：已确认发生破坏/变异的服务端进程实例，闭合其入站控制网络会话与双向通信流。"""
    compromised_pids: set[str] = set()
    for e in final_confirmed.values():
        sc = str(e.get("syscall") or "")
        src = str(e.get("src") or "")
        if _is_non_propagating_exe(src):
            continue
        if sc in ("unlink", "rmdir", "rename", "write", "creat", "create", "truncate", "execve", "clone"):
            p_curr = str(e.get("process_id") or "")
            if p_curr and not _is_non_propagating_pid(p_curr, pid_exe):
                compromised_pids.add(p_curr)
            for m in (e.get("member_processes") or ()):
                m_s = str(m)
                if m_s and not _is_non_propagating_pid(m_s, pid_exe):
                    compromised_pids.add(m_s)

    compromised_endpoints: set[str] = set()
    for e in non_benign_pool:
        k = edge_key(e)
        if _is_key_in(k, promoted_keys):
            continue
        src, dst, rels = str(e.get("src") or ""), str(e.get("dst") or ""), set(e.get("rels") or ())
        if not (("->" in dst or (rels & {"p2n"})) or ("->" in src or (rels & {"n2p"}))):
            continue
        if network_state(dst if "p2n" in rels or "->" in dst else src) != "external":
            continue
        e_pids = {str(e.get("process_id") or "")} | {str(m) for m in (e.get("member_processes") or ())}
        if bool(e_pids & compromised_pids) and not is_blocked_benign(e):
            _promote_healed_edge(e, k, "通用因果公理：已确诊失陷服务进程的入站会话与双向通信流", final_confirmed, promoted_keys)
            for ep in (src, dst):
                if "->" in ep:
                    compromised_endpoints.add(ep)

    if compromised_endpoints:
        for e in non_benign_pool:
            k = edge_key(e)
            if _is_key_in(k, promoted_keys):
                continue
            src, dst, sc = str(e.get("src") or ""), str(e.get("dst") or ""), str(e.get("syscall") or "")
            if sc in ("accept", "accept4") and (src in compromised_endpoints or dst in compromised_endpoints):
                if not is_blocked_benign(e):
                    _promote_healed_edge(e, k, "通用因果公理：已确诊失陷服务进程的入站会话与双向通信流", final_confirmed, promoted_keys)


def _purify_confirmed_edges(
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    clean_unexcluded: list[dict[str, Any]],
    written_files_t0: dict[str, int],
    anchor_keys: set[tuple[Any, ...]],
    valid_pipes: set[str],
    precomputed_written_paths: set[str] | frozenset[str] | None = None,
) -> tuple[dict[tuple[Any, ...], dict[str, Any]], list[dict[str, Any]]]:
    """伴随边纯化：剥离被动动态加载伴随边与单端悬空匿名管道（严格保护锚点）。"""
    purified_confirmed: dict[tuple[Any, ...], dict[str, Any]] = {}
    unpromoted_ambiguous: list[dict[str, Any]] = []
    base_written = (
        set(precomputed_written_paths)
        if precomputed_written_paths is not None
        else collect_written_paths(clean_unexcluded)
    )
    protected_written_paths = set(written_files_t0.keys()) | base_written

    for k, e in final_confirmed.items():
        ek = edge_key(e)
        if (
            k in anchor_keys
            or ek in anchor_keys
            or (isinstance(ek, tuple) and ek[:3] in anchor_keys)
            or e.get("class") == "anchor"
        ):
            purified_confirmed[k] = e
            continue

        if is_passive_kernel_runtime_edge(e, written_paths=protected_written_paths):
            unpromoted_ambiguous.append({
                **e, "origin": "excluded", "decision_source": "s5_demoted", "prune_stage": "s5_demoted",
            })
            continue

        src, dst = str(e.get("src") or ""), str(e.get("dst") or "")
        if "pipe:" in src or "pipe:" in dst:
            p_obj = src if "pipe:" in src else dst
            if p_obj not in valid_pipes:
                unpromoted_ambiguous.append({
                    **e, "origin": "excluded", "decision_source": "s5_demoted", "prune_stage": "s5_demoted",
                })
                continue

        purified_confirmed[k] = e

    return purified_confirmed, unpromoted_ambiguous


def heal_and_purify_causal_closure(
    initial_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    clean_unexcluded: list[dict[str, Any]],
    excluded_edges: list[dict[str, Any]],
    anchor_keys: set[tuple[Any, ...]],
    benign_block_fn: Callable[[dict[str, Any]], bool] | None = None,
    safe_benign_keys: set[tuple[Any, ...]] | frozenset[tuple[Any, ...]] | None = None,
    written_paths: set[str] | frozenset[str] | None = None,
) -> tuple[dict[tuple[Any, ...], dict[str, Any]], list[dict[str, Any]]]:
    """执行基于因果公理的全链路补全与伴随边纯化（支持通过只读集合解耦规则引擎回调）。"""
    final_confirmed = dict(initial_confirmed)
    all_known_edges = list(clean_unexcluded) + list(final_confirmed.values()) + list(excluded_edges)
    pid_exe = _build_pid_exe_map(all_known_edges)

    fastpath_benign_keys: set[tuple[Any, ...]] = set(safe_benign_keys or ())
    for bk in list(fastpath_benign_keys):
        if isinstance(bk, tuple) and len(bk) >= 3:
            fastpath_benign_keys.add(bk[:3])
    llm_none_keys: set[tuple[Any, ...]] = set()
    for ex in excluded_edges:
        ek = edge_key(ex)
        ps = str(ex.get("prune_stage") or "")
        if ps in ("rule_v2_benign", "s4_fanout_skip") or ex.get("verdict") == "skipped":
            fastpath_benign_keys.add(ek)
            if isinstance(ek, tuple) and len(ek) >= 3:
                fastpath_benign_keys.add(ek[:3])
        elif (
            str(ex.get("verdict") or "").lower() in ("none", "skipped")
            or ps == "s4_llm_none"
        ):
            llm_none_keys.add(ek)
            if isinstance(ek, tuple) and len(ek) >= 3:
                llm_none_keys.add(ek[:3])

    benign_check_cache: dict[tuple[Any, ...], bool] = {}

    def _is_blocked_benign(edge: dict[str, Any]) -> bool:
        k = edge_key(edge)
        if _is_key_in(k, fastpath_benign_keys):
            return True
        if benign_block_fn is None:
            return False
        cached = benign_check_cache.get(k)
        if cached is not None:
            return cached
        res = bool(benign_block_fn(edge))
        benign_check_cache[k] = res
        return res

    confirmed_procs, written_files_t0 = extract_confirmed_entities(final_confirmed.values(), pid_exe=pid_exe)
    direct_confirmed_procs = set(confirmed_procs)

    non_benign_pool = [e for e in clean_unexcluded if not _is_key_in(edge_key(e), fastpath_benign_keys)]
    pool_candidates = list(non_benign_pool) + [
        ex for ex in excluded_edges
        if ex.get("syscall") in ("mkdir", "chmod", "execve", "clone", "write")
        and not _is_key_in(edge_key(ex), fastpath_benign_keys)
    ]

    promoted_keys: set[tuple[Any, ...]] = (
        set(final_confirmed.keys())
        | {edge_key(e) for e in final_confirmed.values()}
        | {k[:3] for k in final_confirmed.keys() if isinstance(k, tuple) and len(k) >= 3}
    )

    pool_written_t0 = _collect_pool_written_t0(non_benign_pool, written_files_t0, llm_none_keys)
    _heal_process_tree_and_tmp(
        pool_candidates, final_confirmed, promoted_keys, confirmed_procs,
        written_files_t0, pool_written_t0, llm_none_keys, pid_exe, _is_blocked_benign,
    )
    _heal_dual_end_bridges(
        pool_candidates, final_confirmed, promoted_keys, confirmed_procs,
        pool_written_t0, pid_exe, _is_blocked_benign,
    )
    _heal_raw_reads(
        non_benign_pool, final_confirmed, promoted_keys, written_files_t0,
        llm_none_keys, _is_blocked_benign,
    )
    valid_pipes = _analyze_and_heal_pipes(
        non_benign_pool, final_confirmed, promoted_keys, confirmed_procs,
        direct_confirmed_procs, llm_none_keys, _is_blocked_benign,
    )
    _heal_compromised_network(
        non_benign_pool, final_confirmed, promoted_keys, pid_exe, _is_blocked_benign,
    )
    return _purify_confirmed_edges(
        final_confirmed, clean_unexcluded, written_files_t0, anchor_keys, valid_pipes,
        precomputed_written_paths=written_paths,
    )


def run_causal_heal(
    llm_confirmed: list[dict[str, Any]],
    final_confirmed: dict[tuple[Any, ...], dict[str, Any]],
    clean_unexcluded: list[dict[str, Any]],
    excluded_edges: list[dict[str, Any]],
    anchor_keys: set[tuple[Any, ...]],
    safe_benign_keys: set[tuple[Any, ...]] | frozenset[tuple[Any, ...]] | None = None,
    written_paths: set[str] | frozenset[str] | None = None,
) -> tuple[dict[tuple[Any, ...], dict[str, Any]], list[dict[str, Any]]]:
    """对 LLM 确认边执行通用因果变异检验、只读探测降噪与因果闭包补全纯化。"""
    # 1. 汇总全量候选边以提取物理突变进程（严格要求 File 目标）
    mutating_procs: set[str] = set()
    all_candidate_edges = (
        list(clean_unexcluded)
        + list(final_confirmed.values())
        + list(llm_confirmed)
    )

    pipe_peers = build_pipe_peers({edge_key(e): e for e in all_candidate_edges})
    for e in all_candidate_edges:
        sc = str(e.get("syscall") or "")
        rels = set(e.get("rels") or ())
        d = str(e.get("dst") or "")

        is_mut = False
        if sc in EXEC_SPAWN_SYSCALLS:
            is_mut = True
        elif sc in ("connect", "sendto", "sendmsg") or (rels & {"p2n"}):
            if network_state(d) == "external":
                is_mut = True
        elif sc in ("write", "creat", "create", "truncate", "rename", "unlink", "chmod") or (rels & {"p2f"}):
            if is_file_mutation_target(e) and d.startswith("/") and not any(p in d for p in ("/dev/", "pipe:")):
                is_mut = True
            elif d.startswith("pipe:") and sc in ("write", "sendto", "sendmsg"):
                p_cls = pipe_peer_class(e, pipe_peers)
                if p_cls is not None and p_cls.startswith("管道对端 "):
                    is_mut = True

        if is_mut:
            mutating_procs.update(edge_process_ids(e, "any", include_members=True))

    # 2. 按真实束 ID（llm_bundle_id）分组以度量单束对象基数，杜绝按理由文本误合并不同束
    bundle_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for idx, e in enumerate(llm_confirmed):
        bid = str(e.get("llm_bundle_id") or "")
        group_key = bid if bid else f"__single_{idx}"
        bundle_groups[group_key].append(e)

    # 3. 初始确认集合初始化（全程使用统一标准边键，兼容 3 元组与 5 元组实例键）
    initial_confirmed: dict[tuple[Any, ...], dict[str, Any]] = {
        edge_key(e): e for e in final_confirmed.values()
    }
    unpromoted_llm: list[dict[str, Any]] = []

    for edges in bundle_groups.values():
        distinct_objs = len({e.get("dst") for e in edges} | {e.get("src") for e in edges})

        for e in edges:
            k = edge_key(e)
            if k in anchor_keys or (isinstance(k, tuple) and k[:3] in anchor_keys) or e.get("class") == "anchor":
                initial_confirmed.setdefault(k, e)
                continue

            sc = str(e.get("syscall") or "")

            # 准则 1：无物理载荷的纯只读元数据探测过滤（POSIX 规范）
            if sc in PROBE_SYSCALLS:
                rec = dict(e)
                rec["origin"] = "excluded"
                rec["decision_source"] = "s5_demoted"
                rec["prune_stage"] = "s5_demoted"
                rec["reason"] = "通用因果验证：无物理数据载荷的只读元数据探测系统调用，降噪排除"
                unpromoted_llm.append(rec)
                continue

            # 准则 2：高基数大聚合束突变检验（大束非全同态准入）
            if distinct_objs >= 10:
                has_mutation = bool(edge_process_ids(e, "any", include_members=True) & mutating_procs)
                if not has_mutation:
                    rec = dict(e)
                    rec["origin"] = "excluded"
                    rec["decision_source"] = "s5_demoted"
                    rec["prune_stage"] = "s5_demoted"
                    rec["reason"] = "通用因果验证：高基数聚合束成员缺乏下游物理状态突变，降噪排除"
                    unpromoted_llm.append(rec)
                    continue

            initial_confirmed[k] = e

    # 4. 执行因果公理全链路补全与纯化（通过只读 safe_benign_keys 集合与模块二解耦）
    purified_confirmed, unpromoted_ambiguous = heal_and_purify_causal_closure(
        initial_confirmed=initial_confirmed,
        clean_unexcluded=clean_unexcluded,
        excluded_edges=excluded_edges,
        anchor_keys=anchor_keys,
        safe_benign_keys=safe_benign_keys,
        written_paths=written_paths,
    )

    # 5. 统一按标准边键返回确认集，并将未晋升的边汇入 unpromoted_ambiguous
    final_confirmed_map: dict[tuple[Any, ...], dict[str, Any]] = {
        edge_key(e): e for e in purified_confirmed.values()
    }
    all_unpromoted = list(unpromoted_ambiguous) + unpromoted_llm

    return final_confirmed_map, all_unpromoted
