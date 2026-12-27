"""通用规则层（0 训练数据、跨数据集零样本）：
1. 7 类实例与时序约束的跨平台攻击因果公理（A1–A7）
2. 4 类通用 POSIX 物理良性不变量（无载荷探针与无状态内核/总线伪对象、未污染只读静态资源与严格共享库、无后续消费的包解包/系统缓存/字节码/XDG 死端缓存、基础设施守护进程非执行内务与未污染登录横幅）

所有规则均基于操作系统与溯源图因果物理性质，不含针对特定桌面软件、发行版或测试场景的定制名单。
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Mapping

from models import classify_physical_benign, network_state
from os_ontology import (
    AUTH_MARKERS,
    DATA_IMPACT_BINS,
    DEV_PROC_PREFIXES,
    NET_CLI_BINS,
    NET_SRV_BINS,
    OS_INFRA_DAEMONS,
    PERSIST_MARKERS,
    SHELL_BINS,
    SYS_BIN_PREFIXES,
    SYS_CACHE_CATALOG_MARKERS,
    TEMP_PREFIXES,
    WEB_APP_USER_PREFIXES,
    base_bin,
    edge_process_ids,
)
from rule_engine.semantics import GraphSemantics, canonical_action


@dataclass(frozen=True)
class AttackAxiomHit:
    """命中的一条通用攻击因果公理。"""
    axiom_id: str
    tactic: str
    title: str
    detail: str
    high_confidence: bool = True


@dataclass(frozen=True)
class BenignInvariantHit:
    """命中的一条通用物理安全良性不变量。"""
    rule_id: str
    reason: str


_DATA_IMPACT_PREFIXES: tuple[str, ...] = WEB_APP_USER_PREFIXES + TEMP_PREFIXES + ("/var/log/",)
_DROP_SOURCE_SKIP_PREFIXES: tuple[str, ...] = (
    DEV_PROC_PREFIXES + ("/var/log/", "/var/cache/", "/run/", "/var/run/", "/var/lib/dpkg/", "/var/lib/apt/")
)


@lru_cache(maxsize=65536)
def _path_core(raw: str) -> tuple[str, bool, bool, bool]:
    """按唯一路径缓存小写文本及核心安全标记：(low, has_auth, has_persist, is_temp)。"""
    low = raw.lower()
    has_auth = any(m in low for m in AUTH_MARKERS)
    has_persist = any(m in low for m in PERSIST_MARKERS)
    is_temp = low.startswith(TEMP_PREFIXES)
    return low, has_auth, has_persist, is_temp


def _eval_a2_net_spawn(
    s: str,
    d: str,
    d_low: str,
    d_temp: bool,
    sb: str,
    db: str,
    act: str,
    src_pids: set[str],
    t1: int,
    sem: GraphSemantics,
) -> AttackAxiomHit | None:
    if act not in ("EXEC", "SPAWN") or s == d or sb == db or sb in OS_INFRA_DAEMONS:
        return None
    if not sem.pid_had_ext_net_before(src_pids, t1):
        return None
    is_dropped_or_tmp = (
        d.startswith("/")
        and not d_low.startswith(SYS_BIN_PREFIXES)
        and (d_temp or sem.is_file_written_before(d, t1))
    )
    if db in SHELL_BINS or is_dropped_or_tmp:
        return AttackAxiomHit(
            "A2_NET_SPAWN", "命令执行", "外联进程实例派生 Shell 或落盘程序",
            f"具有前序外网通信的进程 {s} 派生 {d}",
        )
    return None


def evaluate_attack_axioms(
    edge: Mapping[str, Any],
    sem: GraphSemantics,
) -> list[AttackAxiomHit]:
    """对单条候选边评估 7 类带进程实例与时间先后约束的通用攻击因果公理（0 训练数据）。"""
    s = str(edge.get("src") or "")
    sc = str(edge.get("syscall") or "")
    d = str(edge.get("dst") or "")
    sl = str(edge.get("src_label") or "")
    dl = str(edge.get("dst_label") or "")
    s_low, s_auth, _s_pers, s_temp = _path_core(s)
    d_low, d_auth, d_pers, d_temp = _path_core(d)
    sb, db = base_bin(s), base_bin(d)
    act = canonical_action(sc, sl, dl, s, d)
    t0 = int(edge.get("t0") or 0)
    t1 = int(edge.get("t1") or t0)
    src_pids = edge_process_ids(edge, "src", include_members=True)
    dst_pids = edge_process_ids(edge, "dst", include_members=True)
    dropped_exec = sem.dropped_and_executed

    hits: list[AttackAxiomHit] = []

    # A1: 落盘并执行 / 解释器读取图内前序写入文件（严格满足写先于执行/读）
    if act in ("WRITE", "RENAME", "PRIV") and dl == "File" and d in dropped_exec:
        exec_t = sem.file_last_exec_t.get(d, 0)
        if exec_t == 0 or t0 == 0 or t0 <= exec_t:
            hits.append(AttackAxiomHit(
                "A1_DROP_EXEC", "载荷投放与执行", "落盘文件随后被执行",
                f"{s} 通过 {sc} 写入/修改 {d}，且该文件在图内随后被执行",
            ))
    elif act == "EXEC" and (
        (d in dropped_exec and sem.is_file_written_before(d, t1))
        or (sl != "Process" and s in dropped_exec and sem.is_file_written_before(s, t1))
    ):
        target = d if d in dropped_exec else s
        hits.append(AttackAxiomHit(
            "A1_DROP_EXEC", "载荷投放与执行", "执行图内前序写入文件",
            f"{s} 执行图内前序写入的文件 {target}",
        ))
    elif (
        act == "READ"
        and sl == "File"
        and sem.is_file_written_before(s, t1)
        and (db in SHELL_BINS or db in NET_SRV_BINS)
        and not s_low.startswith(_DROP_SOURCE_SKIP_PREFIXES)
        and not any(m in s_low for m in SYS_CACHE_CATALOG_MARKERS)
    ):
        hits.append(AttackAxiomHit(
            "A1_DROP_SOURCE", "脚本载荷执行", "解释器或服务容器读取图内前序写入文件",
            f"解释器/服务 {d} 读取图内前序写入文件 {s}",
        ))

    # A2: 具有前序外部网络通信的同一进程实例派生异源 Shell 或落盘/临时目录程序（排除同程序自克隆/自执行）
    a2_hit = _eval_a2_net_spawn(s, d, d_low, d_temp, sb, db, act, src_pids, t1, sem)
    if a2_hit is not None:
        hits.append(a2_hit)

    # A3: 持久化目录或自启动配置变更
    if d_pers and act in ("WRITE", "RENAME", "PRIV") and sb not in OS_INFRA_DAEMONS:
        hits.append(AttackAxiomHit(
            "A3_PERSIST_MUT", "持久化驻留", "修改系统自启动或计划任务路径",
            f"{s} 通过 {sc} 修改持久化目标 {d}",
        ))

    # A4: 认证与密钥文件异常访问或篡改（外联判定绑定具体进程实例）
    if s_auth or d_auth:
        actor = d if sl == "File" else s
        target = s if sl == "File" else d
        ab = db if sl == "File" else sb
        actor_pids = dst_pids if sl == "File" else src_pids
        if ab not in OS_INFRA_DAEMONS and (
            act in ("WRITE", "RENAME", "PRIV", "DELETE")
            or ab in SHELL_BINS
            or ab in NET_CLI_BINS
            or sem.pid_had_ext_net_before(actor_pids, t1)
        ):
            hits.append(AttackAxiomHit(
                "A4_CRED_ACCESS", "凭证访问与权限维持", "高风险主体访问或修改认证文件",
                f"{actor} 对认证/密钥路径 {target} 执行 {sc}",
            ))

    # A5: 临时可写空间 (/tmp, /var/tmp, /dev/shm) 载荷投放或执行（绑定具体进程实例）
    if d_temp and act in ("WRITE", "RENAME", "PRIV") and sb not in OS_INFRA_DAEMONS:
        if (
            sem.pid_had_ext_net_before(src_pids, t1)
            or sb in SHELL_BINS
            or sb in NET_CLI_BINS
            or bool(src_pids & sem.shell_child_pids)
        ):
            hits.append(AttackAxiomHit(
                "A5_TMP_STAGE", "临时空间暂存", "在临时/内存目录写入或赋权",
                f"{s} 在临时目录目标 {d} 执行 {sc}",
            ))
    if act == "EXEC" and (d_temp or (sl != "Process" and s_temp)):
        target_tmp = s if (sl != "Process" and s_temp) else d
        hits.append(AttackAxiomHit(
            "A5_TMP_EXEC", "载荷执行", "直接执行临时目录程序",
            f"{s} 执行临时目录可执行文件或脚本 {target_tmp}",
        ))

    # A6: Shell、网络命令行工具或 Shell 直接子进程实例的活跃外部网络通信
    if act in ("NET_IN", "NET_OUT") and network_state(d if sl == "Process" else s) == "external":
        actor = s if sl == "Process" else d
        endpoint = d if sl == "Process" else s
        ab = sb if sl == "Process" else db
        actor_pids = src_pids if sl == "Process" else dst_pids
        if ab not in OS_INFRA_DAEMONS and ab not in ("dpkg", "apt", "apt-get"):
            if bool(actor_pids & sem.shell_child_pids) or ab in SHELL_BINS or ab in NET_CLI_BINS:
                hits.append(AttackAxiomHit(
                    "A6_ACTIVE_C2_EXFIL", "命令控制与外传", "Shell 或网络命令行工具外部通信",
                    f"{actor} 与外部端点 {endpoint} 执行 {sc}",
                ))

    # A7: 加密、粉碎、打包工具修改业务/用户数据或日志
    if act in ("WRITE", "RENAME", "DELETE") and sb in DATA_IMPACT_BINS:
        if d_low.startswith(_DATA_IMPACT_PREFIXES):
            hits.append(AttackAxiomHit(
                "A7_DATA_STAGE_IMPACT", "数据收集或破坏", "加密/打包/清理工具变更业务或日志路径",
                f"{s} 对 {d} 执行 {sc}",
            ))

    return hits


def classify_universal_benign(
    edge: Mapping[str, Any],
    sem: GraphSemantics,
    anchor_keys: set[tuple[Any, ...]] | frozenset[tuple[Any, ...]],
    *,
    consumed_files: set[str] | frozenset[str] | None = None,
) -> BenignInvariantHit | None:
    """委托 models.classify_physical_benign 单一真源判定通用 POSIX 物理良性不变式。"""
    hit = classify_physical_benign(edge, sem.written_files, anchor_keys, consumed_files=consumed_files)
    return BenignInvariantHit(hit[0], hit[1]) if hit is not None else None
