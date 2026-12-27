"""束先验结构闸门与状态机。

包含：
- 锚点事实解析 (anchor_facts)
- 空拆闸门 (vacuous_ids)
- 扇出截断闸门 (fanout_split)
- 类一致性闸门 (hot_guard)
- 凭证闸门 (warrant_guard)
- 叶子规则 (is_leaf)
- 状态滚动累积机 (BundleState)
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Callable

from models import (
    CONSUMER_RELS,
    DERIVATION_REL,
    PRODUCER_RELS,
    content_triple_of,
    is_loopback_host,
    labels_of,
)
from os_ontology import (
    AUTH_MARKERS,
    EXEC_SPAWN_SYSCALLS,
    HIGH_PRIORITY_DIR_PREFIXES,
    MUTATION_SYSCALLS,
    PERSISTENCE_PREFIXES,
    PERSIST_MARKERS,
    SENSITIVE_AUTH_PATHS,
    edge_file_endpoints,
)
from bundle_judge.clustering import dir_class, pipe_peer_class

_CRITICAL_SINGLE_MARKERS: tuple[str, ...] = AUTH_MARKERS + PERSIST_MARKERS


def anchor_facts(poi_rows: list[dict[str, Any]]) -> dict[str, set]:
    """提取起点告警锚点事件的客观事实（进程标识、对象及网络主机对）。"""
    out: dict[str, set] = {"procs": set(), "objs": set(), "pairs": set()}
    for row in poi_rows:
        rel = str(row.get("rel") or "")
        src_label, dst_label = labels_of(rel)
        src, _syscall, dst, _src_label = content_triple_of(
            rel, str(row.get("syscall") or ""), str(row.get("process_content") or ""),
            str(row.get("other") or ""))
        out["procs"].add(str(row.get("process_id") or ""))
        for label, content in ((src_label, src), (dst_label, dst)):
            if label == "Process":
                continue
            out["objs"].add((label, str(content)))
            if label == "Network":
                cls = dir_class(str(content), label)
                if cls.startswith("主机对"):
                    out["pairs"].add(cls)
    return out


def vacuous_ids(items: list[dict[str, Any]]) -> set[str]:
    """空拆闸门：筛选与上一级父束成员完全相同的子束编号集合。"""
    return {item["id"] for item in items if item.get("vacuous")}


def _is_heterogeneous_high_signal_edge(
    item: dict[str, Any],
    records: dict[Any, Any],
    consumed_files: set[str] | frozenset[str] | None = None,
    evidence_fn: Callable[[Any, dict[str, Any]], bool] | None = None,
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> bool:
    """检查大扇出父束内的单条边是否属于异质高信号边（规则证据、敏感凭证/持久化、跨程序管道或被消费非管道写入）。"""
    for triple in item.get("members", []):
        rec = records.get(triple)
        if not rec:
            continue
        if evidence_fn is not None and evidence_fn(triple, rec):
            return True
        src = str(rec.get("src") or "")
        dst = str(rec.get("dst") or "")
        for path in (src, dst):
            p_low = path.lower()
            if path in SENSITIVE_AUTH_PATHS or any(path.startswith(p) for p in PERSISTENCE_PREFIXES):
                return True
            if any(m in p_low for m in _CRITICAL_SINGLE_MARKERS):
                return True
        if pipe_peers is not None:
            p_cls = pipe_peer_class(rec, pipe_peers)
            if p_cls is not None and p_cls.startswith("管道对端 "):
                return True
        sc = str(rec.get("syscall") or "")
        if consumed_files and sc in MUTATION_SYSCALLS:
            if any(not fp.startswith("pipe:") and fp in consumed_files for fp in edge_file_endpoints(rec)):
                return True
    return False


def _is_benign_fanout_item(
    item: dict[str, Any],
    records: dict[Any, Any] | None,
    *,
    evidence_fn: Callable[[Any, dict[str, Any]], bool] | None = None,
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> bool:
    """判定大扇出截断后的同质克隆边是否属于非攻击背景类（自管道/悬空管道，或无高危路径/无证据只读边）。"""
    if not records:
        return True
    for triple in item.get("members", []):
        rec = records.get(triple)
        if not rec:
            continue
        if evidence_fn is not None and evidence_fn(triple, rec):
            return False
        if pipe_peers is not None:
            p_cls = pipe_peer_class(rec, pipe_peers)
            if p_cls is not None:
                return p_cls.startswith("自管道 ") or p_cls == "悬空管道"
        sc = str(rec.get("syscall") or "")
        sl = str(rec.get("src_label") or "")
        dl = str(rec.get("dst_label") or "")
        if sl == "Network" or dl == "Network" or sc == "connect":
            return False
        if sc in EXEC_SPAWN_SYSCALLS or sc in MUTATION_SYSCALLS:
            return False
        for fp in edge_file_endpoints(rec):
            low = fp.lower()
            if fp in SENSITIVE_AUTH_PATHS or any(
                low == px or low.startswith(px.rstrip("/") + "/") for px in HIGH_PRIORITY_DIR_PREFIXES
            ):
                return False
    return True


def fanout_split(
    items: list[dict[str, Any]],
    vacuous: set[str],
    fanout_min: int,
    records: dict[Any, Any] | None = None,
    *,
    fanout_max: int = 24,
    last_level: bool = True,
    consumed_files: set[str] | frozenset[str] | None = None,
    evidence_fn: Callable[[Any, dict[str, Any]], bool] | None = None,
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> tuple[list[dict[str, Any]], set[str], set[str], int]:
    """按父束扇出度分层的有界细化闸门（仅在最深单边层拦截大扇出同质克隆）。

    - 非最深层（第 2 层按对象目录/主机对/管道对端细分）：全部放行以保留异质对象分辨力；
    - 最深层小扇出（同一父束裂出的单边数 N <= fanout_max）：全部放行送模型精审；
    - 最深层大扇出（N > fanout_max）：仅当异质高信号子集 0 < M <= fanout_max 时抽出该少数子集送审，
      其余同质克隆按结构特征确定性分流至 skipped_excluded（背景类排除）或 skipped_kept（交模块二/四裁决）。
    """
    ask: list[dict[str, Any]] = []
    skipped_excluded: set[str] = set()
    skipped_kept: set[str] = set()
    skipped_edges = 0

    by_parent: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        if item["id"] in vacuous:
            continue
        parent = item.get("parent")
        if last_level and parent and int(item.get("size") or 0) <= fanout_min:
            pbid = str(parent.get("bid") or "")
            by_parent.setdefault(pbid, []).append(item)
        else:
            ask.append(item)

    for siblings in by_parent.values():
        if len(siblings) <= fanout_max:
            ask.extend(siblings)
            continue
        high_signal = (
            [
                it for it in siblings
                if _is_heterogeneous_high_signal_edge(
                    it, records, consumed_files=consumed_files,
                    evidence_fn=evidence_fn, pipe_peers=pipe_peers,
                )
            ]
            if records else []
        )
        ask_ids = {it["id"] for it in high_signal} if 0 < len(high_signal) <= fanout_max else set()
        for it in siblings:
            if it["id"] in ask_ids:
                ask.append(it)
            elif _is_benign_fanout_item(it, records, evidence_fn=evidence_fn, pipe_peers=pipe_peers):
                skipped_excluded.add(it["id"])
                skipped_edges += int(it["size"])
            else:
                skipped_kept.add(it["id"])
                skipped_edges += int(it["size"])

    order = {it["id"]: idx for idx, it in enumerate(items)}
    ask.sort(key=lambda it: order.get(it["id"], 0))
    return ask, skipped_excluded, skipped_kept, skipped_edges


_GENERIC_HOT_CLASSES = frozenset({
    "", "(进程)", "(非路径)", "(无)", "(网络四元组)", "/",
})


def is_specific_hot_class(cls: str) -> bool:
    """判断对象类别是否具备高特异性（仅允许非回环外网主机对及用户/业务/临时/持久化目录）。

    明确排除 (进程)、(非路径)、/etc、/usr/bin、/lib、/dev、/proc、回环地址等泛化共享类，
    避免把 1 个敏感文件或进程派生扩散成同层数百个无关系统束的无效降级。
    """
    s = str(cls or "").strip()
    if s in _GENERIC_HOT_CLASSES:
        return False
    if s.startswith("主机对 "):
        return not is_loopback_host(s)
    low = s.lower()
    return any(low == px or low.startswith(px.rstrip("/") + "/") for px in HIGH_PRIORITY_DIR_PREFIXES)


def hot_guard(
    items: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    *,
    last_level: bool = False,
) -> int:
    """类一致性闸门：仅对可继续拆分的多边束（size > 1 且非最深层）与高特异性目标类生效。"""
    if last_level:
        return 0
    hot: Counter = Counter()
    for item in items:
        row = verdicts.get(item["id"]) or {}
        if str(row.get("verdict", "")).lower() == "all":
            for cls in item.get("all_dirs", []):
                if is_specific_hot_class(cls):
                    hot[cls] += 1
    if not hot:
        return 0
    downgraded = 0
    for item in items:
        if int(item.get("size") or 0) <= 1:
            continue
        row = verdicts.get(item["id"])
        if row is None or str(row.get("verdict", "")).lower() != "none":
            continue
        shared = [cls for cls in item.get("all_dirs", []) if hot.get(cls)]
        if shared:
            row["verdict"] = "mixed"
            row["_guard"] = "hot:" + "、".join(shared[:2])
            downgraded += 1
    return downgraded


def warrant_guard(
    items: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    facts_of: Callable[[dict[str, Any]], dict[str, Any]],
    rules: set[str],
    *,
    last_level: bool = False,
    samples: int = 8,
    fanout_max: int = 24,
) -> tuple[int, dict[str, dict[str, Any]]]:
    """凭证闸门：仅对可继续拆分的多边束检查误杀凭证。

    - proc：同一进程实例已在其他攻击束中被确认 → 降级复核；
    - deriv：仅对真正进程创建/执行束且存在未展示成员、规模可控（samples < size <= fanout_max）时复核，
      避免对已全量展示给模型的小束（<= samples）或大型后台派生束（> fanout_max）反复重审。
    """
    if last_level:
        return 0, {}
    downgraded = 0
    facts_by_id: dict[str, dict[str, Any]] = {}
    for item in items:
        size = int(item.get("size") or 0)
        if size <= 1:
            continue
        row = verdicts.get(item["id"])
        if row is None or str(row.get("verdict", "")).lower() != "none":
            continue
        facts = facts_of(item)
        facts_by_id[item["id"]] = facts
        hits: list[str] = []
        if "deriv" in rules and facts.get("only_derivation") and samples < size <= fanout_max:
            hits.append("束内全是派生边")
        if "proc" in rules and facts.get("proc_confirmed"):
            hits.append("同一进程已出现在已确认相关的束里")
        if hits:
            row["verdict"] = "mixed"
            row["_warrant"] = "、".join(hits)
            downgraded += 1
    return downgraded, facts_by_id


def run_structural_guards(
    items: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    *,
    facts_of: Callable[[dict[str, Any]], dict[str, Any]],
    enable_hot: bool,
    enable_warrant: bool,
    warrant_rules: set[str],
    last_level: bool = False,
    samples: int = 8,
    fanout_max: int = 24,
) -> tuple[int, int, dict[str, dict[str, Any]]]:
    """统一结构门控入口：融合同层高特异性热点守卫与派生/已确认进程连续性守卫。"""
    hot_cnt = hot_guard(items, verdicts, last_level=last_level) if enable_hot else 0
    warrant_cnt = 0
    warrant_facts: dict[str, dict[str, Any]] = {}
    if enable_warrant:
        warrant_cnt, warrant_facts = warrant_guard(
            items, verdicts, facts_of, warrant_rules,
            last_level=last_level, samples=samples, fanout_max=fanout_max,
        )
    return hot_cnt, warrant_cnt, warrant_facts


def is_leaf(item: dict[str, Any], verdict: str, last_level: bool, fanout_min: int) -> bool:
    """叶子规则：已是拆分产生的单条边且没有更细级别可拆时，判混杂或判不了直接按未排除保留。"""
    return bool(verdict in ("mixed", "unknown") and not last_level
                and item.get("parent") and item["size"] <= fanout_min)


class BundleState:
    """调查状态机：滚动记录已确认的目录、程序与进程集合，支撑跨束痕迹提示与凭证闸门。"""

    def __init__(self, anchor: dict[str, set] | None = None,
                 program_of: dict[str, str] | None = None) -> None:
        self.anchor: dict[str, set] = anchor or {"procs": set(), "objs": set(), "pairs": set()}
        self.program_of: dict[str, str] = program_of or {}
        self.mark_dirs: Counter = Counter()
        self.mark_programs: Counter = Counter()
        self.procs: set[str] = set()

    def facts(self, item: dict[str, Any], records: dict[Any, Any]) -> dict[str, Any]:
        """提取凭证闸门实际消费的两项拓扑事实：同进程已确认标记与纯派生束标记。"""
        has_producer = has_consumer = has_deriv = False
        procs: set[str] = set()
        for triple in item["members"]:
            record = records[triple]
            for member in record.get("member_processes") or ():
                procs.add(str(member))
            rels = set(record.get("rels") or ())
            if rels & set(PRODUCER_RELS):
                has_producer = True
            if rels & set(CONSUMER_RELS):
                has_consumer = True
            if DERIVATION_REL in rels and str(record.get("syscall") or "") in EXEC_SPAWN_SYSCALLS:
                has_deriv = True
        return {
            "proc_confirmed": bool(procs & self.procs),
            "only_derivation": has_deriv and not has_producer and not has_consumer,
        }

    def note_confirmed(self, item: dict[str, Any], records: dict[Any, Any]) -> None:
        """当某束被确认为相关时，沉淀其目录、程序与成员进程标识供后续批次参考。"""
        for cls in item.get("all_dirs") or ():
            self.mark_dirs[cls] += 1
        for program in item.get("programs") or ():
            self.mark_programs[program] += 1
        for triple in item["members"]:
            record = records[triple]
            for member in record.get("member_processes") or ():
                self.procs.add(str(member))
