"""因果闭包遍历与取数期展开判据（反向时间门限因果回溯 + 受限前向补链）。"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable, NamedTuple, Protocol

import config_loader as cfg
from models import CHANNEL_BITS, PRODUCER_RELS, is_derivation, network_state
from os_ontology import is_dynamic_library, is_forward_carrier


# ==== 1. 取数期展开判据表 ====

INPUTS = ("object", "event")
BASES = ("structure", "distribution", "mixed")
_REQUIRED = ("id", "label", "input", "match", "effects", "basis", "why")


@dataclass(frozen=True)
class Rule:
    id: str
    label: str
    input: str
    match: dict[str, Any]
    effects: tuple[str, ...]
    basis: str
    why: str


class Table:
    """判据表：按输入类别取条目，顺序即优先级。"""

    def __init__(self, data: dict[str, Any]) -> None:
        self.effects: dict[str, dict[str, str]] = dict(data.get("effects") or {})
        self.defaults: dict[str, dict[str, Any]] = dict(data.get("defaults") or {})
        self.rules: list[Rule] = []
        self.by_id: dict[str, Rule] = {}
        self._by_input: dict[str, list[Rule]] = {kind: [] for kind in INPUTS}
        problems: list[str] = []
        for raw in data.get("rules") or []:
            if not isinstance(raw, dict):
                problems.append(f"条目不是对象：{raw!r}")
                continue
            missing = [f for f in _REQUIRED if f not in raw or raw[f] in (None, "")]
            if not isinstance(raw.get("effects"), list):
                missing.append("effects(必须是数组)")
            if missing:
                problems.append(f"{raw.get('id') or raw!r} 缺字段或字段为空：{missing}")
                continue
            rule = Rule(
                id=str(raw["id"]),
                label=str(raw["label"]),
                input=str(raw["input"]),
                match=dict(raw.get("match") or {}),
                effects=tuple(str(e) for e in raw.get("effects") or ()),
                basis=str(raw["basis"]),
                why=str(raw["why"]),
            )
            if rule.input not in INPUTS:
                problems.append(f"{rule.id} 的输入类别不认识：{rule.input}")
            if rule.basis not in BASES:
                problems.append(f"{rule.id} 的依据等级不认识：{rule.basis}")
            for effect in rule.effects:
                if effect not in self.effects:
                    problems.append(f"{rule.id} 用了未声明的后果：{effect}")
            if rule.id in self.by_id:
                problems.append(f"id 重复：{rule.id}")
            problems.extend(_shape_problems(rule))
            self.by_id[rule.id] = rule
            self.rules.append(rule)
            self._by_input.setdefault(rule.input, []).append(rule)
        if problems:
            raise ValueError("判据表校验失败：" + "；".join(problems))

    def of(self, input_kind: str) -> list[Rule]:
        """某一类输入的条目（保持表里的顺序）。"""
        return list(self._by_input.get(input_kind, ()))


def _shape_problems(rule: Rule) -> list[str]:
    """命中条件的形状必须与输入类别匹配（数据驱动，不许写代码）。"""
    m = rule.match
    if rule.input == "object":
        if not (m.get("prefixes") or m.get("regexes")):
            return [f"{rule.id} 是对象判据，但既没有 prefixes 也没有 regexes"]
    elif rule.input == "event":
        if not (m.get("rels") and m.get("syscalls")):
            return [f"{rule.id} 是事件判据，但缺 rels 或 syscalls"]
    return []


class Ruling(NamedTuple):
    """一次判据查询的结果：命中的判据 + 它声明的后果。"""

    rule_id: str
    label: str
    effects: frozenset[str]
    basis: str
    why: str


NO_RULING = Ruling("", "", frozenset(), "structure", "")

# 进程内缓存：表只加载一次，matcher 与字节阈值随表一起建好。
_TABLE: Table | None = None
_OBJECT_MATCHERS: list[tuple[Rule, tuple[str, ...], tuple[re.Pattern[str], ...]]] = []
_EVENT_RULES: list[Rule] = []
_EVENT_RULE_PAIRS: frozenset[tuple[str, str]] | None = None
_BYTE_STEPS: tuple[int, ...] = ()
_DEFAULT_OBJECT: Ruling = NO_RULING

# 生命周期判据只看“读取类边 + 读操作”这一种事件形状；路径条件由 taxonomy 提供。
_STARTUP_LIB_EDGE = ("f2p", "read")

_OBJ_CACHE: dict[str, Ruling] = {}
_EVT_CACHE: dict[tuple[str, str, tuple[bool, ...]], Ruling] = {}


def _table() -> Table:
    """首次使用时加载判据表（不在模块导入时读配置）。"""
    global _TABLE, _OBJECT_MATCHERS, _EVENT_RULES, _EVENT_RULE_PAIRS, _BYTE_STEPS, _DEFAULT_OBJECT
    if _TABLE is not None:
        return _TABLE
    table = Table(cfg.load_rule_table("closure_rules.json"))
    _OBJECT_MATCHERS = [
        (rule,
         tuple(str(p) for p in rule.match.get("prefixes") or ()),
         tuple(re.compile(str(p)) for p in rule.match.get("regexes") or ()))
        for rule in table.of("object")
    ]
    _EVENT_RULES = table.of("event")
    pairs: set[tuple[str, str]] = set()
    all_have_pair = True
    for rule in _EVENT_RULES:
        rels = rule.match.get("rels")
        scs = rule.match.get("syscalls")
        if rels and scs:
            for r in rels:
                for sc in scs:
                    pairs.add((str(r), str(sc)))
        else:
            all_have_pair = False
            break
    _EVENT_RULE_PAIRS = frozenset(pairs) if all_have_pair else None
    # 表里出现过的字节阈值（升序）；缓存键把字节数折成「相对每个阈值是小于等于还是大于」。
    _BYTE_STEPS = tuple(sorted({int(rule.match["bytes_at_most"]) for rule in _EVENT_RULES
                                if rule.match.get("bytes_at_most") is not None}))
    default = dict(table.defaults.get("object") or {})
    _DEFAULT_OBJECT = Ruling("", str(default.get("label") or ""),
                             frozenset(str(e) for e in default.get("effects") or ()),
                             "structure", "")
    _TABLE = table
    return _TABLE


def load() -> Table:
    """加载判据表（进程内缓存一次）。"""
    return _table()


def object_ruling(key: str) -> Ruling:
    """文件顶点键的角色判定（按表顺序取第一个命中；命不中返回表里声明的默认值）。"""
    if _TABLE is None:
        _table()
    if not isinstance(key, str):
        key = str(key)
    cached = _OBJ_CACHE.get(key)
    if cached is not None:
        return cached
    result = _DEFAULT_OBJECT
    for rule, prefixes, regexes in _OBJECT_MATCHERS:
        if prefixes and key.startswith(prefixes):
            result = Ruling(rule.id, rule.label, frozenset(rule.effects), rule.basis, rule.why)
            break
        if any(pattern.match(key) for pattern in regexes):
            result = Ruling(rule.id, rule.label, frozenset(rule.effects), rule.basis, rule.why)
            break
    _OBJ_CACHE[key] = result
    return result


def event_ruling(rel: str, syscall: str, nbytes: object) -> Ruling:
    """事件判定：按表顺序取第一个命中。"""
    if _TABLE is None:
        _table()
    if _EVENT_RULE_PAIRS is not None and (rel, syscall) not in _EVENT_RULE_PAIRS:
        return NO_RULING
    if type(nbytes) is int:
        issued: int | None = nbytes
    elif nbytes is None:
        issued = None
    else:
        try:
            issued = int(nbytes)
        except (TypeError, ValueError):
            issued = None
    if len(_BYTE_STEPS) == 1:
        bkey: tuple[bool, ...] = (issued is not None and issued <= _BYTE_STEPS[0],)
    else:
        bkey = tuple(issued is not None and issued <= step for step in _BYTE_STEPS)
    rel_s = rel if isinstance(rel, str) else str(rel)
    sc_s = syscall if isinstance(syscall, str) else str(syscall)
    key = (rel_s, sc_s, bkey)
    cached = _EVT_CACHE.get(key)
    if cached is not None:
        return cached
    result = NO_RULING
    for rule in _EVENT_RULES:
        if rule.match.get("rels") and rel_s not in rule.match["rels"]:
            continue
        if rule.match.get("syscalls") and sc_s not in rule.match["syscalls"]:
            continue
        max_bytes = rule.match.get("bytes_at_most")
        if max_bytes is not None and (issued is None or issued > int(max_bytes)):
            continue
        result = Ruling(rule.id, rule.label, frozenset(rule.effects), rule.basis, rule.why)
        break
    _EVT_CACHE[key] = result
    return result


def is_startup_dependency(rel: str, syscall: str, other_path: str, starttime: int,
                          first_action: float, written_targets: set[str]) -> bool:
    """判定是否为进程在启动期（首次对外写/派生动作之前）读入且未被篡改的标准动态共享库。"""
    if (rel, syscall) != _STARTUP_LIB_EDGE:
        return False
    return (is_dynamic_library(other_path) and other_path not in written_targets
            and starttime < first_action)


# ==== 2. 因果闭包遍历引擎 ====

# 待考察清单的排序类别顺序：只决定同一轮里先处理谁，不影响收哪些边。
PENDING_ORDER = ("File", "Network", "Process")
# 同一轮里逐顶点取边的顺序：决定同一条边被两个顶点同时找到时，`via` 取哪一份。
EXPAND_ORDER = ("Process", "File", "Network")

_SEED_BIT = CHANNEL_BITS["seed"]


class Event:
    """一条图上的边（事件）。`pid` 是按归属规则拥有它的进程。

    用固定槽位的普通类而不是数据类：闭包在大日志上要建上百万个，构造开销直接落在总耗时里。
    规则命中与否不在这里预存：影响往回走的判定在取边时按边的形状现算并缓存（见 `include`）。
    """

    __slots__ = ("event_id", "rel", "syscall", "bytes", "bytes_known", "time_kind", "start", "end", "pid", "owner",
                 "other", "other_label", "other_process_id", "effect",
                 "action", "result", "has_start", "has_end",
                 "src_host", "dst_host", "src_kind", "dst_kind",
                 "dist", "via_kind", "via_key", "support")

    def __init__(self, event_id: int, rel: str, syscall: str, bytes: int, start: int, end: int,
                 pid: str, owner: str, other: str, other_label: str, other_process_id: str = "",
                 effect: str = "",
                 dist: int = 0, via_kind: str = "", via_key: str = "", support: int = 0,
                 action: str = "", result: int | None = None,
                 has_start: bool = True, has_end: bool = True,
                 src_host: str = "", dst_host: str = "",
                 src_kind: str | None = None, dst_kind: str | None = None,
                 bytes_known: bool = True, time_kind: str = "") -> None:
        self.event_id = event_id
        self.rel = rel
        self.syscall = syscall
        self.bytes = bytes
        self.bytes_known = bytes_known
        self.time_kind = time_kind
        self.start = start
        self.end = end
        self.pid = pid
        self.owner = owner
        self.other = other
        self.other_label = other_label
        self.other_process_id = other_process_id
        # 成败（图上 result 换算，与评分口径一致）：success / failure / 空 = 未观测
        self.effect = effect
        # 完整单事件属性（供阶段 6.5 内存时序剪枝与阶段 7 事件明细导出复用）
        self.action = action
        self.result = result
        self.has_start = has_start
        self.has_end = has_end
        self.src_host = src_host
        self.dst_host = dst_host
        self.src_kind = src_kind
        self.dst_kind = dst_kind
        # 结构上下文（只用于判定时的渲染与束的细分，不参与收边判定）：离终点事件最少几跳
        # （种子 = 0）、这条边是从哪个顶点被回推出来的（`via_kind` 为空 = 终点事件本身）、
        # 以及入闭包通道的位掩码（见 `domain.edge.CHANNEL_BITS`）。
        self.dist = dist
        self.via_kind = via_kind
        self.via_key = via_key
        self.support = support


class GraphSource(Protocol):
    """取边的来源：数据库直查，或顶点-时间索引快照（两者必须给出相同结果）。

    `seen` 是"已经收进闭包的边"的映射，键为 `(event_id, rel, syscall)`。给了它，来源可以把这类边
    直接跳掉、不再重造内部表示。它只影响快慢：给了要跳过、不给也不影响收哪些边。
    """

    database: str

    def expand_process(self, items: list[tuple[str, int, int]],
                       seen: Any | None = None) -> list[Event]:
        """进程顶点：开始时刻落在 (lo, hi] 的全部入射事件（`p2p` 两个方向都取：
        自己是子进程的那条、以及自己派生出去的那些子进程）。"""

    def expand_object(self, items: list[tuple[str, int, int]], kind: str,
                      seen: Any | None = None) -> list[Event]:
        """文件 / 网络顶点：只取写入侧（开始时刻落在 (lo, hi]）——读不会把内容送回顶点。"""

    def reads_after(self, key: str, kind: str, lo: int, hi: int) -> list[Event]:
        """某个文件 / 网络顶点在 (lo, hi] 里被读走的事件（前向补链用）。"""

    def parent_of_process(self, key: str) -> str | None:
        """按进程节点上记录的 ppid 找父进程（同容器、出生不晚于子进程，取最近的一个）。"""

    def birth_of_process(self, key: str) -> int:
        """进程键里的出生时刻（纳秒）；解析失败返回 0。"""

    def process_info(self, process_id: str) -> dict[str, Any]:
        """进程静态属性（pid / 显示名 / 可执行路径 / 命令行）。"""

    def network_protocols(self) -> dict[str, str]:
        """网络端点标识 -> 传输层协议。"""

    def close(self) -> None:
        """释放句柄（索引来源为空实现）。"""

    def stats(self) -> dict[str, Any]:
        """来源侧的计数（查询次数、扫到的记录数、非交付通道跳过的顶点展开次数等）。

        `nondelivery_not_expanded` 计的是**被跳过的非交付通道顶点展开次数**，不是被跳过的边数。
        """


@dataclass
class _Pending:
    threshold: int
    key: str
    dist: int = 0                  # 这个顶点离终点事件的最少跳数（只用于上下文渲染）


@dataclass
class _Stats:
    rounds: int = 0
    process_expands: int = 0
    object_expands: int = 0
    reexpands: int = 0
    rows_fetched: int = 0          # 进判定的行数（已被收过、在来源侧跳掉的不算；那是来源的 skipped）
    events_included: int = 0
    empty_reads: int = 0
    frontier_peak: int = 0         # 单轮待考察顶点的峰值（内存诊断）

    def as_dict(self) -> dict[str, Any]:
        return {"rounds": self.rounds, "process_expands": self.process_expands,
                "object_expands": self.object_expands, "reexpands": self.reexpands,
                "rows_fetched": self.rows_fetched, "events_included": self.events_included,
                "empty_reads": self.empty_reads,
                "frontier_peak": self.frontier_peak}


def _expand_closure(
    source: GraphSource,
    seeds: list[Event],
    *,
    poi_t0: int,
    included: dict[tuple[int, str, str], Event],
    processed: dict[str, dict[str, int]],
    stats: _Stats,
    log: Callable[[str], None] | None = None,
) -> None:
    """在给定 (included, processed, stats) 状态上执行或增量续跑反向因果闭包。"""
    # 待考察清单按顶点类型分开存：三类的处理顺序由 PENDING_ORDER 固定，结果与顺序无关；
    # 只有同跳数时 via 取哪一份受 EXPAND_ORDER 影响。
    pending: dict[str, dict[str, _Pending]] = {kind: {} for kind in PENDING_ORDER}
    if _TABLE is None:
        _table()

    def push(kind: str, key: str, threshold: int, dist: int = 0) -> None:
        """把一个顶点按门限放进待考察清单（门限不高于已展开过的就跳过）。

        `dist` 是这个顶点离终点事件的最少跳数：同一个顶点被多次推进时取最小的那个。
        """
        if not key or (kind == "Network" and network_state(key) == "unknown"):
            return
        if kind == "Process" and threshold < poi_t0:
            threshold = poi_t0
        done = processed[kind]
        prev_done = done.get(key)
        if prev_done is not None and prev_done >= threshold:
            return                     # 这个顶点已经按不早于本门限展开过：连清单都不必进
        bucket = pending[kind]
        cur = bucket.get(key)
        if cur is None:
            bucket[key] = _Pending(threshold=threshold, key=key, dist=dist)
            return
        if dist < cur.dist:
            cur.dist = dist
        if threshold > cur.threshold:
            cur.threshold = threshold

    def include(ev: Event, *, from_dist: int = -1,
                via_kind: str = "", via_key: str = "") -> bool:
        """收一条事件。"""
        dist = 0 if from_dist < 0 else from_dist + 1
        mask = _SEED_BIT if from_dist < 0 else CHANNEL_BITS.get(via_kind, 0)
        edge_key = (ev.event_id, ev.rel, ev.syscall)
        prev = included.get(edge_key)
        if prev is not None:
            # 同一条边可能从多个顶点被找到：留跳数最少的那一份（跳数相同则保留先到的）
            if dist < prev.dist:
                prev.dist = dist
                prev.via_kind, prev.via_key = via_kind, via_key
            prev.support |= mask
            return False
        # 判据在这里第一次生效：命中 no_expand 的读事件（当前只有零字节读）边照收，但不展开对象
        nbytes = ev.bytes if ev.bytes_known or ev.time_kind != "point" else None
        no_expand = "no_expand" in event_ruling(ev.rel, ev.syscall, nbytes).effects
        ev.dist = dist
        ev.via_kind, ev.via_key = via_kind, via_key
        ev.support = mask
        included[edge_key] = ev
        stats.events_included += 1
        if no_expand:
            stats.empty_reads += 1
            push("Process", ev.pid, ev.start, dist)      # 进程状态这条通道照走
            return True

        rel = ev.rel
        if rel == "p2f" or rel == "p2n":
            push("Process", ev.pid, ev.start, dist)
        elif rel == "f2p" or rel == "n2p":
            push("Process", ev.pid, ev.start, dist)
            # 写入者的时间界取读取的结束时刻：流式读写允许边写边读
            push(ev.other_label, ev.other, ev.end, dist)
        elif rel == "p2p":
            # 派生事件：父进程那一侧往回走；同一主体派生出去的其它子进程也算上游（有意识的超集口径）
            push("Process", ev.other_process_id, ev.start, dist)
            push("Process", ev.pid, ev.start, dist)
        return True

    # --- 种子：终点事件（或增量补链种子）本身 + 它两端顶点的门限 ---
    for seed in seeds:
        include(seed)

    expand_process = source.expand_process
    expand_object = source.expand_object
    parent_of_process = source.parent_of_process
    birth_of_process = source.birth_of_process

    while pending["File"] or pending["Network"] or pending["Process"]:
        items: list[tuple[int, int, str, str, int]] = []
        for rank, kind in enumerate(PENDING_ORDER):
            bucket = pending[kind]
            if not bucket:
                continue
            items.extend((item.threshold, rank, kind, item.key, item.dist)
                         for item in bucket.values())
            bucket.clear()
        items.sort(key=lambda it: (-it[0], it[1], it[2]))
        if len(items) > stats.frontier_peak:
            stats.frontier_peak = len(items)

        by_kind: dict[str, list[tuple[str, int, int, int]]] = {
            kind: [] for kind in EXPAND_ORDER}
        for threshold, _rank, kind, key, dist in items:
            done = processed[kind]
            prev = done.get(key)
            if prev is not None and threshold <= prev:
                continue
            lo = prev if prev is not None else -1
            if prev is not None:
                stats.reexpands += 1
            done[key] = threshold
            if kind == "Process":
                parent_key = parent_of_process(key)
                if parent_key:
                    push("Process", parent_key, birth_of_process(key), dist + 1)
            by_kind[kind].append((key, lo, threshold, dist))

        if by_kind["Process"]:
            stats.process_expands += len(by_kind["Process"])
        stats.object_expands += len(by_kind["File"]) + len(by_kind["Network"])
        for kind in EXPAND_ORDER:
            for key, lo, hi, dist in by_kind[kind]:
                if kind == "Process":
                    found_events = expand_process([(key, lo, hi)], seen=included)
                else:
                    found_events = expand_object([(key, lo, hi)], kind, seen=included)
                stats.rows_fetched += len(found_events)
                for ev in found_events:
                    include(ev, from_dist=dist, via_kind=kind, via_key=key)
        stats.rounds += 1
        if log:
            log(f"[closure] 第 {stats.rounds} 轮：已收 {stats.events_included} 条事件 / "
                f"展开 {stats.process_expands} 进程 + {stats.object_expands} 文件或端点 / "
                f"待考察 {sum(len(bucket) for bucket in pending.values())} / "
                f"取回 {stats.rows_fetched} 行")


def run_closure(source: GraphSource, seeds: list[Event], *, poi_t0: int = 0,
                log: Callable[[str], None] | None = None,
                with_events: bool = True,
                with_rows: bool = True) -> dict[str, Any]:
    """算反向闭包。返回 `{"rows": [...], "stats": {...}}`，`with_events=True`（默认）时另有 `"events"`。

    `with_rows=False` 允许上层直接消费轻量 `Event` 列表，避免构造百万级中间字典。
    """
    included: dict[tuple[int, str, str], Event] = {}
    processed: dict[str, dict[str, int]] = {kind: {} for kind in PENDING_ORDER}
    stats = _Stats()
    _expand_closure(
        source, seeds, poi_t0=poi_t0,
        included=included, processed=processed, stats=stats, log=log,
    )
    events = sorted(included.values(), key=lambda e: (e.start, e.event_id))
    out: dict[str, Any] = {"stats": stats.as_dict()}
    if with_rows:
        out["rows"] = _to_rows(events)
    if with_events:
        out["events"] = events
    return out


def _to_rows(events: list[Event]) -> list[dict[str, Any]]:
    """把事件转成折叠能直接吃的边行（每行带归属进程的标识 `process_id`）。

    `events` 必须已经按（开始时刻, 事件编号）排好序——闭包引擎排过一次，这里不再排第二遍。

    **不写"另一端的进程标识"**：那个字段只有闭包引擎自己往回走父进程时要用（`Event` 上仍然有），
    折叠、上下文、报告都不读它，所以不进边行。**例外**：判定层的命令表要靠派生边的
    "另一端进程标识"往上找父进程的命令行（非派生边为空串），因此带出来；
    它不参与收边、分组与折叠。

    边行里多带 `dist` / `via_kind` / `via_key` / `support` 四样（结构上下文）：它们是**边上图事实的
    派生值**（这条边离终点最少几跳、展开时是从哪个顶点看到它的、从哪一类顶点被收进闭包的），
    判定时用于渲染给模型看、并作为束的细分键；不参与任何收边判定，也不进报告。
    """
    rows: list[dict[str, Any]] = []
    for ev in events:
        rows.append({
            "rel": ev.rel, "owner": ev.owner, "other": ev.other, "other_label": ev.other_label,
            "event_id": ev.event_id,
            "starttime": ev.start, "endtime": ev.end, "syscall": ev.syscall, "bytes": ev.bytes,
            "bytes_known": ev.bytes_known, "time_kind": ev.time_kind,
            "effect": ev.effect,
            "action": ev.action, "result": ev.result,
            "has_start": ev.has_start, "has_end": ev.has_end,
            "src_host": ev.src_host, "dst_host": ev.dst_host,
            "src_kind": ev.src_kind, "dst_kind": ev.dst_kind,
            "dist": ev.dist, "via_kind": ev.via_kind, "via_key": ev.via_key,
            "support": ev.support,
            "other_process_id": ev.other_process_id,
            "process_id": ev.pid,
        })
    return rows


def find_forward_seeds(source: GraphSource, rows: Any,
                       closed_processes: set[str], poi_t0: int) -> list[Event]:
    """受限前向补链：闭包内写入的常规数据载体文件在写入后被闭包外进程读取（支持 Event 与 dict 两种输入）。"""
    written_files: dict[str, int] = {}
    for r in rows:
        if isinstance(r, Event):
            if r.rel == "p2f" and r.other_label == "File" and r.bytes > 0:
                path = r.other
                if not is_forward_carrier(path):
                    continue
                start = r.start
                prev_t = written_files.get(path)
                if prev_t is None or start < prev_t:
                    written_files[path] = start
        elif (str(r.get("rel") or "") == "p2f"
                and str(r.get("other_label") or "") == "File"
                and int(r.get("bytes") or 0) > 0):
            path = str(r.get("other") or "")
            if not is_forward_carrier(path):
                continue
            start = int(r.get("starttime") or 0)
            if path not in written_files or start < written_files[path]:
                written_files[path] = start

    forward_seeds: list[Event] = []
    fast_probe = getattr(source, "last_process_sensitive_start", None)
    last_sensitive_cache: dict[str, int | None] = {}
    fallback_cache: dict[tuple[str, int], bool] = {}

    for path, t0 in written_files.items():
        reads = source.reads_after(path, "File", t0, poi_t0)
        external = [evt for evt in reads if str(evt.pid) not in closed_processes]
        if not external:
            continue
        if fast_probe is not None:
            for evt in external:
                pid = str(evt.pid)
                if pid not in last_sensitive_cache:
                    last_sensitive_cache[pid] = fast_probe(pid, poi_t0)
                last_t = last_sensitive_cache[pid]
                if last_t is not None and last_t > evt.start:
                    forward_seeds.append(evt)
        else:
            for evt in external:
                cache_key = (str(evt.pid), int(evt.start))
                has_sensitive = fallback_cache.get(cache_key)
                if has_sensitive is None:
                    evts_p = source.expand_process([(evt.pid, evt.start, poi_t0)])
                    has_sensitive = any(
                        e.rel in PRODUCER_RELS or is_derivation(e.rel)
                        for e in evts_p
                    )
                    fallback_cache[cache_key] = has_sensitive
                if has_sensitive:
                    forward_seeds.append(evt)
    return forward_seeds


def run_causal_closure(source: GraphSource, seeds: list[Event], *, poi_t0: int = 0,
                       forward_chain: bool = True,
                       log: Callable[[str], None] | None = None,
                       with_events: bool = False,
                       with_rows: bool = True) -> dict[str, Any]:
    """计算因果闭包：反向闭包 +（可选）受限前向补链（复用已展开状态增量续跑，避免全图二次重扫）。"""
    included: dict[tuple[int, str, str], Event] = {}
    processed: dict[str, dict[str, int]] = {kind: {} for kind in PENDING_ORDER}
    stats = _Stats()

    _expand_closure(
        source, seeds, poi_t0=poi_t0,
        included=included, processed=processed, stats=stats, log=log,
    )
    closed_processes = {ev.pid for ev in included.values() if ev.pid}
    forward_seeds: list[Event] = []
    all_seeds = list(seeds)

    if forward_chain:
        forward_seeds = find_forward_seeds(source, included.values(), closed_processes, poi_t0)
        if forward_seeds:
            if log:
                log(f"[causal_closure] 前向补链：常规磁盘文件发现 {len(forward_seeds)} 条外部读取种子，增量续跑闭包")
            all_seeds = all_seeds + forward_seeds
            _expand_closure(
                source, forward_seeds, poi_t0=poi_t0,
                included=included, processed=processed, stats=stats, log=log,
            )
            closed_processes = {ev.pid for ev in included.values() if ev.pid}

    events = sorted(included.values(), key=lambda e: (e.start, e.event_id))
    out: dict[str, Any] = {
        "stats": stats.as_dict(),
        "closed_processes": closed_processes,
        "seeds": all_seeds,
        "forward_seeds": forward_seeds,
    }
    if with_rows:
        out["rows"] = _to_rows(events)
    if with_events:
        out["events"] = events
    return out
