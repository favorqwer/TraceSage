"""监听进程交接连接的事实核查。原图不含文件描述符继承记录，因此只报告会话关联。"""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable

from causal.traversal import Event
from models import network_state

Key = tuple[str, str]
Proof = tuple[str, list[Event]]
ExchangeObserver = Callable[[Event, list[Event], tuple[Event, Event]], None]


def viable(w: Event) -> bool:
    return (bool(w.src_host and w.pid) and w.src_host == w.dst_host and w.has_start
            and (w.has_end or w.time_kind == "point") and w.end >= w.start
            and w.effect != "failure" and (w.result is None or w.result >= 0))


def is_accept(w: Event) -> bool:
    return w.rel == "n2p" and w.syscall in {"accept", "accept4"} and w.action == "accept"


def has_payload(w: Event) -> bool:
    return (w.bytes_known and w.bytes > 0 and viable(w) and (
        (w.rel == "n2p" and w.action in {"recv", "read"})
        or (w.rel == "p2n" and w.action in {"send", "write"})
    ))


def _first_exchange(events: list[Event]) -> tuple[Event, Event] | None:
    """在一次会话的同一实例上核对实际接收和其后实际发送。"""
    first: dict[str, Event] = {}
    for w in events:
        if w.rel == "n2p":
            if w.pid not in first or w.end < first[w.pid].end:
                first[w.pid] = w
        elif w.pid in first:
            read = first[w.pid]
            if read.end <= w.start and read.start < w.start and read.event_id != w.event_id:
                return read, w
    return None


class SessionEvidence:
    """同一主机、同一完整连接对象，按每次接入切分。候选核实不能扩张到其他监听实例。"""

    def __init__(self, raw: list[Event], admitted: Iterable[Event], independent: set[tuple],
                 observed: Callable[[Event], bool], *, on_exchange: ExchangeObserver | None = None):
        self.start: dict[Key, list[Event]] = defaultdict(list)
        self.birth: dict[Key, list[Event]] = defaultdict(list)
        self.replaced: dict[Key, list[Event]] = defaultdict(list)
        self.evidence: dict[tuple, Proof] = {}
        sessions = [e for e in admitted if is_accept(e)]
        self.eligible = {identity(e) for e in sessions}
        accepted = {(e.src_host, e.other) for e in sessions}
        if not accepted:
            return
        io: dict[Key, list[Event]] = defaultdict(list)
        self.exits: dict[Key, int] = {}
        unique: dict[tuple, Event | None] = {}
        for w in raw:
            if not (w.rel == "p2p" or (w.rel in {"p2n", "n2p"} and (w.src_host, w.other) in accepted)):
                continue
            ref = w.src_host, w.event_id, w.rel
            if ref in unique:
                unique[ref] = None
            else:
                unique[ref] = w
        for w in unique.values():
            if w is None:
                continue
            if w.rel in {"n2p", "p2n"}:
                # 连接对象被复用时，即使下一个接入失败，也不能越过它寻找本次读写。
                if is_accept(w) or w.syscall == "connect":
                    self.start[w.src_host, w.other].append(w)
                elif has_payload(w):
                    io[w.src_host, w.other].append(w)
            elif w.rel == "p2p" and w.other_process_id:
                if w.action in {"clone", "exec"}:
                    self.birth[w.src_host, w.pid].append(w)
                    if w.action == "exec":
                        self.replaced[w.src_host, w.other_process_id].append(w)
                elif w.action == "exit" and w.has_start:
                    key = w.src_host, w.other_process_id
                    self.exits[key] = min(w.start, self.exits.get(key, w.start))
        self._collect(io, independent, observed, on_exchange)

    def _path(self, accept: Event, w: Event, observed: Callable[[Event], bool]) -> list[Event] | None:
        """由实际的进程实例逆向核对创建者，拒绝不唯一的父边、实例复用、跨主机和时间倒序。"""
        pid, limit = w.pid, w.start
        chain: list[Event] = []
        seen = set()
        while pid != accept.pid:
            k = accept.src_host, pid
            if not pid or k in seen or len(self.birth[k]) != 1:
                return None
            seen.add(k)
            edge = self.birth[k][0]
            if (not viable(edge) or not observed(edge) or edge.src_host != accept.src_host
                    or not edge.other_process_id or edge.pid == edge.other_process_id
                    or edge.end > limit or edge.start >= limit or edge.start < accept.end
                    or self.exits.get(k, limit + 1) <= limit):
                return None
            if any(x.start < limit and x.event_id != edge.event_id for x in self.replaced[k]):
                return None
            if edge.action == "exec" and len(self.replaced[edge.src_host, edge.other_process_id]) != 1:
                return None
            chain.append(edge)
            pid, limit = edge.other_process_id, edge.start
        if not chain or chain[-1].action != "clone":
            return None
        if self.exits.get((accept.src_host, accept.pid), limit + 1) <= limit:
            return None
        return chain[::-1]

    def _collect(
        self, io: dict[Key, list[Event]], independent: set[tuple],
        observed: Callable[[Event], bool], on_exchange: ExchangeObserver | None,
    ) -> None:
        sessions = []
        direct = {}
        for key, starts in self.start.items():
            if network_state(key[1]) != "external":
                continue
            starts.sort(key=lambda w: w.start)
            times = [s.start for s in starts]
            buckets: dict[int, list[Event]] = defaultdict(list)
            for w in sorted(io[key], key=lambda x: (x.start, x.event_id)):
                i = bisect_right(times, w.start) - 1
                if i < 0 or starts[i].end > w.start or (i + 1 < len(starts) and w.end >= times[i + 1]):
                    continue
                buckets[i].append(w)
            for i, rows in buckets.items():
                a = starts[i]
                if not is_accept(a) or not viable(a) or (i and starts[i - 1].start == a.start):
                    continue
                first = {q.pid: q for q in reversed(rows)}
                paths = {pid: self._path(a, w, observed) for pid, w in first.items()}
                if any(not path for path in paths.values()):
                    continue
                if any(self.exits.get((a.src_host, w.pid), w.end + 1) <= w.end or any(
                    q.start < w.end for q in self.replaced[a.src_host, w.pid]
                ) for w in rows):
                    continue
                if len({path[0].pid for path in paths.values() if path}) != 1:
                    continue
                transfer = _first_exchange(rows)
                if not transfer:
                    continue
                if on_exchange is not None:
                    on_exchange(a, rows, transfer)
                listener = a.src_host, a.pid, a.other.partition("->")[2]
                witness = next((w for w in rows if identity(w) in independent), None)
                if witness:
                    direct[listener] = (a, *paths[witness.pid], witness)
                sessions.append((a, paths, rows, transfer, witness))
        for a, paths, rows, transfer, witness in sessions:
            anchor = direct.get((a.src_host, a.pid, a.other.partition("->")[2]))
            if not anchor or (identity(a) not in self.eligible and not witness):
                continue
            self._record(a, paths, rows, transfer, anchor, witness is not None)

    def _record(self, a: Event, paths: dict[str, list[Event]], rows: list[Event],
                transfer: tuple[Event, Event], anchor: tuple[Event, ...], local: bool) -> None:
        kind = "direct_session" if local else "listener_context"
        left, right = transfer
        chain = [a, *paths[left.pid], left, right, *anchor]
        for ev in [a, *(w for path in paths.values() for w in path)]:
            refs = {identity(w): w for w in chain if w.event_id != ev.event_id}
            if not local:
                # 同监听实例仅为背景关联。禁止把另一条会话的读写当成本次交接的事实依据。
                if a.other == anchor[0].other and a.start == anchor[0].start:
                    continue
            if ev is not a:
                stream = next(w for w in rows if ev in paths[w.pid])
                for q in [*paths[stream.pid], stream]:
                    if q.event_id != ev.event_id:
                        refs[identity(q)] = q
            self.evidence[identity(ev)] = kind, list(refs.values())


def identity(ev: Event) -> tuple:
    return (ev.src_host, ev.event_id, ev.rel, ev.action, ev.pid, ev.other_process_id or ev.other)

