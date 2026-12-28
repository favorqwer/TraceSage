"""只读核对候选边所对应的进程实例、网络会话和管道时序。"""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from ipaddress import ip_address

from causal.evidence import Key, Row, before, index_events, observed
from causal.session_evidence import SessionEvidence, is_accept, has_payload, viable, identity
from causal.traversal import Event
from models import ObservedRelations, network_state, semantic_object_family


def _endpoint(value: str) -> tuple[str, int] | None:
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal():
        return None
    try:
        addr = ip_address(host.strip("[]"))
        return str(getattr(addr, "ipv4_mapped", None) or addr), int(port)
    except ValueError:
        return None


class _Collector:
    def __init__(self, events: list[Event], records: dict[Key, Row], anchors: set[Key]) -> None:
        self.result = ObservedRelations()
        self.records = records
        self.anchors = anchors
        indexed = index_events(records, events)
        self.keys = {identity(ev): k for k, group in indexed.items() for ev in group.values()}
        self.remote: set[tuple[str, str]] = set()

    def _note(self, ev: Event, text: str, review: bool = False) -> None:
        key = self.keys.get(identity(ev))
        if key is not None:
            self.result.notes.setdefault(key, set()).add(text)
            if review:
                self.result.connected.add(key)

    def exchange(self, accept: Event, rows: list[Event], transfer: tuple[Event, Event]) -> None:
        self.result.exchanges += 1
        for ev in (accept, *transfer):
            self._note(ev, "同一连接接入→派生处理进程→该进程有载荷收发")
        for ev in (accept, *rows):
            key = self.keys.get(identity(ev))
            if key is not None:
                self.result.partners.setdefault(key, set()).add((accept.src_host, accept.other))

    def process(self, seq: list[Event]) -> None:
        local = {}
        destructive = False
        for ev in sorted(seq, key=lambda e: (e.start, e.event_id)):
            if ev.syscall in {"bind", "listen"}:
                ep = _endpoint(ev.other)
                if ep:
                    local[ep, ev.syscall] = ev
            elif is_accept(ev):
                ep = _endpoint(ev.other.partition("->")[2])
                bind, listen = local.get((ep, "bind")), local.get((ep, "listen"))
                if bind and listen and before(bind, listen) and before(listen, ev):
                    for step in (bind, listen, ev):
                        self._note(step, "同进程同本地地址按序绑定→监听→接入", True)
            if ev.rel == "p2f" and ev.syscall in {"unlink", "rmdir", "truncate", "ftruncate"}:
                if self.keys.get(identity(ev)) in self.anchors:
                    destructive = True
            if has_payload(ev) and network_state(ev.other) == "external":
                self.remote.add((ev.src_host, ev.pid))
        if destructive:
            for ev in seq:
                if has_payload(ev):
                    self._note(ev, "此进程实例另有告警指定的破坏操作", True)

    def pipe(self, seq: list[Event], by_pid: dict[tuple[str, str], list[Event]]) -> None:
        readers = sorted((e for e in seq if e.rel == "f2p" and e.action == "read"), key=lambda e: e.start)
        times = [r.start for r in readers]
        # 相同写进程、读者程序和外联状态只需用最后一次合格写入检查更早的执行与读取。
        latest = {}
        for w in seq:
            if w.rel != "p2f" or w.action != "write":
                continue
            i = bisect_left(times, w.end)
            if i == len(readers):
                continue
            r = readers[i]
            if w.pid == r.pid or not before(w, r):
                continue
            self._note(w, f"同管道后续读取者 {r.owner!r}")
            self._note(r, f"同管道先前写入者 {w.owner!r}")
            group = w.pid, r.owner, (r.src_host, r.pid) in self.remote
            if group not in latest or latest[group].start < w.start:
                latest[group] = w
        for (pid, owner, remote), w in latest.items():
            proc = by_pid[w.src_host, pid]
            text = f"执行后写管道，后由 {owner!r} 读取" + ("，读者另有外网通信" if remote else "")
            for exe in proc:
                if exe.rel != "p2p" or exe.action != "exec" or not before(exe, w):
                    continue
                self._note(exe, text, remote)
                for read in proc:
                    if (read.rel != "f2p" or read.action != "read" or not read.bytes_known or read.bytes <= 0
                            or not before(exe, read) or not before(read, w)):
                        continue
                    key = self.keys.get(identity(read))
                    if key is not None:
                        sensitive = semantic_object_family(self.records[key]) in {"F:auth", "F:persist"}
                        self._note(read, text, remote and sensitive)


def collect_relations(events: list[Event], records: dict[Key, Row], anchors: set[Key]) -> ObservedRelations:
    """按主机隔离关系。核实会话收发不要求已判攻击，也不能作为自动补全的证据。"""
    collector = _Collector(events, records, anchors)
    by_pid = defaultdict(list)
    pipes = defaultdict(list)
    accepts = []
    for ev in events:
        if not viable(ev):
            continue
        by_pid[ev.src_host, ev.pid].append(ev)
        if is_accept(ev):
            accepts.append(ev)
        if ev.other.startswith("pipe:") and ev.bytes_known and ev.bytes > 0:
            pipes[ev.src_host, ev.other].append(ev)
    SessionEvidence(events, accepts, set(), observed, on_exchange=collector.exchange)
    for seq in by_pid.values():
        collector.process(seq)
    for seq in pipes.values():
        collector.pipe(seq, by_pid)
    return collector.result
