"""逐事件核查补全提议。只有独立确认的事件能作为依据，补全结果不互相证明。"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from causal.builder import event_to_raw_dict, fold
from causal.traversal import Event
from causal.session_evidence import SessionEvidence, identity
from models import content_triple_of, edge_key, network_state

Row = dict[str, Any]
Key = tuple[Any, ...]


def _matches(ev: Event, row: Row) -> bool:
    if ev.rel not in row.get("rels", ()) or not ev.pid or not ev.src_host or ev.src_host != ev.dst_host:
        return False
    if content_triple_of(ev.rel, ev.syscall, ev.owner, ev.other)[:3] != edge_key(row)[:3]:
        return False
    raw = event_to_raw_dict(ev)
    for side in ("src", "dst"):
        kind, key = raw[side + "_kind"], raw[side + "_key"]
        if not key or [kind, key] not in row.get(side + "_identities", []):
            return False
    return True


def _observed(ev: Event) -> bool:
    if not ev.has_start or ev.end < ev.start:
        return False
    if ev.effect == "failure" or (ev.result is not None and ev.result < 0):
        return False
    # 进程退出是观察到的生命周期终点，无返回值。派生由图中实际子实例核实。
    if ev.rel == "p2p" and ev.action == "exit":
        return bool(ev.other_process_id)
    if not ev.has_end and ev.time_kind != "point":
        return False
    if ev.rel == "p2p" and ev.action == "clone":
        return bool(ev.other_process_id and ev.pid != ev.other_process_id)
    if ev.rel in {"p2n", "n2p"} and network_state(ev.other) != "external":
        return False
    if ev.action in {"send", "recv", "read", "write"}:
        return ev.bytes_known and ev.bytes > 0
    return ev.effect == "success" or ev.result is not None


def _before(left: Event, right: Event) -> bool:
    return (left.event_id != right.event_id and left.src_host == right.src_host
            and left.end <= right.start and left.start < right.start)


class _Support:
    def __init__(self) -> None:
        self.process: dict[Key, list[Event]] = defaultdict(list)
        self.object: dict[Key, list[Event]] = defaultdict(list)
        self.birth: dict[Key, list[Event]] = defaultdict(list)
        self.output: dict[Key, list[Event]] = defaultdict(list)
        self.input: dict[Key, list[Event]] = defaultdict(list)
        self.execs: dict[Key, list[Event]] = defaultdict(list)

    def observe(self, ev: Event, *, proposal: bool = False) -> None:
        # 非排除事件只用于核实派生及实际输出，不能单独证明与告警相关。
        if ev.rel == "p2p" and ev.action == "clone":
            self.birth[ev.src_host, ev.pid].append(ev)
        if ev.rel == "p2p" and ev.action == "exec":
            self.execs[ev.src_host, ev.other_process_id].append(ev)
        if not proposal and ev.rel in {"p2f", "p2n"} and ev.action in {"write", "send"}:
            self.output[ev.src_host, ev.pid].append(ev)

    def _execution_chain(self, ev: Event) -> list[Event]:
        # 另需已确认的父进程和执行后的独立活动，普通读写仍按原有时间顺序核查。
        if ev.rel != "p2p" or ev.action not in {"clone", "exec"} or not ev.other_process_id:
            return []
        child = ev.pid if ev.action == "clone" else ev.other_process_id
        births, execs = self.birth[ev.src_host, child], self.execs[ev.src_host, child]
        if len(births) != 1 or len(execs) != 1 or not _permit_spawn(births[0], execs[0]):
            return []
        birth, execution = births[0], execs[0]
        prior = next((w for w in self.process[ev.src_host, birth.other_process_id]
                      if w.rel == "p2p" and w.action == "exec" and w.pid == birth.other_process_id
                      and _before(w, birth)), None)
        output = next((w for w in self.output[ev.src_host, execution.pid] if _before(execution, w)), None)
        if not output:
            output = next((w for w in self.input[ev.src_host, execution.pid] if _before(execution, w)), None)
        if not prior or not output or len({w.event_id for w in (prior, birth, execution, output)}) != 4:
            return []
        return [prior, execution if ev is birth else birth, output]

    def add(self, ev: Event) -> None:
        if ev.rel in {"f2p", "n2p"} and ev.action in {"read", "recv"}:
            self.input[ev.src_host, ev.pid].append(ev)
        self.process[ev.src_host, ev.pid].append(ev)
        if ev.rel == "p2p":
            self.process[ev.src_host, ev.other_process_id].append(ev)
        else:
            self.object[ev.src_host, ev.other_label, ev.other].append(ev)

    def witness(self, ev: Event) -> tuple[str, list[Event]] | None:
        proc = self.process[ev.src_host, ev.pid]
        obj = self.object[ev.src_host, ev.other_label, ev.other]
        if ev.rel == "p2p":
            # 同一子进程实例在派生后已独立命中。单凭父进程或程序名不能证明子进程。
            if ev.action == "exec" and ev.owner == ev.other:
                # 同镜像重执行沿用进程名。常规初始化读和普通输出均不能单独证明继承。
                if chain := self._execution_chain(ev):
                    return "confirmed_parent_clone_exec_activity", chain
                return None
            later = next((w for w in proc if _before(ev, w) and (
                w.rel != "p2p" or w.other_process_id == ev.pid
            )), None)
            if ev.other_process_id and later:
                return "child_activity", [later]
            if chain := self._execution_chain(ev):
                return "confirmed_parent_clone_exec_activity", chain
        elif ev.rel in {"n2p", "p2n"}:
            # 同一主机、进程实例和完整连接。仅承认连接建立及其后有载荷的传输。
            for w in obj:
                if ev.pid != w.pid:
                    continue
                for first, second in ((ev, w), (w, ev)):
                    if (first.syscall in {"accept", "accept4", "connect"} and _before(first, second)
                            and second.action in {"send", "recv", "write", "read"}):
                        return "connection_io", [w]
        elif ev.rel == "f2p":
            for w in obj:
                if w.rel == "p2f" and w.action == "write" and _before(w, ev):
                    if ev.other.startswith("pipe:") and w.pid == ev.pid:
                        continue
                    if ev.action in {"read", "exec", "mmap", "mmap_exec"}:
                        return "read_after_write", [w]
        elif ev.rel == "p2f":
            pipe = ev.other.startswith("pipe:")
            before = next((w for w in proc if _before(w, ev)), None)
            for w in obj:
                if w.rel != "f2p" or w.action not in {"read", "exec", "mmap", "mmap_exec"} or not _before(ev, w):
                    continue
                if pipe and ev.action == "write" and w.pid != ev.pid and w.action == "read":
                    return "pipe_transfer", [w]
                if not pipe and before and ev.action in {"write", "create", "chmod"}:
                    return "file_consumption", [before, w]
        return None


def _ref(ev: Event) -> Row:
    return {"event_id": ev.event_id, "rel": ev.rel, "action": ev.action, "syscall": ev.syscall,
            "host": ev.src_host, "process_id": ev.pid, "other": ev.other_process_id or ev.other,
            "start_ns": ev.start, "end_ns": ev.end, "effect": ev.effect, "result": ev.result,
            "bytes": ev.bytes if ev.bytes_known else None}


def _index(confirmed: dict[Key, Row], events: list[Event]) -> dict[Key, dict[tuple, Event]]:
    """同一操作可投影为不同图关系。同主机、同号、同类型仍有多个实例时拒绝消歧。"""
    refs: dict[int, list[Key]] = defaultdict(list)
    for key, row in confirmed.items():
        for eid in set(row.get("event_ids") or ()):
            refs[eid].append(key)
    result: dict[Key, dict[tuple, Event]] = defaultdict(dict)
    ambiguous = set()
    hosts: dict[tuple, str] = {}
    for ev in events:
        for key in refs.get(ev.event_id, ()):
            if not _matches(ev, confirmed[key]):
                continue
            ref = (ev.src_host, ev.event_id, ev.rel)
            group = key, ev.event_id
            if hosts.setdefault(group, ev.src_host) != ev.src_host or ref in result[key]:
                ambiguous.add(group)
            result[key][ref] = ev
    for key in {key for key, _ in ambiguous}:
        result[key] = {ref: w for ref, w in result[key].items() if (key, w.event_id) not in ambiguous}
    return result


def _permit_spawn(birth: Event, execution: Event) -> bool:
    """仅在图中明确的父子关系上允许父进程尚未返回。"""
    return (birth.rel == execution.rel == "p2p" and birth.action == "clone" and execution.action == "exec"
            and _observed(birth) and _observed(execution) and bool(birth.other_process_id)
            and birth.src_host == execution.src_host and birth.event_id != execution.event_id
            and birth.pid == execution.other_process_id and birth.pid != birth.other_process_id
            and birth.pid != execution.pid and birth.start < execution.start)


def _proposed_sessions(index: dict, proposals: dict, confirmed: dict, events: list[Event],
                       denied: set[Key]) -> SessionEvidence:
    eligible = (w for key in confirmed if key not in denied for w in index[key].values())
    independent = {identity(w) for key in confirmed if key not in proposals for w in index[key].values()
                   if w.rel in {"p2n", "n2p"} and _observed(w) and key not in denied}
    return SessionEvidence(events, eligible, independent, _observed)


def certify_healing(
    confirmed: dict[Key, Row], events: list[Event], excluded: list[Row], pending: list[Row] | None = None,
) -> list[Row]:
    """只保留有直接证据的补全成员，重新聚合时间、字节数、进程实例和实体身份。"""
    proposals = {k: e for k, e in confirmed.items() if e.get("decision_source") == "s5_causal_heal"}
    if not proposals:
        return []
    observations = {edge_key(e): e for e in pending or ()}
    index = _index({**observations, **confirmed}, events)
    support = _Support()
    for key in confirmed:
        if key in proposals:
            for ev in index[key].values():
                if _observed(ev):
                    support.observe(ev, proposal=True)
            continue
        for ev in index[key].values():
            if _observed(ev):
                support.add(ev)
                support.observe(ev)
    prior = {edge_key(e): e for e in excluded}
    for key in observations:
        if key in confirmed or key in prior:
            continue
        for ev in index[key].values():
            if _observed(ev):
                support.observe(ev)
    blocked_stages = {"s4_fanout_skip", "rule_v2_benign"}
    denied = {k for k, e in {**observations, **prior}.items() if e.get("prune_stage") in blocked_stages}
    sessions = _proposed_sessions(index, proposals, confirmed, events, denied)
    rejected = []
    for key, row in proposals.items():
        previous = prior.get(key, observations.get(key, row))
        blocked = key in denied or previous.get("prune_stage") in blocked_stages
        keep, proof = [], []
        for ev in index[key].values():
            match = support.witness(ev) if not blocked and _observed(ev) else None
            if not blocked and ev.rel in {"p2p", "n2p"}:
                match = sessions.evidence.get(identity(ev)) or match
            if match:
                kind, witnesses = match
                keep.append(ev)
                evidence = {"kind": kind, "event": _ref(ev), "support": [_ref(w) for w in witnesses]}
                if kind in {"listener_context", "direct_session"}:
                    evidence["scope"] = "listener_context" if kind == "listener_context" else "direct_session"
                    evidence["descriptor_inheritance_observed"] = False
                proof.append(evidence)
        removed = sorted(set(row.get("event_ids") or ()) - {ev.event_id for ev in keep})
        old = row.get("healing_audit", {})
        audit = {
            "previous_verdict": old.get("previous_verdict", previous.get("verdict", "")),
            "previous_stage": old.get("previous_stage", previous.get("prune_stage", "")),
            "previous_reason": old.get("previous_reason", previous.get("reason", "")),
            "rejected_event_ids": sorted(set(removed).union(old.get("rejected_event_ids", []))),
            "evidence": proof,
        }
        if not keep:
            del confirmed[key]
            rejected.append({**previous, "origin": "excluded", "prune_stage": "s5_unverified",
                             "decision_source": "s5_unverified", "healing_audit": audit,
                             "reason": "补全未通过独立事件、进程实例与先后顺序核查"})
            continue
        # 输出保留各关系自己的原始记录，实例数与字节按同一操作只计一次。
        folded = fold(keep)
        if len(folded.edges) != 1 or folded.dropped_startup_reads:
            raise RuntimeError("补全事件重新聚合不一致")
        rec = {**row, **folded.edges[0].to_dict(), "healing_audit": audit}
        rec["process_id"] = rec["member_processes"][0]
        rec["event_ids"] = list(dict.fromkeys(rec["event_ids"]))
        rec["instances"] = len(rec["event_ids"])
        if len(keep) != rec["instances"]:
            rec["bytes"] = sum({w.event_id: max(0, w.bytes) for w in keep}.values())
        rec.pop("prune_stage", None)
        confirmed[key] = rec
    return rejected
