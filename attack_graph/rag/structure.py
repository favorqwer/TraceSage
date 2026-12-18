"""规则证据的结构检索通道（第二路）。

与 `graph_retrieve.retrieve_rules`（第一路：单边键匹配）并列：

- 第一路：拿束里每条边的 (系统调用, 源角色, 目标角色) 去匹配 Motif 的**某一个 hop**，
  命中即入候选，按 对齐类型 → 训练折查准率 → 攻击命中数 排序。
- 第二路：从束内的原始事件出发，在同一候选图上检索有方向、有时间顺序的真实连接，
  按 全链走通 → 走通跳数 → 链长 → 训练折查准率 排序。

本模块产出结构匹配规则及对应的原始事件证据。
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from operator import attrgetter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from closure.traversal import Event
from domain.edge import content_triple_of, edge_key, instance_edge_key, labels_of, owner_is_source

# 角色串首字母即顶点类型；规则库的角色档位（single/multi、usr/sys）跨场景不迁移，
# 实测束级全等匹配只有 3.4% 可用，顶点类型级有 62.4%，故按顶点类型比较。
LABEL_OF_ROLE = {"P": "Process", "F": "File", "N": "Network"}


def _syscalls_of(hop: Dict[str, Any]) -> set[str]:
    return {s for s in str(hop.get("syscall") or "").split("+") if s}


_Vertex = tuple[str, str, str]
_Signature = tuple[str, str, str]


@dataclass(frozen=True, slots=True)
class StructureEvent:
    event: Event
    source: _Vertex
    target: _Vertex

    @property
    def signature(self) -> _Signature:
        return self.source[0], self.event.syscall, self.target[0]

    @property
    def start(self) -> int:
        return self.event.start

    @property
    def end(self) -> int:
        return self.event.end

    def evidence(self, hop: int) -> dict[str, Any]:
        return {"hop": hop, "event_id": self.event.event_id, "rel": self.event.rel,
                "action": self.event.action, "syscall": self.event.syscall,
                "source": self.source, "target": self.target,
                "start_ns": self.start if self.event.has_start else None,
                "end_ns": self.end if self.event.has_end else None, "result": self.event.result,
                "time_kind": self.event.time_kind, "effect": self.event.effect,
                "bytes": self.event.bytes if self.event.bytes_known else None}


def _signatures(hop: dict[str, Any]) -> list[_Signature]:
    source_kind = LABEL_OF_ROLE.get(str(hop.get("src_role"))[:1], "?")
    target_kind = LABEL_OF_ROLE.get(str(hop.get("dst_role"))[:1], "?")
    return [(source_kind, sc, target_kind) for sc in sorted(_syscalls_of(hop))]


class StructureGraph:
    """Event adjacency from the current filtered candidate set, indexed by physical endpoints."""

    def __init__(self, events: Iterable[Event], candidates: Iterable[dict[str, Any]]) -> None:
        by_key = {edge_key(record): (set(record.get("event_ids") or ()), set(record.get("rels") or ()))
                  for record in candidates}
        by_instance = len(next(iter(by_key), ())) == 5
        self.members: dict[tuple, list[StructureEvent]] = defaultdict(list)
        self.outgoing: dict[tuple[_Vertex, _Signature], list[StructureEvent]] = defaultdict(list)
        self.incoming: dict[tuple[_Vertex, _Signature], list[StructureEvent]] = defaultdict(list)
        for event in events:
            if event.effect == "failure" or (event.result is not None and event.result < 0):
                continue
            content = content_triple_of(event.rel, event.syscall, event.owner, event.other)[:3]
            if not by_instance and content not in by_key:
                continue
            src_kind, dst_kind = labels_of(event.rel)
            other_key = event.other_process_id if event.other_label == "Process" else event.other
            src_key, dst_key = (event.pid, other_key) if owner_is_source(event.rel) else (other_key, event.pid)
            if not (src_key and dst_key and event.src_host and event.dst_host):
                continue
            key = (instance_edge_key(content, (src_kind, src_key), (dst_kind, dst_key),
                                     event.src_host, event.dst_host) if by_instance else content)
            ids, rels = by_key.get(key, ((), ()))
            if event.event_id not in ids or event.rel not in rels:
                continue
            edge = StructureEvent(event, (src_kind, event.src_host, src_key),
                                  (dst_kind, event.dst_host, dst_key))
            self.members[key].append(edge)
            if event.has_start:
                self.outgoing[edge.source, edge.signature].append(edge)
            if event.has_end:
                self.incoming[edge.target, edge.signature].append(edge)
        for bucket in self.outgoing.values():
            bucket.sort(key=attrgetter("start"))
        for bucket in self.incoming.values():
            bucket.sort(key=attrgetter("end"))

    def match(self, hops: Sequence[dict[str, Any]], anchors: dict[_Signature, list[StructureEvent]],
              ) -> list[dict[str, Any]]:
        if len(hops) not in (1, 2):
            return []
        first = _signatures(hops[0])
        starts = [event for sig in first for event in anchors.get(sig, ())]
        if len(hops) == 1:
            return [starts[0].evidence(0)] if starts else []
        second = _signatures(hops[1])
        ends = [event for sig in second for event in anchors.get(sig, ())]
        for head in starts:
            if not head.event.has_end:
                continue
            for sig in second:
                bucket = self.outgoing.get((head.target, sig), ())
                pos = bisect_right(bucket, head.end, key=attrgetter("start"))
                for i in range(pos, len(bucket)):
                    if bucket[i].event.event_id != head.event.event_id:
                        return [head.evidence(0), bucket[i].evidence(1)]
        for tail in ends:
            if not tail.event.has_start:
                continue
            for sig in first:
                bucket = self.incoming.get((tail.source, sig), ())
                pos = bisect_left(bucket, tail.start, key=attrgetter("end"))
                for i in range(pos - 1, -1, -1):
                    if bucket[i].event.event_id != tail.event.event_id:
                        return [bucket[i].evidence(0), tail.evidence(1)]
        if starts:
            return [starts[0].evidence(0)]
        return [ends[0].evidence(1)] if ends else []


class StructureIndex:
    """某一折全部 Motif 及其 hop 序列的内存索引（一次查询，进程内缓存）。"""

    def __init__(self, retriever: Any, graph: StructureGraph) -> None:
        self.retriever = retriever
        self.graph = graph
        self._items: Optional[List[Dict[str, Any]]] = None

    def items(self) -> List[Dict[str, Any]]:
        if self._items is None:
            self._items = self.retriever.all_motifs()
        return self._items

    def rank(self, members: Sequence[tuple], limit: int, *, exclude: Iterable[str] = (),
             ) -> List[Dict[str, Any]]:
        """按结构走通排序，返回与 `_rule_lines` 兼容的记录（entry_source=structure）。"""
        scored: List[Tuple[Tuple, Dict[str, Any]]] = []
        anchors = defaultdict(list)
        for member in members:
            for event in self.graph.members.get(member, ()):
                anchors[event.signature].append(event)
        excluded = set(exclude)
        for it in self.items():
            hops = it.get("hops") or []
            motif = it.get("motif") or {}
            if str(motif.get("motif_id") or "") in excluded:
                continue
            evidence = self.graph.match(hops, anchors)
            walked, total = len(evidence), len(hops)
            if not walked:
                continue
            prec = motif.get("precision")
            key = (-int(walked == total), -int(walked), -int(total),
                   -(float(prec) if prec is not None else -1.0),
                   str(motif.get("motif_id") or ""))
            scored.append((key, {
                "g": {"motif": motif, "hops": hops, "alignment": 0,
                      "entry_source": "structure"},
                "exact": 0,
                "partial": 0,
                "entry_source": "structure",
                "structure": int(walked),
                "hops_total": int(total),
                "event_evidence": evidence,
                "members": set(),
            }))
        scored.sort(key=lambda pair: pair[0])
        return [rec for _, rec in scored[:limit]]


def merge_rounds(primary: List[Dict[str, Any]], secondary: List[Dict[str, Any]],
                 keep_primary: int, keep_secondary: int) -> List[Dict[str, Any]]:
    """前 `keep_primary` 条主路记录 + 其后不与主路重复的 `keep_secondary` 条副路记录。"""
    out = list(primary[:keep_primary])
    seen = {str((r.get("g", {}).get("motif") or {}).get("motif_id") or "") for r in out}
    for rec in secondary:
        if len(out) >= keep_primary + keep_secondary:
            break
        mid = str((rec.get("g", {}).get("motif") or {}).get("motif_id") or "")
        if not mid or mid in seen:
            continue
        seen.add(mid)
        out.append(rec)
    return out
