"""Component 1: Dependency Graph Generation from single-file TSG2 graphs.

Paper reference: Section IV-A (Dependency Graph Generation).
Given a POI event specification from `attack_graph/config/scenarios.json`,
performs backward causal traversal directly on `output/parser-v2/<scenario>.tsg`
using `parser.tsg_format.TSGReader` (zero Neo4j dependency):
  e1(u, v) -> e2(v, w) is causally valid iff e1.start_ns <= e2.end_ns.
"""
from __future__ import annotations

import json
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from parser.tsg_format import (  # noqa: E402
    FLAG_END_OVERFLOW,
    FLAG_HAS_END,
    FLAG_HAS_START,
    FLAG_IS_OUT,
    KIND_BY_CODE,
    REL_BY_CODE,
    TSGReader,
    tsg_dir,
)

SCENARIOS_PATH = REPO_ROOT / "attack_graph" / "config" / "scenarios.json"


@dataclass
class NodeInfo:
    vid: int
    kind: str  # "Process" | "File" | "Network"
    key: str
    content: str  # exe_path for Process, path for File, endpoint for Network
    pid: int = 0
    ppid: int = 0
    parent_vid: Optional[int] = None


@dataclass
class EdgeRec:
    src: int
    dst: int
    rel: str
    syscall: str
    st: int
    et: int
    count: int = 1
    is_poi: bool = False
    event_ids: List[int] = field(default_factory=list)


@dataclass
class DependencyGraph:
    scenario: str
    nodes: Dict[int, NodeInfo]
    edges: List[EdgeRec]
    poi_edge_indices: Set[int]
    poi_vids: Set[int]
    raw_event_count: int
    poi_spec: Dict[str, Any]


def load_scenario_poi(scenario: str, scenarios_path: Path = SCENARIOS_PATH) -> Dict[str, Any]:
    data = json.loads(scenarios_path.read_text(encoding="utf-8"))
    scenarios = data.get("scenarios") or {}
    if scenario not in scenarios:
        raise KeyError(f"Unknown scenario: {scenario}")
    return dict(scenarios[scenario]["poi"])


def list_scenarios(scenarios_path: Path = SCENARIOS_PATH) -> List[str]:
    data = json.loads(scenarios_path.read_text(encoding="utf-8"))
    return list((data.get("scenarios") or {}).keys())


def _normalize_kind(kind: str) -> str:
    k = str(kind or "").strip().lower()
    if k == "file":
        return "File"
    if k == "network":
        return "Network"
    if k == "process":
        return "Process"
    return str(kind)


def _decode_times(reader: TSGReader, start_ns: int, dur_ns: int, extra_off: int, flags: int) -> Tuple[int, int]:
    st = int(start_ns) if (flags & FLAG_HAS_START) else 0
    if flags & FLAG_HAS_END:
        if (flags & FLAG_END_OVERFLOW) and extra_off > 0:
            ex = reader.read_edge_extras(extra_off)
            et = int(ex.get("end_ns", st))
        else:
            et = st + int(dur_ns)
    else:
        et = st
    return st, et


def _build_node_info(reader: TSGReader, vid: int) -> NodeInfo:
    vp = reader.vertex_props(vid)
    _, _, _, _, kc, _, _, pid, ppid = reader._vdir_entry(vid)
    kind = KIND_BY_CODE[kc]
    key = str(vp.get("key") or "")
    content = str(vp.get("content") or vp.get("exe_path") or vp.get("path") or key)
    return NodeInfo(vid=vid, kind=kind, key=key, content=content, pid=int(pid), ppid=int(ppid))


def extract_backward_dependency_graph(
    scenario: str,
    tsg_path: Optional[Path] = None,
    poi_spec: Optional[Dict[str, Any]] = None,
    *,
    follow_deleted_file_history: bool = False,
) -> DependencyGraph:
    """Extract backward causal dependency graph from POI events in `.tsg`.

    Directly follows DEPCOMM Section IV-A:
    Starting from POI event(s) e(u -> v), iteratively include incoming edges
    e1(w -> x) with e1.st <= max_et[x], propagating max_et[w] = max(max_et[w], e1.et).
    """
    path = Path(tsg_path) if tsg_path is not None else (tsg_dir(REPO_ROOT) / f"{scenario}.tsg")
    if not path.is_file():
        raise FileNotFoundError(f"TSG file not found: {path}")
    poi = dict(poi_spec) if poi_spec is not None else load_scenario_poi(scenario)

    target_kind = _normalize_kind(poi["kind"])
    target_key = str(poi.get("file_id") or poi.get("network_id") or poi.get("key") or "")
    target_rel = str(poi["rel"]).lower()
    target_syscall = str(poi["syscall"])
    target_event_id = poi.get("event_id")

    with TSGReader(path) as reader:
        target_vid = reader.find_vertex_id(target_kind, target_key)
        if target_vid is None:
            raise RuntimeError(f"POI vertex not found in TSG ({scenario}): {target_kind} {target_key}")

        # Locate POI event instances on target_vid
        # For File/Network: p2f/p2n are in outgoing=False block; f2p/n2p are in outgoing=True block.
        want_out = target_rel in ("f2p", "n2p")
        syscalls = reader._syscalls
        poi_events: List[Tuple[int, int, str, str, int, int, int]] = []  # (src, dst, rel, sc, st, et, eid)
        max_i64 = (1 << 62) - 1

        for rec in reader.iter_block_raw(target_vid, -1, max_i64, outgoing=want_out):
            peer_vid, eid, start_ns, _res, dur_ns, extra_off, sid, _aid, rel_code, flags = rec
            rel = REL_BY_CODE[rel_code]
            if rel != target_rel or (target_event_id is not None and eid != target_event_id):
                continue
            sc = syscalls[sid] if sid < len(syscalls) else ""
            if sc != target_syscall:
                continue
            st, et = _decode_times(reader, start_ns, dur_ns, extra_off, flags)
            if flags & FLAG_IS_OUT:
                src_vid, dst_vid = target_vid, peer_vid
            else:
                src_vid, dst_vid = peer_vid, target_vid
            poi_events.append((src_vid, dst_vid, rel, sc, st, et, int(eid)))

        if not poi_events:
            raise RuntimeError(f"No POI edges matched in TSG ({scenario}): {poi}")

        # Backward causal traversal from POI events
        # Track latest valid end time reaching POI for each vertex
        max_et: Dict[int, int] = {}
        queue: deque[int] = deque()
        in_queue: Set[int] = set()

        # Deduplicate raw events by (eid, rel, src, dst, sid) while keeping exact event count
        seen_raw: Set[Tuple[int, int, int, int, int]] = set()
        edges: List[EdgeRec] = []
        poi_edge_indices: Set[int] = set()
        poi_vids: Set[int] = set()

        for src_vid, dst_vid, rel, sc, st, et, eid in poi_events:
            poi_vids.add(src_vid)
            poi_vids.add(dst_vid)
            sig = (eid, src_vid, dst_vid, hash(rel), hash(sc))
            if sig not in seen_raw:
                seen_raw.add(sig)
                poi_edge_indices.add(len(edges))
                edges.append(EdgeRec(
                    src=src_vid, dst=dst_vid, rel=rel, syscall=sc,
                    st=st, et=et, count=1, is_poi=True, event_ids=[eid],
                ))
            prev = max_et.get(src_vid, -1)
            if et > prev:
                max_et[src_vid] = et
                if src_vid not in in_queue:
                    queue.append(src_vid)
                    in_queue.add(src_vid)
            if follow_deleted_file_history and rel == "p2f" and sc in {"unlink", "unlinkat"}:
                cutoff = st - 1
                if cutoff > max_et.get(dst_vid, -1):
                    max_et[dst_vid] = cutoff
                    if dst_vid not in in_queue:
                        queue.append(dst_vid)
                        in_queue.add(dst_vid)

        # Also track last scanned upper bound per vertex so we only scan newly unlocked time ranges
        scanned_hi: Dict[int, int] = {}

        while queue:
            vid = queue.popleft()
            in_queue.discard(vid)
            hi = max_et[vid]
            prev_hi = scanned_hi.get(vid, -1)
            if hi <= prev_hi:
                continue
            scanned_hi[vid] = hi

            # For Process, outgoing=False holds all edges (filter to incoming: not FLAG_IS_OUT).
            # For File/Network, outgoing=False holds incoming edges (p2f / p2n).
            for rec in reader.iter_block_raw(vid, prev_hi, hi, outgoing=False):
                peer_vid, eid, start_ns, _res, dur_ns, extra_off, sid, _aid, rel_code, flags = rec
                if flags & FLAG_IS_OUT:
                    continue
                src_vid, dst_vid = peer_vid, vid
                st, et = _decode_times(reader, start_ns, dur_ns, extra_off, flags)
                if st > hi:
                    continue
                rel = REL_BY_CODE[rel_code]
                sc = syscalls[sid] if sid < len(syscalls) else ""
                sig = (int(eid), src_vid, dst_vid, rel_code, sid)
                if sig not in seen_raw:
                    seen_raw.add(sig)
                    edges.append(EdgeRec(
                        src=src_vid, dst=dst_vid, rel=rel, syscall=sc,
                        st=st, et=et, count=1, is_poi=False, event_ids=[int(eid)],
                    ))
                prev_src = max_et.get(src_vid, -1)
                if et > prev_src:
                    max_et[src_vid] = et
                    if src_vid not in in_queue:
                        queue.append(src_vid)
                        in_queue.add(src_vid)

        # Collect all touched vertices and resolve parent process links
        vids: Set[int] = set(poi_vids)
        for e in edges:
            vids.add(e.src)
            vids.add(e.dst)

        nodes: Dict[int, NodeInfo] = {v: _build_node_info(reader, v) for v in vids}

        # Resolve parent_vid using p2p edges first, falling back to TSGReader.parent_of_process
        for e in edges:
            if e.rel == "p2p" and e.src != e.dst:
                if e.dst in nodes and nodes[e.dst].parent_vid is None:
                    nodes[e.dst].parent_vid = e.src

        for vid, info in nodes.items():
            if info.kind == "Process" and info.parent_vid is None and info.ppid > 0:
                pkey = reader.parent_of_process(info.key)
                if pkey:
                    pvid = reader.find_vertex_id("Process", pkey)
                    if pvid is not None and pvid in nodes and pvid != vid:
                        info.parent_vid = pvid

        return DependencyGraph(
            scenario=scenario,
            nodes=nodes,
            edges=edges,
            poi_edge_indices=poi_edge_indices,
            poi_vids=poi_vids,
            raw_event_count=len(edges),
            poi_spec=poi,
        )
