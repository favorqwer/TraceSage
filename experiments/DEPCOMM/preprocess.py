"""Component 2: Dependency Graph Pre-processing.

Paper reference: Section IV-B (Dependency Graph Pre-processing).
1. Edge Merge: merge parallel edges of the same operation type (rel, syscall)
   between the same ordered node pair (u, v) into a single edge.
2. Filtering Read-only File Nodes: remove File nodes that have no incoming
   edges (never written/created/modified in the dependency graph), except
   any File node that is directly part of the POI event.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Set, Tuple

from .graph_builder import DependencyGraph, EdgeRec, NodeInfo


@dataclass
class PreprocessStats:
    raw_nodes: int
    raw_edges: int
    after_merge_edges: int
    removed_readonly_files: int
    final_nodes: int
    final_edges: int


def preprocess_dependency_graph(
    graph: DependencyGraph,
    *,
    filter_readonly_files: bool = True,
) -> Tuple[DependencyGraph, PreprocessStats]:
    """Run DEPCOMM Section IV-B pre-processing on a DependencyGraph."""
    raw_nodes = len(graph.nodes)
    raw_edges = len(graph.edges)

    # 1. Edge Merge: merge parallel edges of the same (src, dst, rel, syscall)
    merged_map: Dict[Tuple[int, int, str, str], EdgeRec] = {}
    for idx, e in enumerate(graph.edges):
        key = (e.src, e.dst, e.rel, e.syscall)
        existing = merged_map.get(key)
        if existing is None:
            merged_map[key] = EdgeRec(
                src=e.src,
                dst=e.dst,
                rel=e.rel,
                syscall=e.syscall,
                st=e.st,
                et=e.et,
                count=e.count,
                is_poi=e.is_poi or (idx in graph.poi_edge_indices),
                event_ids=list(e.event_ids),
            )
        else:
            if e.st < existing.st:
                existing.st = e.st
            if e.et > existing.et:
                existing.et = e.et
            existing.count += e.count
            existing.event_ids.extend(e.event_ids)
            if e.is_poi or (idx in graph.poi_edge_indices):
                existing.is_poi = True

    merged_edges = list(merged_map.values())
    after_merge_edges = len(merged_edges)

    # 2. Filtering Read-only File nodes (File nodes with in-degree == 0)
    removed_readonly: Set[int] = set()
    if filter_readonly_files:
        in_degree: Dict[int, int] = {}
        for e in merged_edges:
            in_degree[e.dst] = in_degree.get(e.dst, 0) + 1
        for vid, info in graph.nodes.items():
            if info.kind == "File" and in_degree.get(vid, 0) == 0 and vid not in graph.poi_vids:
                removed_readonly.add(vid)

    kept_edges: List[EdgeRec] = []
    poi_edge_indices: Set[int] = set()
    active_vids: Set[int] = set(graph.poi_vids)
    for e in merged_edges:
        if e.src in removed_readonly or e.dst in removed_readonly:
            continue
        if e.is_poi:
            poi_edge_indices.add(len(kept_edges))
        kept_edges.append(e)
        active_vids.add(e.src)
        active_vids.add(e.dst)

    # Keep all non-removed Process nodes (paper: "retains the processes to preserve semantics")
    for vid, info in graph.nodes.items():
        if info.kind == "Process":
            active_vids.add(vid)

    kept_nodes: Dict[int, NodeInfo] = {
        vid: NodeInfo(
            vid=info.vid,
            kind=info.kind,
            key=info.key,
            content=info.content,
            pid=info.pid,
            ppid=info.ppid,
            parent_vid=info.parent_vid if info.parent_vid in active_vids else None,
        )
        for vid, info in graph.nodes.items()
        if vid in active_vids and vid not in removed_readonly
    }

    stats = PreprocessStats(
        raw_nodes=raw_nodes,
        raw_edges=raw_edges,
        after_merge_edges=after_merge_edges,
        removed_readonly_files=len(removed_readonly),
        final_nodes=len(kept_nodes),
        final_edges=len(kept_edges),
    )

    out_graph = DependencyGraph(
        scenario=graph.scenario,
        nodes=kept_nodes,
        edges=kept_edges,
        poi_edge_indices=poi_edge_indices,
        poi_vids=set(graph.poi_vids),
        raw_event_count=graph.raw_event_count,
        poi_spec=dict(graph.poi_spec),
    )
    return out_graph, stats
