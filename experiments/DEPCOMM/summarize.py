"""Component 5: Community Summarization & InfoPath Prioritization.

Paper reference: Section IV-E (Community Summarization, Eq. 1-3).
For each compressed community:
1. Identify input nodes (targets of inter-community incoming edges + Network nodes
   with outgoing edges; fallback to master process if none) and output nodes
   (sources of inter-community outgoing edges + Network nodes with incoming edges + POI nodes).
2. Extract InfoPaths via DFS: longest simple causal path (e_k.st <= e_{k+1}.et,
   no duplicate vertices) for each (input, output) pair.
3. Prioritize InfoPaths with 4 equal-weight features:
   - f_poi  : 1 if path contains a POI edge else 0
   - f_iot  : 0.5 * (delta(v_0) + delta(v_last)), delta(v)=1 iff Process
   - f_uni  : mean(1 / |Comm(e_i)|) over file events e_i in path
   - f_span : (e_last.et - e_first.st) / (c.et - c.st), clamped to [0, 1]
   Score = 0.25 * (f_poi + f_iot + f_uni + f_span).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from .community import Community, InterCommunityDep
from .compress import CompressedCommunity
from .graph_builder import DependencyGraph, EdgeRec


@dataclass
class InfoPath:
    cid: int
    nodes: List[int]
    edge_indices: List[int]  # indices into CompressedCommunity.edges
    score: float
    f_poi: float
    f_iot: float
    f_uni: float
    f_span: float


@dataclass
class CommunitySummary:
    cid: int
    master_vid: int
    start_ns: int
    end_ns: int
    input_vids: Set[int]
    output_vids: Set[int]
    infopaths: List[InfoPath] = field(default_factory=list)


def _file_event_key(e: EdgeRec, graph: DependencyGraph) -> Tuple[str, str, str]:
    return (graph.nodes[e.src].content, e.syscall, graph.nodes[e.dst].content)


def _longest_causal_simple_path(
    start: int,
    target: int,
    out_adj: Dict[int, List[Tuple[int, int, EdgeRec]]],
    *,
    max_depth: int = 24,
    max_steps: int = 4000,
) -> Tuple[List[int], List[int]]:
    """DFS for a longest simple causal path from start to target (e1.st <= e2.et)."""
    if start == target:
        return [], []

    best_nodes: List[int] = []
    best_edges: List[int] = []
    steps = 0

    # Iterative/recursive DFS with backtracking and step budget
    visited: Set[int] = {start}
    cur_nodes: List[int] = [start]
    cur_edges: List[int] = []

    def dfs(u: int, prev_st: int) -> None:
        nonlocal best_nodes, best_edges, steps
        if steps >= max_steps:
            return
        steps += 1
        if len(cur_edges) >= max_depth:
            return

        for nxt, eidx, e in out_adj.get(u, ()):
            if prev_st >= 0 and prev_st > e.et:
                continue
            if nxt in visited:
                continue
            cur_nodes.append(nxt)
            cur_edges.append(eidx)
            if nxt == target:
                if len(cur_edges) > len(best_edges):
                    best_nodes = list(cur_nodes)
                    best_edges = list(cur_edges)
            else:
                visited.add(nxt)
                dfs(nxt, e.st)
                visited.discard(nxt)
            cur_edges.pop()
            cur_nodes.pop()
            if steps >= max_steps:
                return

    dfs(start, -1)
    return best_nodes, best_edges


def summarize_communities(
    communities: Dict[int, Community],
    compressed: Dict[int, CompressedCommunity],
    inter_deps: List[InterCommunityDep],
    graph: DependencyGraph,
    *,
    max_pairs_per_comm: int = 200,
) -> Dict[int, CommunitySummary]:
    """Generate summaries (master, time span, ranked InfoPaths) for all communities."""
    # Precompute |Comm(e_i)| for file events across all communities (for f_uni, Eq. 2)
    file_evt_comms: Dict[Tuple[str, str, str], Set[int]] = defaultdict(set)
    for cid, ccomp in compressed.items():
        for e in ccomp.edges:
            if e.rel in ("p2f", "f2p"):
                file_evt_comms[_file_event_key(e, graph)].add(cid)

    # Inter-community boundary nodes per community
    inter_in_vids: Dict[int, Set[int]] = defaultdict(set)
    inter_out_vids: Dict[int, Set[int]] = defaultdict(set)
    for dep in inter_deps:
        inter_out_vids[dep.src_comm].add(dep.src_vid)
        inter_in_vids[dep.dst_comm].add(dep.dst_vid)

    summaries: Dict[int, CommunitySummary] = {}

    for cid, ccomp in compressed.items():
        # Map original vid -> compressed representative vid in this community
        orig_to_rep: Dict[int, int] = {}
        for rep_v, members in ccomp.node_groups.items():
            for m in members:
                orig_to_rep[m] = rep_v

        if ccomp.edges:
            c_st = min(e.st for e in ccomp.edges)
            c_et = max(e.et for e in ccomp.edges)
        else:
            c_st = 0
            c_et = 0

        # Build adjacency for DFS
        out_adj: Dict[int, List[Tuple[int, int, EdgeRec]]] = defaultdict(list)
        in_deg: Dict[int, int] = defaultdict(int)
        out_deg: Dict[int, int] = defaultdict(int)
        for eidx, e in enumerate(ccomp.edges):
            out_adj[e.src].append((e.dst, eidx, e))
            out_deg[e.src] += 1
            in_deg[e.dst] += 1

        # Sort outgoing neighbors deterministically (prefer POI edges and earlier timestamps)
        for u in out_adj:
            out_adj[u].sort(key=lambda item: (not item[2].is_poi, item[2].st, item[0]))

        # Identify input nodes (Section IV-E)
        inputs: Set[int] = set()
        for v in inter_in_vids.get(cid, ()):
            if v in orig_to_rep:
                inputs.add(orig_to_rep[v])
        for rep_v in ccomp.node_groups:
            if graph.nodes[rep_v].kind == "Network" and out_deg.get(rep_v, 0) > 0:
                inputs.add(rep_v)
        if not inputs:
            inputs.add(ccomp.master_vid)

        # Identify output nodes (Section IV-E)
        outputs: Set[int] = set()
        for v in inter_out_vids.get(cid, ()):
            if v in orig_to_rep:
                outputs.add(orig_to_rep[v])
        for rep_v in ccomp.node_groups:
            if graph.nodes[rep_v].kind == "Network" and in_deg.get(rep_v, 0) > 0:
                outputs.add(rep_v)
        for pv in graph.poi_vids:
            if pv in orig_to_rep:
                outputs.add(orig_to_rep[pv])
        if not outputs:
            # Fallback to sink nodes if community has no inter-community outgoing edges or network sinks
            sinks = {rep_v for rep_v in ccomp.node_groups if in_deg.get(rep_v, 0) > 0 and out_deg.get(rep_v, 0) == 0}
            outputs.update(sinks)

        # Extract InfoPaths for (input, output) pairs
        infopaths: List[InfoPath] = []
        pairs_checked = 0
        # Prioritize POI outputs and Process inputs/outputs first when capping dense communities
        sorted_inputs = sorted(
            inputs | {ccomp.master_vid},
            key=lambda v: (v != ccomp.master_vid, graph.nodes[v].kind != "Process", v),
        )
        sorted_outputs = sorted(
            outputs,
            key=lambda v: (v not in graph.poi_vids, graph.nodes[v].kind != "Process", v),
        )

        span_denom = float(c_et - c_st)
        for inp in sorted_inputs:
            if pairs_checked >= max_pairs_per_comm:
                break
            for outp in sorted_outputs:
                if pairs_checked >= max_pairs_per_comm:
                    break
                if inp == outp:
                    continue
                pairs_checked += 1
                p_nodes, p_eidxs = _longest_causal_simple_path(inp, outp, out_adj)
                if not p_eidxs:
                    continue

                p_edges = [ccomp.edges[i] for i in p_eidxs]
                # (a) f_poi
                f_poi = 1.0 if any(e.is_poi for e in p_edges) else 0.0
                # (b) f_iot (Eq. 1)
                d0 = 1.0 if graph.nodes[p_nodes[0]].kind == "Process" else 0.0
                dl = 1.0 if graph.nodes[p_nodes[-1]].kind == "Process" else 0.0
                f_iot = 0.5 * (d0 + dl)
                # (c) f_uni (Eq. 2)
                file_evts = [e for e in p_edges if e.rel in ("p2f", "f2p")]
                if file_evts:
                    f_uni = sum(
                        1.0 / max(1, len(file_evt_comms.get(_file_event_key(e, graph), (cid,))))
                        for e in file_evts
                    ) / len(file_evts)
                else:
                    f_uni = 0.0
                # (d) f_span (Eq. 3)
                if span_denom > 0:
                    raw_span = float(p_edges[-1].et - p_edges[0].st) / span_denom
                    f_span = max(0.0, min(1.0, raw_span))
                else:
                    f_span = 1.0

                score = 0.25 * (f_poi + f_iot + f_uni + f_span)
                infopaths.append(InfoPath(
                    cid=cid,
                    nodes=p_nodes,
                    edge_indices=p_eidxs,
                    score=score,
                    f_poi=f_poi,
                    f_iot=f_iot,
                    f_uni=f_uni,
                    f_span=f_span,
                ))

        infopaths.sort(key=lambda ip: (-ip.score, -len(ip.edge_indices), ip.nodes))
        summaries[cid] = CommunitySummary(
            cid=cid,
            master_vid=ccomp.master_vid,
            start_ns=c_st,
            end_ns=c_et,
            input_vids=inputs,
            output_vids=outputs,
            infopaths=infopaths,
        )

    return summaries
