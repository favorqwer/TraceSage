"""End-to-end DEPCOMM pipeline on `.tsg` provenance graphs.

Runs all 5 DEPCOMM components (Section IV-A through IV-E) and exports:
- Mode A (`poi_connected`, paper Section II-A & V-B InfoPath-aligned tracing):
  Starting from communities containing POI events, trace backward only to
  upstream communities whose Top-N InfoPath outputs align with the current
  attack community's Top-N InfoPath inputs (or master process).
- Mode B (`all_infopaths_top3`): union of Top-3 InfoPath edges across all
  communities (also records Top-1 / Top-2 edge counts per Paper Table IV).
"""
from __future__ import annotations

import json
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .community import CommunityDetectionResult, InterCommunityDep, detect_communities
from .compress import CompressedCommunity, compress_community
from .graph_builder import DependencyGraph, EdgeRec, extract_backward_dependency_graph
from .preprocess import PreprocessStats, preprocess_dependency_graph
from .summarize import CommunitySummary, summarize_communities


@dataclass
class DepcommConfig:
    walk_length: int = 200
    walks_per_process: int = 4
    dim: int = 20
    window: int = 20
    lambda_ratio: float = 0.8
    max_clusters: int = 30
    top_n_infopaths: int = 3
    seed: int = 42


def _edges_to_report_rows(
    edge_list: List[EdgeRec],
    graph: DependencyGraph,
) -> List[Dict[str, Any]]:
    """Convert EdgeRecs to deduplicated `(src, syscall, dst)` rows for `score_report_product.py`."""
    dedup: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for e in edge_list:
        src_c = graph.nodes[e.src].content
        dst_c = graph.nodes[e.dst].content
        sc = e.syscall
        if not src_c or not dst_c or not sc:
            continue
        k = (src_c, sc, dst_c)
        cur = dedup.get(k)
        if cur is None:
            dedup[k] = {
                "src": src_c,
                "syscall": sc,
                "dst": dst_c,
                "rel": e.rel,
                "start_ns": e.st,
                "end_ns": e.et,
                "count": e.count,
            }
        else:
            if e.st < cur["start_ns"]:
                cur["start_ns"] = e.st
            if e.et > cur["end_ns"]:
                cur["end_ns"] = e.et
            cur["count"] += e.count
    return list(dedup.values())


def _poi_infopath_aligned_communities(
    compressed: Dict[int, CompressedCommunity],
    summaries: Dict[int, CommunitySummary],
    inter_deps: List[InterCommunityDep],
    top_n: int = 3,
) -> Set[int]:
    """Paper Section II-A & V-B InfoPath-aligned backward community selection.

    Start from communities containing any POI edge. Include upstream community C_i
    feeding C_j only when C_i's Top-N InfoPath output node aligns with C_j's
    Top-N InfoPath input node (or C_j's master process), matching the Case Study
    D5 exclusion rule in Section V-B.
    """
    poi_comms: Set[int] = set()
    for cid, ccomp in compressed.items():
        if any(e.is_poi for e in ccomp.edges):
            poi_comms.add(cid)

    # Expand representative vids back to original vids per community
    top_inputs: Dict[int, Set[int]] = {}
    top_outputs: Dict[int, Set[int]] = {}
    for cid, ccomp in compressed.items():
        summ = summaries[cid]
        in_vids: Set[int] = set(ccomp.node_groups.get(ccomp.master_vid, {ccomp.master_vid}))
        out_vids: Set[int] = set()
        for ip in summ.infopaths[:top_n]:
            if ip.nodes:
                in_vids.update(ccomp.node_groups.get(ip.nodes[0], {ip.nodes[0]}))
                out_vids.update(ccomp.node_groups.get(ip.nodes[-1], {ip.nodes[-1]}))
        top_inputs[cid] = in_vids
        top_outputs[cid] = out_vids

    # Build InfoPath-aligned reverse adjacency between communities
    aligned_rev: Dict[int, Set[int]] = {}
    for dep in inter_deps:
        ci, cj = dep.src_comm, dep.dst_comm
        dst_in = top_inputs.get(cj, set())
        src_out = top_outputs.get(ci, set())
        if dep.dep_type == "node_replica":
            if dep.dst_vid in dst_in and dep.src_vid in src_out:
                aligned_rev.setdefault(cj, set()).add(ci)
        else:
            # Edge-based dependency u (in C_i) -> v (in C_j)
            if dep.dst_vid in dst_in and (dep.src_vid in src_out or not src_out):
                aligned_rev.setdefault(cj, set()).add(ci)

    visited: Set[int] = set(poi_comms)
    q: deque[int] = deque(sorted(poi_comms))
    while q:
        cur = q.popleft()
        for prev in aligned_rev.get(cur, ()):
            if prev not in visited:
                visited.add(prev)
                q.append(prev)
    return visited


def _collect_infopath_edges(
    summaries: Dict[int, CommunitySummary],
    compressed: Dict[int, CompressedCommunity],
    top_n: int,
    cids: Optional[Set[int]] = None,
) -> Tuple[List[EdgeRec], int]:
    """Collect underlying original EdgeRecs covered by Top-N InfoPaths."""
    out: List[EdgeRec] = []
    compressed_edge_count = 0
    for cid, summ in summaries.items():
        if cids is not None and cid not in cids:
            continue
        ccomp = compressed[cid]
        used_eidx: Set[int] = set()
        for ip in summ.infopaths[:top_n]:
            for eidx in ip.edge_indices:
                if eidx not in used_eidx:
                    used_eidx.add(eidx)
                    compressed_edge_count += 1
                    out.extend(ccomp.edge_originals[eidx])
    return out, compressed_edge_count


def run_depcomm_scenario(
    scenario: str,
    *,
    out_dir: Path,
    tsg_path: Optional[Path] = None,
    config: Optional[DepcommConfig] = None,
    poi_spec: Optional[Dict[str, Any]] = None,
    follow_deleted_file_history: bool = False,
) -> Dict[str, Any]:
    """Execute full 5-stage DEPCOMM pipeline on one scenario `.tsg` and save artifacts."""
    cfg = config or DepcommConfig()
    out_dir.mkdir(parents=True, exist_ok=True)
    timings: Dict[str, float] = {}

    # Stage 1: Dependency Graph Generation
    t0 = time.perf_counter()
    raw_graph = extract_backward_dependency_graph(
        scenario, tsg_path=tsg_path, poi_spec=poi_spec,
        follow_deleted_file_history=follow_deleted_file_history,
    )
    timings["dep_graph_construction_s"] = round(time.perf_counter() - t0, 4)

    # Stage 2: Pre-processing
    t0 = time.perf_counter()
    pre_graph, pre_stats = preprocess_dependency_graph(raw_graph, filter_readonly_files=True)
    timings["preprocess_s"] = round(time.perf_counter() - t0, 4)

    # Stage 3: Community Detection
    t0 = time.perf_counter()
    cd_res: CommunityDetectionResult = detect_communities(
        pre_graph,
        walk_length=cfg.walk_length,
        walks_per_process=cfg.walks_per_process,
        dim=cfg.dim,
        window=cfg.window,
        lambda_ratio=cfg.lambda_ratio,
        max_clusters=cfg.max_clusters,
        seed=cfg.seed,
    )
    timings["community_detection_s"] = round(time.perf_counter() - t0, 4)

    # Protect inter-community boundary nodes during intra-community compression
    boundary_by_comm: Dict[int, Set[int]] = {}
    for dep in cd_res.inter_deps:
        boundary_by_comm.setdefault(dep.src_comm, set()).add(dep.src_vid)
        boundary_by_comm.setdefault(dep.dst_comm, set()).add(dep.dst_vid)

    # Stage 4: Community Compression
    t0 = time.perf_counter()
    compressed: Dict[int, CompressedCommunity] = {}
    for cid, comm in cd_res.communities.items():
        compressed[cid] = compress_community(
            comm, pre_graph, protected_vids=boundary_by_comm.get(cid, set()),
        )
    timings["community_compression_s"] = round(time.perf_counter() - t0, 4)

    # Stage 5: Community Summarization & InfoPath Prioritization
    t0 = time.perf_counter()
    summaries = summarize_communities(cd_res.communities, compressed, cd_res.inter_deps, pre_graph)
    timings["community_summarization_s"] = round(time.perf_counter() - t0, 4)
    timings["total_s"] = round(sum(timings.values()), 4)

    # Mode A: POI InfoPath-aligned communities (Section II-A & V-B)
    poi_conn_cids = _poi_infopath_aligned_communities(
        compressed, summaries, cd_res.inter_deps, top_n=cfg.top_n_infopaths,
    )
    mode_a_edges: List[EdgeRec] = []
    for cid in sorted(poi_conn_cids):
        for orig_list in compressed[cid].edge_originals:
            mode_a_edges.extend(orig_list)
    for dep in cd_res.inter_deps:
        if dep.edge is not None and dep.src_comm in poi_conn_cids and dep.dst_comm in poi_conn_cids:
            mode_a_edges.append(dep.edge)
    for idx in pre_graph.poi_edge_indices:
        mode_a_edges.append(pre_graph.edges[idx])

    mode_a_rows = _edges_to_report_rows(mode_a_edges, pre_graph)

    # Mode B: All communities' Top-3 InfoPaths (plus Top-1 / Top-2 counts)
    ip_top1_edges, ip_top1_comp_cnt = _collect_infopath_edges(summaries, compressed, top_n=1)
    ip_top2_edges, ip_top2_comp_cnt = _collect_infopath_edges(summaries, compressed, top_n=2)
    ip_top3_edges, ip_top3_comp_cnt = _collect_infopath_edges(summaries, compressed, top_n=cfg.top_n_infopaths)
    mode_b_rows = _edges_to_report_rows(ip_top3_edges, pre_graph)
    mode_b_top1_rows = _edges_to_report_rows(ip_top1_edges, pre_graph)
    mode_b_top2_rows = _edges_to_report_rows(ip_top2_edges, pre_graph)

    n_comm = len(compressed)
    avg_comm_nodes = (
        sum(c.post_nodes for c in compressed.values()) / n_comm if n_comm else 0.0
    )
    avg_comm_edges = (
        sum(c.post_edges for c in compressed.values()) / n_comm if n_comm else 0.0
    )
    avg_node_comp = (
        sum(c.node_compression_rate for c in compressed.values()) / n_comm if n_comm else 0.0
    )
    avg_edge_comp = (
        sum(c.edge_compression_rate for c in compressed.values()) / n_comm if n_comm else 0.0
    )
    total_infopaths = sum(len(s.infopaths) for s in summaries.values())

    meta = {
        "scenario": scenario,
        "config": asdict(cfg),
        "timings": timings,
        "preprocess": asdict(pre_stats),
        "communities": {
            "count": n_comm,
            "poi_connected_count": len(poi_conn_cids),
            "fpc_score": round(cd_res.fpc_score, 6),
            "inter_dependencies": len(cd_res.inter_deps),
            "avg_post_nodes": round(avg_comm_nodes, 2),
            "avg_post_edges": round(avg_comm_edges, 2),
            "avg_node_compression_rate": round(avg_node_comp, 4),
            "avg_edge_compression_rate": round(avg_edge_comp, 4),
            "total_infopaths": total_infopaths,
            "infopath_top1_compressed_edges": ip_top1_comp_cnt,
            "infopath_top2_compressed_edges": ip_top2_comp_cnt,
            "infopath_top3_compressed_edges": ip_top3_comp_cnt,
            "infopath_top1_triples": len(mode_b_top1_rows),
            "infopath_top2_triples": len(mode_b_top2_rows),
            "infopath_top3_triples": len(mode_b_rows),
            "mode_a_poi_connected_triples": len(mode_a_rows),
        },
    }

    mode_a_dir = out_dir / "mode_a_poi_connected"
    mode_b_dir = out_dir / "mode_b_infopaths_top3"
    meta_dir = out_dir / "meta"
    mode_a_dir.mkdir(parents=True, exist_ok=True)
    mode_b_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)

    mode_a_report = {"scenario": scenario, "mode": "poi_connected", "edges": mode_a_rows}
    if poi_spec is not None:
        mode_a_report["event_ids"] = sorted({eid for edge in mode_a_edges for eid in edge.event_ids})
    (mode_a_dir / f"{scenario}.json").write_text(
        json.dumps(mode_a_report, ensure_ascii=False),
        encoding="utf-8",
    )
    (mode_b_dir / f"{scenario}.json").write_text(
        json.dumps({"scenario": scenario, "mode": "all_infopaths_top3", "edges": mode_b_rows}, ensure_ascii=False),
        encoding="utf-8",
    )
    (meta_dir / f"{scenario}.meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    return meta
