"""Component 4: Community Compression.

Paper reference: Section IV-D (Community Compression, Fig. 6).
1. Process-based Pattern Compression (4 steps):
   - Build community process lineage tree rooted at master process.
   - Associate each process with accessed resource attributes (resource key, op, dir).
   - Encode bottom-up sub-trees to canonical strings and identify repeated sub-trees.
   - Merge repeated sibling sub-trees that share the same parent process; union
     node/edge attributes (preserving original underlying edges for faithful evaluation).
2. Resource-based Pattern Compression:
   - Identify resource nodes accessed by the exact same set of processes with the
     same operation/direction signatures, and merge them into a single representative node.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .community import Community
from .graph_builder import DependencyGraph, EdgeRec


@dataclass
class CompressedCommunity:
    cid: int
    master_vid: int
    pre_nodes: int
    pre_edges: int
    post_nodes: int
    post_edges: int
    node_compression_rate: float
    edge_compression_rate: float
    node_groups: Dict[int, Set[int]]
    edges: List[EdgeRec]
    edge_originals: List[List[EdgeRec]] = field(default_factory=list)
    process_patterns_merged: int = 0
    resource_patterns_merged: int = 0


def _encode_subtrees(
    comm: Community,
    graph: DependencyGraph,
) -> Tuple[Dict[int, Optional[int]], Dict[int, List[int]], Dict[int, str]]:
    """Build community process lineage tree and encode bottom-up sub-trees in O(|V| + |E|)."""
    parent_of: Dict[int, Optional[int]] = {}
    children_of: Dict[int, List[int]] = defaultdict(list)

    for v in comm.process_vids:
        p = graph.nodes[v].parent_vid
        if p is not None and p in comm.process_vids and p != v:
            parent_of[v] = p
            children_of[p].append(v)
        else:
            parent_of[v] = None

    for p in children_of:
        children_of[p].sort()

    # Single O(|E|) pass to collect resource signatures per process
    res_sets: Dict[int, Set[Tuple[str, str, str]]] = defaultdict(set)
    for e in comm.edges:
        if e.src in comm.process_vids and e.dst in comm.resource_vids:
            res_sets[e.src].add(("out", e.syscall, graph.nodes[e.dst].key))
        elif e.dst in comm.process_vids and e.src in comm.resource_vids:
            res_sets[e.dst].add(("in", e.syscall, graph.nodes[e.src].key))

    memo: Dict[int, str] = {}
    visiting: Set[int] = set()

    def encode(v: int) -> str:
        if v in memo:
            return memo[v]
        if v in visiting:
            return f"CYCLE({graph.nodes[v].content})"
        visiting.add(v)
        child_codes = sorted(encode(ch) for ch in children_of.get(v, ()))
        name = graph.nodes[v].content
        rsig = ",".join(f"{d}:{sc}:{k}" for d, sc, k in sorted(res_sets.get(v, ())))
        code = f"P({name}|R=[{rsig}]|C=[{';'.join(child_codes)}])"
        visiting.discard(v)
        memo[v] = code
        return code

    for v in sorted(comm.process_vids):
        encode(v)

    return parent_of, children_of, memo


def _subtree_nodes(root: int, children_of: Dict[int, List[int]]) -> List[int]:
    out: List[int] = []
    stack = [root]
    seen: Set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        out.append(cur)
        for ch in children_of.get(cur, ()):
            stack.append(ch)
    return out


def compress_community(
    comm: Community,
    graph: DependencyGraph,
    *,
    protected_vids: Optional[Set[int]] = None,
) -> CompressedCommunity:
    """Compress intra-community process-based and resource-based repeated patterns."""
    protected = set(protected_vids or ()) | graph.poi_vids | {comm.master_vid}
    pre_nodes = len(comm.all_vids)
    pre_edges = len(comm.edges)

    rep_of: Dict[int, int] = {v: v for v in comm.all_vids}

    # --- 1. Process-based Pattern Compression (Section IV-D Steps 1-4) ---
    _parent_of, children_of, subtree_code = _encode_subtrees(comm, graph)
    proc_merged = 0

    for _parent, childs in children_of.items():
        if len(childs) < 2:
            continue
        by_code: Dict[str, List[int]] = defaultdict(list)
        for ch in childs:
            st_nodes = _subtree_nodes(ch, children_of)
            if any(n in protected for n in st_nodes):
                continue
            by_code[subtree_code[ch]].append(ch)

        for _code, group in by_code.items():
            if len(group) < 2:
                continue
            canon_root = group[0]
            canon_order = _subtree_nodes(canon_root, children_of)
            for dup_root in group[1:]:
                dup_order = _subtree_nodes(dup_root, children_of)
                if len(dup_order) == len(canon_order):
                    for d_v, c_v in zip(dup_order, canon_order):
                        rep_of[d_v] = rep_of[c_v]
                    proc_merged += 1

    # --- 2. Resource-based Pattern Compression (Section IV-D) ---
    res_access_sig: Dict[int, Set[Tuple[int, str, str]]] = defaultdict(set)
    for e in comm.edges:
        u = rep_of.get(e.src, e.src)
        v = rep_of.get(e.dst, e.dst)
        if e.src in comm.resource_vids and e.dst in comm.process_vids:
            res_access_sig[e.src].add((v, "in", e.syscall))
        elif e.dst in comm.resource_vids and e.src in comm.process_vids:
            res_access_sig[e.dst].add((u, "out", e.syscall))

    by_res_sig: Dict[Tuple[str, Tuple[Tuple[int, str, str], ...]], List[int]] = defaultdict(list)
    for rv in sorted(comm.resource_vids):
        if rv in protected:
            continue
        sig = tuple(sorted(res_access_sig.get(rv, ())))
        if not sig:
            continue
        by_res_sig[(graph.nodes[rv].kind, sig)].append(rv)

    res_merged = 0
    for _key, rgroup in by_res_sig.items():
        if len(rgroup) < 2:
            continue
        canon_r = rgroup[0]
        for dup_r in rgroup[1:]:
            rep_of[dup_r] = canon_r
            res_merged += 1

    node_groups: Dict[int, Set[int]] = defaultdict(set)
    for orig_v, rep_v in rep_of.items():
        node_groups[rep_v].add(orig_v)

    edge_buckets: Dict[Tuple[int, int, str, str], List[EdgeRec]] = defaultdict(list)
    for e in comm.edges:
        u = rep_of.get(e.src, e.src)
        v = rep_of.get(e.dst, e.dst)
        edge_buckets[(u, v, e.rel, e.syscall)].append(e)

    comp_edges: List[EdgeRec] = []
    comp_originals: List[List[EdgeRec]] = []
    for (u, v, rel, sc), orig_list in edge_buckets.items():
        comp_edges.append(EdgeRec(
            src=u,
            dst=v,
            rel=rel,
            syscall=sc,
            st=min(x.st for x in orig_list),
            et=max(x.et for x in orig_list),
            count=sum(x.count for x in orig_list),
            is_poi=any(x.is_poi for x in orig_list),
        ))
        comp_originals.append(orig_list)

    post_nodes = len(node_groups)
    post_edges = len(comp_edges)
    node_rate = (1.0 - post_nodes / pre_nodes) if pre_nodes > 0 else 0.0
    edge_rate = (1.0 - post_edges / pre_edges) if pre_edges > 0 else 0.0

    return CompressedCommunity(
        cid=comm.cid,
        master_vid=rep_of.get(comm.master_vid, comm.master_vid),
        pre_nodes=pre_nodes,
        pre_edges=pre_edges,
        post_nodes=post_nodes,
        post_edges=post_edges,
        node_compression_rate=node_rate,
        edge_compression_rate=edge_rate,
        node_groups=dict(node_groups),
        edges=comp_edges,
        edge_originals=comp_originals,
        process_patterns_merged=proc_merged,
        resource_patterns_merged=res_merged,
    )
