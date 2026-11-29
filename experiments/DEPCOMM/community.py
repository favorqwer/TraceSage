"""Component 3: Process-Centric Community Detection.

Paper reference: Section IV-C (Community Detection, Fig. 5).
1. Hierarchical Random Walk with 8 walk schemes (S1–S8) using:
   - parent/child process relations from global process lineage trees
   - accessed resource sets R(v)
   - lowest ancestor with >1 child processes L(v)
   Default paper hyperparameters (Section VI): walk_length=200, window=20, dim=20.
2. Process Node Representation via standard gensim Word2Vec Skip-Gram with
   Negative Sampling (sg=1, vector_size=20, window=20, negative=5).
3. Overlapping Process Clustering via Fuzzy C-Means (FCM, m=2) with k-means++
   center initialization, optimal |C| selected by Fuzzy Partition Coefficient (FPC),
   and overlapping membership threshold lambda = 0.8 * max_j {u_ij}.
4. Resource Node Association (with replicas for overlapping resources) and
   Cross-Community Dependencies (edge-based + node-based replica edges).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import numpy as np
from gensim.models import Word2Vec

from .graph_builder import DependencyGraph, EdgeRec, NodeInfo


@dataclass
class InterCommunityDep:
    src_comm: int
    dst_comm: int
    dep_type: str  # "edge" | "node_replica"
    src_vid: int
    dst_vid: int
    edge: Optional[EdgeRec] = None


@dataclass
class Community:
    cid: int
    master_vid: int
    process_vids: Set[int]
    resource_vids: Set[int]
    all_vids: Set[int]
    edges: List[EdgeRec]  # intra-community edges


@dataclass
class CommunityDetectionResult:
    communities: Dict[int, Community]
    inter_deps: List[InterCommunityDep]
    num_clusters: int
    fpc_score: float
    walk_count: int
    process_count: int


def _build_lineage_and_adj(
    graph: DependencyGraph,
) -> Tuple[
    Dict[int, Optional[int]],   # parent_of
    Dict[int, Set[int]],        # children_of
    Dict[int, Set[int]],        # resources_of R(v)
    Dict[int, Optional[int]],   # lowest_multi_ancestor L(v)
    Dict[int, List[int]],       # undirected neighbors sorted
]:
    parent_of: Dict[int, Optional[int]] = {}
    children_of: Dict[int, Set[int]] = defaultdict(set)
    resources_of: Dict[int, Set[int]] = defaultdict(set)
    adj_set: Dict[int, Set[int]] = defaultdict(set)

    for vid, info in graph.nodes.items():
        if info.kind == "Process":
            p = info.parent_vid
            if p is not None and p in graph.nodes and graph.nodes[p].kind == "Process" and p != vid:
                parent_of[vid] = p
                children_of[p].add(vid)
            else:
                parent_of[vid] = None

    for e in graph.edges:
        if e.src == e.dst:
            continue
        adj_set[e.src].add(e.dst)
        adj_set[e.dst].add(e.src)
        sk = graph.nodes[e.src].kind
        dk = graph.nodes[e.dst].kind
        if sk == "Process" and dk != "Process":
            resources_of[e.src].add(e.dst)
        elif dk == "Process" and sk != "Process":
            resources_of[e.dst].add(e.src)

    lowest_multi: Dict[int, Optional[int]] = {}
    for vid, info in graph.nodes.items():
        if info.kind != "Process":
            continue
        cur = parent_of.get(vid)
        visited: Set[int] = {vid}
        found: Optional[int] = None
        while cur is not None and cur not in visited:
            visited.add(cur)
            if len(children_of.get(cur, ())) > 1:
                found = cur
                break
            cur = parent_of.get(cur)
        lowest_multi[vid] = found

    adj: Dict[int, List[int]] = {v: sorted(ns) for v, ns in adj_set.items()}
    return parent_of, children_of, resources_of, lowest_multi, adj


class _WalkOracle:
    """O(1)-lookup precomputed transition tables for DEPCOMM walk schemes S1–S8."""

    def __init__(
        self,
        nodes: Dict[int, NodeInfo],
        parent_of: Dict[int, Optional[int]],
        children_of: Dict[int, Set[int]],
        resources_of: Dict[int, Set[int]],
        lowest_multi: Dict[int, Optional[int]],
        adj: Dict[int, List[int]],
    ) -> None:
        self.is_proc: Dict[int, bool] = {v: (info.kind == "Process") for v, info in nodes.items()}
        self.parent_of = parent_of
        self.children_of = children_of
        self.multi_child: Set[int] = {p for p, cs in children_of.items() if len(cs) > 1}
        self.lowest_multi = lowest_multi
        self.adj = adj

        self.res_by_anc: Dict[Tuple[int, int], List[int]] = defaultdict(list)
        for v, ns in adj.items():
            if not self.is_proc.get(v, False):
                for n in ns:
                    if self.is_proc.get(n, False):
                        la = lowest_multi.get(n)
                        if la is not None:
                            self.res_by_anc[(v, la)].append(n)

        self.parent_res_children: Dict[Tuple[int, int], List[int]] = defaultdict(list)
        for p in self.multi_child:
            for ch in children_of[p]:
                for r in resources_of.get(ch, ()):
                    self.parent_res_children[(p, r)].append(ch)
        self.resources_of = resources_of
        self._sib_cache: Dict[Tuple[int, int], List[int]] = {}

    def _shared_res_siblings(self, parent: int, child: int) -> List[int]:
        key = (parent, child)
        cached = self._sib_cache.get(key)
        if cached is not None:
            return cached
        r_set = self.resources_of.get(child)
        if not r_set:
            self._sib_cache[key] = []
            return []
        sibs: Set[int] = set()
        prc = self.parent_res_children
        for r in r_set:
            lst = prc.get((parent, r))
            if lst:
                sibs.update(lst)
        sibs.discard(child)
        out = sorted(sibs)
        self._sib_cache[key] = out
        return out

    def pick_next(
        self,
        vi: int,
        v_prev: Optional[int],
        v_prev2: Optional[int],
        rng: np.random.Generator,
    ) -> Optional[int]:
        neighbors = self.adj.get(vi)
        if not neighbors:
            return None
        n_len = len(neighbors)
        if v_prev is None:
            return neighbors[0] if n_len == 1 else neighbors[int(rng.integers(0, n_len))]

        def _sample_other() -> int:
            if n_len == 1:
                return v_prev
            if n_len == 2:
                return neighbors[1] if neighbors[0] == v_prev else neighbors[0]
            for _ in range(4):
                cand = neighbors[int(rng.integers(0, n_len))]
                if cand != v_prev:
                    return cand
            for cand in neighbors:
                if cand != v_prev:
                    return cand
            return v_prev

        vi_is_proc = self.is_proc.get(vi, False)

        # Scheme S4: v_{i-1} is a process, v_i is a resource
        if not vi_is_proc:
            l_prev = self.lowest_multi.get(v_prev)
            if l_prev is not None:
                group = self.res_by_anc.get((vi, l_prev))
                if group:
                    glen = len(group)
                    if glen == 1:
                        return v_prev if group[0] == v_prev else group[0]
                    if glen == 2:
                        if group[0] == v_prev:
                            return group[1]
                        if group[1] == v_prev:
                            return group[0]
                    for _ in range(4):
                        cand = group[int(rng.integers(0, glen))]
                        if cand != v_prev:
                            return cand
                    for cand in group:
                        if cand != v_prev:
                            return cand
            return v_prev

        prev_is_proc = self.is_proc.get(v_prev, False)
        is_multi = vi in self.multi_child

        if prev_is_proc:
            # Scheme S1
            if self.parent_of.get(vi) == v_prev:
                return _sample_other()
            # Scheme S2 / S3
            if v_prev in self.children_of.get(vi, ()):
                if not is_multi:
                    return _sample_other()
                sibs = self._shared_res_siblings(vi, v_prev)
                if sibs:
                    return sibs[0] if len(sibs) == 1 else sibs[int(rng.integers(0, len(sibs)))]
                return v_prev
            return _sample_other()

        # v_{i-1} is Resource, v_i is Process
        if not is_multi:
            # Scheme S8
            return _sample_other()
        if v_prev2 == vi:
            # Scheme S7
            return _sample_other()
        if v_prev2 is not None and v_prev2 in self.children_of.get(vi, ()):
            # Scheme S5
            sibs = self._shared_res_siblings(vi, v_prev2)
            total = 1 + len(sibs)
            pick = int(rng.integers(0, total))
            return v_prev2 if pick == 0 else sibs[pick - 1]
        # Scheme S6
        return v_prev


def _next_walk_candidates(
    vi: int,
    v_prev: Optional[int],
    v_prev2: Optional[int],
    nodes: Dict[int, NodeInfo],
    parent_of: Dict[int, Optional[int]],
    children_of: Dict[int, Set[int]],
    resources_of: Dict[int, Set[int]],
    lowest_multi: Dict[int, Optional[int]],
    adj: Dict[int, List[int]],
) -> List[int]:
    """Deterministic candidate list for DEPCOMM 8 walk schemes S1–S8 (used by unit tests)."""
    neighbors = adj.get(vi)
    if not neighbors:
        return []
    if v_prev is None:
        return neighbors

    others = [n for n in neighbors if n != v_prev]
    vi_is_proc = nodes[vi].kind == "Process"
    prev_is_proc = nodes[v_prev].kind == "Process"

    if not vi_is_proc:
        l_prev = lowest_multi.get(v_prev)
        if l_prev is not None:
            same_anc = [n for n in others if nodes[n].kind == "Process" and lowest_multi.get(n) == l_prev]
            if same_anc:
                return same_anc
        return [v_prev]

    vi_children = children_of.get(vi, set())
    multi_child = len(vi_children) > 1

    if prev_is_proc:
        if parent_of.get(vi) == v_prev:
            return others if others else [v_prev]
        if v_prev in vi_children:
            if not multi_child:
                return others if others else [v_prev]
            r_prev = resources_of.get(v_prev, set())
            if r_prev:
                cands = [n for n in others if n in vi_children and (resources_of.get(n, set()) & r_prev)]
                if cands:
                    return cands
            return [v_prev]
        return others if others else [v_prev]

    if not multi_child:
        return others if others else [v_prev]
    if v_prev2 == vi:
        return others if others else [v_prev]
    if v_prev2 is not None and v_prev2 in vi_children:
        r_prev2 = resources_of.get(v_prev2, set())
        cands = [v_prev2]
        if r_prev2:
            for n in others:
                if n != v_prev2 and n in vi_children and (resources_of.get(n, set()) & r_prev2):
                    cands.append(n)
        return cands
    return [v_prev]


def generate_hierarchical_walks(
    graph: DependencyGraph,
    *,
    walk_length: int = 200,
    walks_per_process: int = 4,
    seed: int = 42,
) -> Tuple[List[List[str]], Dict[int, Optional[int]], Dict[int, Set[int]]]:
    """Generate hierarchical random walk routes rooted at each process node."""
    parent_of, children_of, resources_of, lowest_multi, adj = _build_lineage_and_adj(graph)
    oracle = _WalkOracle(graph.nodes, parent_of, children_of, resources_of, lowest_multi, adj)
    rng = np.random.default_rng(seed)

    proc_vids = sorted(v for v, info in graph.nodes.items() if info.kind == "Process")
    eff_walks = walks_per_process if len(proc_vids) <= 4000 else min(walks_per_process, 2)
    walks: List[List[str]] = []
    pick = oracle.pick_next

    for start in proc_vids:
        if not adj.get(start):
            walks.append([str(start)])
            continue
        for _ in range(eff_walks):
            route = [str(start)]
            v_prev: Optional[int] = None
            v_prev2: Optional[int] = None
            cur = start
            for _step in range(walk_length - 1):
                nxt = pick(cur, v_prev, v_prev2, rng)
                if nxt is None:
                    break
                route.append(str(nxt))
                v_prev2 = v_prev
                v_prev = cur
                cur = nxt
            walks.append(route)

    return walks, parent_of, children_of


def train_skipgram_embeddings(
    walks: List[List[str]],
    target_vids: List[int],
    *,
    dim: int = 20,
    window: int = 20,
    neg_samples: int = 5,
    epochs: int = 5,
    seed: int = 42,
) -> np.ndarray:
    """Standard gensim Word2Vec Skip-Gram with Negative Sampling (Section IV-C-2)."""
    if not target_vids:
        return np.zeros((0, dim), dtype=np.float64)

    model = Word2Vec(
        sentences=walks,
        vector_size=dim,
        window=window,
        min_count=1,
        sg=1,
        hs=0,
        negative=neg_samples,
        epochs=epochs,
        workers=4,
        seed=seed,
    )
    emb = np.zeros((len(target_vids), dim), dtype=np.float64)
    wv = model.wv
    for i, vid in enumerate(target_vids):
        key = str(vid)
        if key in wv:
            emb[i] = wv[key]
    return np.nan_to_num(emb, nan=0.0, posinf=0.0, neginf=0.0)


def _kmeans_pp_init(X: np.ndarray, c: int, rng: np.random.Generator) -> np.ndarray:
    """Deterministic k-means++ center initialization to prevent FCM center collapse."""
    N, D = X.shape
    centers = np.empty((c, D), dtype=np.float64)
    first_idx = int(rng.integers(0, N))
    centers[0] = X[first_idx]
    min_dist_sq = np.sum((X - centers[0]) ** 2, axis=1)

    for k in range(1, c):
        total = float(np.sum(min_dist_sq))
        if total <= 1e-14:
            idx = int(rng.integers(0, N))
        else:
            probs = min_dist_sq / total
            idx = int(rng.choice(N, p=probs))
        centers[k] = X[idx]
        d2 = np.sum((X - centers[k]) ** 2, axis=1)
        min_dist_sq = np.minimum(min_dist_sq, d2)
    return centers


def _fuzzy_cmeans(
    X: np.ndarray,
    c: int,
    *,
    m: float = 2.0,
    max_iter: int = 80,
    tol: float = 1e-4,
    seed: int = 42,
) -> Tuple[np.ndarray, float]:
    """BLAS-accelerated Fuzzy C-Means (Bezdek, m=2) with k-means++ initialization."""
    N = X.shape[0]
    rng = np.random.default_rng(seed + c * 17)
    centers = _kmeans_pp_init(X, c, rng)

    X_sq = np.sum(X * X, axis=1, keepdims=True)
    inv_exp = -1.0 / (m - 1.0)

    def _compute_u(ctrs: np.ndarray) -> np.ndarray:
        C_sq = np.sum(ctrs * ctrs, axis=1)[None, :]
        dist_sq = np.maximum(X_sq + C_sq - 2.0 * (X @ ctrs.T), 0.0)
        zero_mask = dist_sq < 1e-12
        safe_d2 = np.where(zero_mask, 1.0, dist_sq)
        inv = (1.0 / safe_d2) if m == 2.0 else np.power(safe_d2, inv_exp)
        U_out = inv / np.maximum(inv.sum(axis=1, keepdims=True), 1e-12)
        if np.any(zero_mask):
            for r in np.where(np.any(zero_mask, axis=1))[0]:
                zs = zero_mask[r]
                U_out[r] = zs.astype(np.float64) / zs.sum()
        return U_out

    U = _compute_u(centers)
    for _ in range(max_iter):
        Um = U * U if m == 2.0 else np.power(U, m)
        denom = np.maximum(Um.sum(axis=0)[:, None], 1e-12)
        centers = (Um.T @ X) / denom
        U_new = _compute_u(centers)
        if np.max(np.abs(U_new - U)) < tol:
            U = U_new
            break
        U = U_new

    fpc = float(np.sum(U * U) / N)
    return U, fpc


def _select_fcm_clusters(
    X: np.ndarray,
    *,
    max_clusters: int = 30,
    seed: int = 42,
) -> Tuple[np.ndarray, int, float]:
    """Select optimal |C| maximizing FPC F(|C|) = (1/|Vp|) sum_i sum_j u_ij^2."""
    N = X.shape[0]
    if N <= 2:
        return np.ones((N, 1), dtype=np.float64), 1, 1.0

    # Deduplicate check: cannot exceed number of distinct points
    upper = min(N - 1, max_clusters)
    if upper < 2:
        return np.ones((N, 1), dtype=np.float64), 1, 1.0

    if upper <= 16:
        candidates = list(range(2, upper + 1))
    else:
        candidates = [c for c in (2, 3, 4, 5, 6, 8, 10, 12, 16, 20, 25, 30) if c <= upper]
        if upper not in candidates:
            candidates.append(upper)

    best_u: Optional[np.ndarray] = None
    best_c = 2
    best_fpc = -1.0
    for c in candidates:
        U, fpc = _fuzzy_cmeans(X, c, seed=seed)
        if fpc > best_fpc:
            best_fpc = fpc
            best_u = U
            best_c = c

    assert best_u is not None
    return best_u, best_c, best_fpc


def _find_master_process(
    proc_vids: Set[int],
    parent_of: Dict[int, Optional[int]],
    edges: List[EdgeRec],
) -> int:
    roots = [v for v in proc_vids if parent_of.get(v) not in proc_vids]
    if not roots:
        roots = list(proc_vids)
    earliest: Dict[int, int] = {}
    for e in edges:
        if e.src in proc_vids:
            if e.src not in earliest or e.st < earliest[e.src]:
                earliest[e.src] = e.st
        if e.dst in proc_vids:
            if e.dst not in earliest or e.st < earliest[e.dst]:
                earliest[e.dst] = e.st
    roots.sort(key=lambda v: (earliest.get(v, 1 << 62), v))
    return roots[0]


def detect_communities(
    graph: DependencyGraph,
    *,
    walk_length: int = 200,
    walks_per_process: int = 4,
    dim: int = 20,
    window: int = 20,
    lambda_ratio: float = 0.8,
    max_clusters: int = 30,
    seed: int = 42,
) -> CommunityDetectionResult:
    """Run DEPCOMM Section IV-C: Process-Centric Community Detection."""
    proc_vids = sorted(v for v, info in graph.nodes.items() if info.kind == "Process")
    if not proc_vids:
        return CommunityDetectionResult(
            communities={}, inter_deps=[], num_clusters=0,
            fpc_score=0.0, walk_count=0, process_count=0,
        )

    walks, parent_of, _children_of = generate_hierarchical_walks(
        graph, walk_length=walk_length, walks_per_process=walks_per_process, seed=seed,
    )
    X = train_skipgram_embeddings(
        walks, proc_vids, dim=dim, window=window, seed=seed,
    )
    U, best_c, best_fpc = _select_fcm_clusters(X, max_clusters=max_clusters, seed=seed)

    # Overlapping assignment: assign v_i to c_j if u_ij >= lambda = 0.8 * max_j {u_ij}
    comm_procs: Dict[int, Set[int]] = defaultdict(set)
    proc_to_comms: Dict[int, Set[int]] = defaultdict(set)
    row_max = np.max(U, axis=1)
    for idx, vid in enumerate(proc_vids):
        row = U[idx]
        thresh = lambda_ratio * float(row_max[idx])
        assigned = [j for j in range(best_c) if row[j] >= thresh]
        if not assigned:
            assigned = [int(np.argmax(row))]
        for cid in assigned:
            comm_procs[cid].add(vid)
            proc_to_comms[vid].add(cid)

    non_empty_cids = sorted(cid for cid, ps in comm_procs.items() if ps)
    cid_remap = {old: new for new, old in enumerate(non_empty_cids)}
    comm_procs = {cid_remap[old]: comm_procs[old] for old in non_empty_cids}
    proc_to_comms = {v: {cid_remap[c] for c in cs if c in cid_remap} for v, cs in proc_to_comms.items()}

    # Resource Node Association
    comm_res: Dict[int, Set[int]] = defaultdict(set)
    node_to_comms: Dict[int, Set[int]] = {v: set(cs) for v, cs in proc_to_comms.items()}
    for e in graph.edges:
        sk = graph.nodes[e.src].kind
        dk = graph.nodes[e.dst].kind
        if sk == "Process" and dk != "Process":
            for cid in proc_to_comms.get(e.src, ()):
                comm_res[cid].add(e.dst)
                node_to_comms.setdefault(e.dst, set()).add(cid)
        elif dk == "Process" and sk != "Process":
            for cid in proc_to_comms.get(e.dst, ()):
                comm_res[cid].add(e.src)
                node_to_comms.setdefault(e.src, set()).add(cid)

    # Partition edges into intra-community edges and edge-based inter-community dependencies
    comm_edges: Dict[int, List[EdgeRec]] = defaultdict(list)
    inter_deps: List[InterCommunityDep] = []
    seen_inter: Set[Tuple[int, int, str, int, int]] = set()

    for e in graph.edges:
        c_src = node_to_comms.get(e.src, set())
        c_dst = node_to_comms.get(e.dst, set())
        shared = c_src & c_dst
        for cid in shared:
            comm_edges[cid].append(e)
        if not shared and c_src and c_dst:
            for ci in c_src:
                for cj in c_dst:
                    if ci != cj:
                        sig = (ci, cj, "edge", e.src, e.dst)
                        if sig not in seen_inter:
                            seen_inter.add(sig)
                            inter_deps.append(InterCommunityDep(
                                src_comm=ci, dst_comm=cj, dep_type="edge",
                                src_vid=e.src, dst_vid=e.dst, edge=e,
                            ))

    # Node-based dependencies (overlapping nodes with replicas across communities)
    in_min_st: Dict[Tuple[int, int], int] = {}
    out_max_et: Dict[Tuple[int, int], int] = {}
    for cid, elist in comm_edges.items():
        for e in elist:
            k_in = (cid, e.dst)
            if k_in not in in_min_st or e.st < in_min_st[k_in]:
                in_min_st[k_in] = e.st
            k_out = (cid, e.src)
            if k_out not in out_max_et or e.et > out_max_et[k_out]:
                out_max_et[k_out] = e.et

    for vid, cids in node_to_comms.items():
        if len(cids) < 2:
            continue
        sorted_cids = sorted(cids)
        for ci in sorted_cids:
            st_in = in_min_st.get((ci, vid))
            if st_in is None:
                continue
            for cj in sorted_cids:
                if ci == cj:
                    continue
                et_out = out_max_et.get((cj, vid))
                if et_out is not None and st_in <= et_out:
                    sig = (ci, cj, "node_replica", vid, vid)
                    if sig not in seen_inter:
                        seen_inter.add(sig)
                        inter_deps.append(InterCommunityDep(
                            src_comm=ci, dst_comm=cj, dep_type="node_replica",
                            src_vid=vid, dst_vid=vid, edge=None,
                        ))

    communities: Dict[int, Community] = {}
    for cid in sorted(comm_procs.keys()):
        p_set = comm_procs[cid]
        r_set = comm_res.get(cid, set())
        all_v = p_set | r_set
        elist = comm_edges.get(cid, [])
        master = _find_master_process(p_set, parent_of, elist)
        communities[cid] = Community(
            cid=cid,
            master_vid=master,
            process_vids=p_set,
            resource_vids=r_set,
            all_vids=all_v,
            edges=elist,
        )

    return CommunityDetectionResult(
        communities=communities,
        inter_deps=inter_deps,
        num_clusters=len(communities),
        fpc_score=best_fpc,
        walk_count=len(walks),
        process_count=len(proc_vids),
    )
