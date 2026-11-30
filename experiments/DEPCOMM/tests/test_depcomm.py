"""Unit tests for DEPCOMM (IEEE S&P 2022) reproduction on TraceSage."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.DEPCOMM.community import (
    _build_lineage_and_adj,
    _next_walk_candidates,
    detect_communities,
)
from experiments.DEPCOMM.compress import compress_community
from experiments.DEPCOMM.graph_builder import DependencyGraph, EdgeRec, NodeInfo
from experiments.DEPCOMM.preprocess import preprocess_dependency_graph
from experiments.DEPCOMM.summarize import summarize_communities


def _make_synthetic_graph() -> DependencyGraph:
    """Build a small two-task dependency graph with repeated child processes and a read-only lib."""
    nodes = {
        1: NodeInfo(1, "Process", "p1", "/bin/bash", pid=10, ppid=1, parent_vid=None),
        2: NodeInfo(2, "Process", "p2", "/usr/bin/tar", pid=11, ppid=10, parent_vid=1),
        3: NodeInfo(3, "Process", "p3", "/usr/bin/curl", pid=12, ppid=10, parent_vid=1),
        4: NodeInfo(4, "Process", "p4", "/usr/bin/vim", pid=13, ppid=10, parent_vid=1),
        5: NodeInfo(5, "Process", "p5", "/usr/bin/vim", pid=14, ppid=10, parent_vid=1),
        10: NodeInfo(10, "File", "/tmp/upload.tar", "/tmp/upload.tar"),
        11: NodeInfo(11, "File", "/lib64/libc.so.6", "/lib64/libc.so.6"),  # read-only
        12: NodeInfo(12, "File", "/tmp/note.txt", "/tmp/note.txt"),
        20: NodeInfo(20, "Network", "10.0.0.1:5000->1.2.3.4:80", "10.0.0.1:5000->1.2.3.4:80"),
    }
    edges = [
        # Parallel reads of read-only library
        EdgeRec(11, 2, "f2p", "read", 10, 12),
        EdgeRec(11, 2, "f2p", "read", 13, 15),
        # Process spawns
        EdgeRec(1, 2, "p2p", "clone", 100, 101),
        EdgeRec(1, 3, "p2p", "clone", 120, 121),
        EdgeRec(1, 4, "p2p", "clone", 200, 201),
        EdgeRec(1, 5, "p2p", "clone", 220, 221),
        # Task 1: tar writes /tmp/upload.tar (parallel writes), curl reads it and sends to network (POI)
        EdgeRec(2, 10, "p2f", "write", 110, 112, event_ids=[7]),
        EdgeRec(2, 10, "p2f", "write", 113, 115, event_ids=[8]),
        EdgeRec(10, 3, "f2p", "read", 130, 132),
        EdgeRec(3, 20, "p2n", "sendto", 140, 145, is_poi=True),
        # Task 2: two identical vim children writing /tmp/note.txt
        EdgeRec(4, 12, "p2f", "write", 205, 208),
        EdgeRec(5, 12, "p2f", "write", 225, 228),
    ]
    return DependencyGraph(
        scenario="synthetic",
        nodes=nodes,
        edges=edges,
        poi_edge_indices={9},
        poi_vids={3, 20},
        raw_event_count=len(edges),
        poi_spec={"kind": "network", "rel": "p2n", "syscall": "sendto", "network_id": "10.0.0.1:5000->1.2.3.4:80"},
    )


class TestDepcomm(unittest.TestCase):
    def test_preprocess_merges_parallel_and_filters_readonly(self) -> None:
        g = _make_synthetic_graph()
        pg, stats = preprocess_dependency_graph(g, filter_readonly_files=True)
        self.assertEqual(stats.raw_edges, 12)
        self.assertEqual(stats.after_merge_edges, 10)  # 2 parallel reads + 2 parallel writes merged
        self.assertEqual(stats.removed_readonly_files, 1)  # /lib64/libc.so.6 removed
        self.assertNotIn(11, pg.nodes)
        self.assertIn(10, pg.nodes)  # written file kept
        self.assertEqual(len(pg.poi_edge_indices), 1)
        merged_write = next(edge for edge in pg.edges if (edge.src, edge.dst) == (2, 10))
        self.assertEqual(merged_write.event_ids, [7, 8])

    def test_walk_schemes_s2_and_s4(self) -> None:
        g = _make_synthetic_graph()
        pg, _ = preprocess_dependency_graph(g, filter_readonly_files=True)
        parent_of, children_of, resources_of, lowest_multi, adj = _build_lineage_and_adj(pg)
        # S2: from child 2 (tar) -> parent 1 (bash), only child 3 (curl) shares resource 10 (/tmp/upload.tar)
        cands_s2 = _next_walk_candidates(1, 2, None, pg.nodes, parent_of, children_of, resources_of, lowest_multi, adj)
        self.assertEqual(cands_s2, [3])
        # S4: from proc 2 (tar) -> resource 10 (/tmp/upload.tar), proc 3 shares lowest multi-child ancestor 1
        cands_s4 = _next_walk_candidates(10, 2, 1, pg.nodes, parent_of, children_of, resources_of, lowest_multi, adj)
        self.assertEqual(cands_s4, [3])

    def test_community_compress_and_summarize_end_to_end(self) -> None:
        g = _make_synthetic_graph()
        pg, _ = preprocess_dependency_graph(g, filter_readonly_files=True)
        cd = detect_communities(pg, walk_length=40, walks_per_process=4, dim=8, window=5, max_clusters=4, seed=42)
        self.assertGreaterEqual(cd.num_clusters, 1)
        compressed = {cid: compress_community(c, pg) for cid, c in cd.communities.items()}
        # Repeated vim children (4 and 5) when placed in same community should merge
        total_post_edges = sum(c.post_edges for c in compressed.values())
        self.assertGreater(total_post_edges, 0)

        summaries = summarize_communities(cd.communities, compressed, cd.inter_deps, pg)
        self.assertEqual(len(summaries), len(compressed))
        # At least one InfoPath should cover the POI edge with f_poi == 1.0
        poi_ips = [ip for s in summaries.values() for ip in s.infopaths if ip.f_poi == 1.0]
        self.assertGreaterEqual(len(poi_ips), 1)
        self.assertTrue(all(0.0 <= ip.score <= 1.0 for ip in poi_ips))


if __name__ == "__main__":
    unittest.main()
