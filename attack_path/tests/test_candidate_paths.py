"""第三阶段模块一单元测试：候选路径生成与事件级因果图构建。"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path.dag import LogicEdge, VersionNode, VersionedDAG
from attack_path.candidate_paths import (
    CandidateGenConfig,
    ExtractedCandidatePath,
    _replace_early_file_reads,
    build_event_causal_graph,
    generate_candidate_paths,
)
from attack_path.bn_inference import _build_completed_candidate


def _node(nid: str, kind: str, key: str, v: int = 0, is_entry: bool = False, is_poi: bool = False) -> VersionNode:
    return VersionNode(nid, f"{kind}:{key}", kind, key, v, 0, 0, is_poi_target=is_poi, is_candidate_entry=is_entry)


def _edge(
    eid: str, src: str, dst: str, ekind: str, rel: str, act: str, keids: tuple[int, ...], ns: int,
    confirmed: int = 1, unexcl: int = 0, is_poi: bool = False,
) -> LogicEdge:
    return LogicEdge(
        edge_id=eid,
        src_node_id=src,
        dst_node_id=dst,
        edge_kind=ekind,
        rel=rel,
        primary_action=act,
        actions=(act,),
        raw_event_ids=tuple(f"{rel}:{k}:{act}" for k in keids),
        kernel_event_ids=keids,
        paired_kernel_event_ids=(),
        event_count=len(keids),
        start_ns=ns,
        end_ns=ns,
        last_folded_ns=ns,
        is_poi=is_poi,
        confirmed_count=confirmed,
        unexcluded_count=unexcl,
        verdicts=("all",),
        bundle_triples=(),
    )


class TestCandidatePaths(unittest.TestCase):
    def test_shared_operation_pair_keeps_its_version_gap_in_either_path_order(self) -> None:
        nodes = {
            "root@v0": _node("root@v0", "Process", "root"),
            "p1@v0": _node("p1@v0", "Process", "p1"),
            "p2@v0": _node("p2@v0", "Process", "p2"),
            "p2@v1": _node("p2@v1", "Process", "p2", 1),
            "p3@v0": _node("p3@v0", "Process", "p3"),
            "out@v0": _node("out@v0", "File", "/tmp/out", is_poi=True),
        }
        edges = {
            "prefix": _edge("prefix", "root@v0", "p1@v0", "op", "p2p", "clone", (1,), 10),
            "enter": _edge("enter", "p1@v0", "p2@v0", "op", "p2p", "clone", (2,), 20),
            "carry": _edge("carry", "p2@v0", "p2@v1", "state_carry", "carry", "state_carry", (), 30),
            "leave": _edge("leave", "p2@v1", "p3@v0", "op", "p2p", "exec", (3,), 40),
            "poi": _edge("poi", "p3@v0", "out@v0", "op", "p2f", "write", (4,), 50, is_poi=True),
        }
        dag = VersionedDAG(
            scenario="shared_pair", database="shared-pair-v2", nodes=nodes, edges=edges,
            in_edges={edge.dst_node_id: (eid,) for eid, edge in edges.items()},
            out_edges={edge.src_node_id: (eid,) for eid, edge in edges.items()},
            poi_edge_ids=("poi",), poi_node_ids=("out@v0",),
            candidate_entry_ids=("root@v0",), topo_order=tuple(nodes), stats={},
        )
        short = ExtractedCandidatePath(
            candidate_id="short", prior_cost=0, avg_op_cost=0, evidence_density=1,
            entry_node_id="p1@v0", entry_category="process_root",
            op_edge_ids=("enter", "leave", "poi"), kernel_event_ids=(2, 3, 4),
            poi_edge_id="poi", step_version_gaps=(1, 0),
        )
        long = replace(short, candidate_id="long", entry_node_id="root@v0",
                       op_edge_ids=("prefix", *short.op_edge_ids), kernel_event_ids=(1, 2, 3, 4),
                       step_version_gaps=(0, 1, 0))
        for candidates in ((short, long), (long, short)):
            with self.subTest(order=tuple(c.candidate_id for c in candidates)):
                graph = build_event_causal_graph(dag, "poi", candidates)
                self.assertEqual(graph.causal_edges["enter->leave"].version_gap, 1)
                self.assertEqual(graph.causal_edges["leave->poi"].version_gap, 0)

    def test_long_attack_chain_not_crowded_out_by_short_sysbin_shortcut_and_event_dag_acyclic(self) -> None:
        # 构造图：
        # 1) 外网长链（4 op 跳 + 1 state_carry）：net -> p1 -> f1 -> p2@v0 --carry--> p2@v1 -> poi
        # 2) 系统二进制 2 跳快捷边：/usr/bin/cat -> p2@v1 -> poi
        nodes = {
            "net@v0": _node("net@v0", "NetworkIn", "1.1.1.1:80->2.2.2.2:80", is_entry=True),
            "p1@v0": _node("p1@v0", "Process", "p1"),
            "f1@v0": _node("f1@v0", "File", "/tmp/evil.sh"),
            "p2@v0": _node("p2@v0", "Process", "p2", 0),
            "p2@v1": _node("p2@v1", "Process", "p2", 1),
            "sysbin@v0": _node("sysbin@v0", "File", "/usr/bin/cat", is_entry=True),
            "out@v0": _node("out@v0", "File", "/srv/data/README.txt", is_poi=True),
        }
        edges = {
            "op:1": _edge("op:1", "net@v0", "p1@v0", "op", "n2p", "recv", (10,), 100),
            "op:2": _edge("op:2", "p1@v0", "f1@v0", "op", "p2f", "write", (20,), 200),
            "op:3": _edge("op:3", "f1@v0", "p2@v0", "op", "f2p", "exec", (30,), 300),
            "carry:1": _edge("carry:1", "p2@v0", "p2@v1", "state_carry", "carry", "state_carry", (), 350),
            "op:sys": _edge("op:sys", "sysbin@v0", "p2@v1", "op", "f2p", "exec", (35,), 360),
            "op:poi": _edge("op:poi", "p2@v1", "out@v0", "op", "p2f", "write", (40,), 400, is_poi=True),
        }
        in_e: dict[str, list[str]] = {}
        out_e: dict[str, list[str]] = {}
        for k, ed in edges.items():
            out_e.setdefault(ed.src_node_id, []).append(k)
            in_e.setdefault(ed.dst_node_id, []).append(k)

        dag = VersionedDAG(
            scenario="demo",
            database="demo_v2",
            nodes=nodes,
            edges=edges,
            in_edges={k: tuple(v) for k, v in in_e.items()},
            out_edges={k: tuple(v) for k, v in out_e.items()},
            poi_edge_ids=("op:poi",),
            poi_node_ids=("out@v0",),
            candidate_entry_ids=("net@v0", "sysbin@v0"),
            topo_order=("net@v0", "p1@v0", "f1@v0", "p2@v0", "sysbin@v0", "p2@v1", "out@v0"),
            stats={},
        )

        res = generate_candidate_paths(dag, config=CandidateGenConfig(max_candidates=10))
        self.assertEqual(res.poi_edge_id, "op:poi")
        self.assertEqual(len(res.candidates), 2)
        # 外网长链应排在系统二进制快捷边之前，且已剥离 carry:1
        self.assertEqual(res.candidates[0].entry_node_id, "net@v0")
        self.assertEqual(res.candidates[0].op_edge_ids, ("op:1", "op:2", "op:3", "op:poi"))
        self.assertEqual(res.candidates[0].kernel_event_ids, (10, 20, 30, 40))
        # 事件级因果图严格无环，包含全部 5 个 op 节点与 4 条因果边
        self.assertTrue(res.event_graph.is_acyclic)
        self.assertEqual(len(res.event_graph.event_nodes), 5)
        self.assertEqual(len(res.event_graph.causal_edges), 4)
        self.assertIn("op:3->op:poi", res.event_graph.causal_edges)
        self.assertEqual(res.event_graph.causal_edges["op:3->op:poi"].version_gap, 1)

        broken = replace(dag, out_edges={**dag.out_edges, "p2@v0": ()})
        with self.assertRaisesRegex(ValueError, "不连通"):
            build_event_causal_graph(broken, res.poi_edge_id, res.candidates[:1])
        seen = set()
        ops = res.candidates[0].op_edge_ids
        self.assertIsNone(_build_completed_candidate(broken, ops, {}, res.poi_edge_id, seen, "completed", 1))
        self.assertFalse(seen)
        self.assertIsNotNone(_build_completed_candidate(dag, ops, {}, res.poi_edge_id, seen, "completed", 1))

    def test_replace_early_file_reads_handles_same_file_version_earlier_process_read(self) -> None:
        # 文件只写一次（@v0），进程多次读取（早读进 p2@v0，晚读进 p2@v2）：
        # 当种子路径选了晚读 op:r_late 时，应补全出走早读 op:r_early 的候选路径。
        nodes = {
            "p1@v0": _node("p1@v0", "Process", "p1", is_entry=True),
            "f@v0": _node("f@v0", "File", "/var/tmp/run.sh"),
            "p2@v0": _node("p2@v0", "Process", "p2", v=0),
            "p2@v1": _node("p2@v1", "Process", "p2", v=1),
            "p2@v2": _node("p2@v2", "Process", "p2", v=2),
            "out@v0": _node("out@v0", "File", "/srv/poi", is_poi=True),
        }
        edges = {
            "op:w": _edge("op:w", "p1@v0", "f@v0", "op", "p2f", "file_write", (1,), 10),
            "op:r_early": _edge("op:r_early", "f@v0", "p2@v0", "op", "f2p", "read", (2,), 20),
            "sc:1": _edge("sc:1", "p2@v0", "p2@v1", "state_carry", "carry", "state_carry", (), 25),
            "sc:2": _edge("sc:2", "p2@v1", "p2@v2", "state_carry", "carry", "state_carry", (), 30),
            "op:r_late": _edge("op:r_late", "f@v0", "p2@v2", "op", "f2p", "read", (3,), 40),
            "op:poi": _edge("op:poi", "p2@v2", "out@v0", "op", "p2f", "file_write", (4,), 50, is_poi=True),
        }
        in_e: dict[str, list[str]] = {}
        out_e: dict[str, list[str]] = {}
        for k, ed in edges.items():
            out_e.setdefault(ed.src_node_id, []).append(k)
            in_e.setdefault(ed.dst_node_id, []).append(k)
        dag = VersionedDAG(
            scenario="early_read_same_fver", database="early_read_v2", nodes=nodes, edges=edges,
            in_edges={k: tuple(v) for k, v in in_e.items()},
            out_edges={k: tuple(v) for k, v in out_e.items()},
            poi_edge_ids=("op:poi",), poi_node_ids=("out@v0",),
            candidate_entry_ids=("p1@v0",), topo_order=tuple(nodes), stats={},
        )
        seed = ExtractedCandidatePath(
            candidate_id="seed_late", prior_cost=1.0, avg_op_cost=0.3, evidence_density=1.0,
            entry_node_id="p1@v0", entry_category="process_root",
            op_edge_ids=("op:w", "op:r_late", "op:poi"), kernel_event_ids=(1, 3, 4),
            poi_edge_id="op:poi", step_version_gaps=(0, 0),
        )
        captured: list[tuple[str, ...]] = []
        def _add(_ent, _cat, raw_seq, hard_cap=None):
            captured.append(raw_seq)
            return True
        added = _replace_early_file_reads(
            dag, seed, {"op:w": 0.95, "op:r_early": 0.90, "op:r_late": 0.95, "op:poi": 1.0},
            10, [], _add,
        )
        self.assertEqual(added, 1)
        self.assertEqual(captured, [("op:w", "op:r_early")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
