"""阶段二第 3 步原型单元测试：边传播标签派生（prop_labels）与两阶段路径评测（eval_paths）。"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path.dag import LogicEdge, VersionNode, VersionedDAG
from attack_path.loader import EntityAttr, RawEvent, ScenarioEvents
from attack_path.path_gt import (
    SUPPORTED_PATH_GT_VERSION,
    PathGroundTruth,
    PathStep,
    PhysicalBreak,
    PoiSpec,
    PossibleRule,
    TruePath,
)
from attack_path.eval_paths import (
    CandidatePath,
    evaluate_scenario_paths,
    summarize_with_break_stratification,
)
from attack_path.prop_labels import (
    BUCKET_CONFIRMED_NEGATIVE,
    BUCKET_POSITIVE,
    BUCKET_STATE_CARRY_SKIPPED,
    BUCKET_UNKNOWN_EXCLUDED,
    BUCKET_UPSTREAM_BENIGN_EXCLUDED,
    derive_edge_prop_labels,
)
from attack_path import run_phase3


def _mk_entity(kind: str, key: str, exe: str = "", pid: int | None = None) -> EntityAttr:
    return EntityAttr(
        entity_id=f"{kind}:{key}",
        kind=kind,
        key=key,
        content=exe or key,
        host_id="demo",
        container_id="host",
        pid=pid,
        ppid=None,
        name=Path(exe).name if exe else key,
        exe_path=exe,
        cmdline="",
        uid=0,
        euid=0,
        file_type="",
        protocol="",
        container_privileged=False,
        container_host_root_rw=False,
    )


def _mk_node(node_id: str, kind: str, key: str, version: int = 0) -> VersionNode:
    return VersionNode(
        node_id=node_id,
        entity_id=f"{kind}:{key}",
        kind=kind,
        key=key,
        version=version,
        first_ns=0,
        last_ns=0,
    )


def _mk_raw_event(eid: int, rel: str, rel_full: str, action: str, sk: str, skey: str, dk: str, dkey: str, ns: int) -> RawEvent:
    return RawEvent(
        id=f"{rel_full}:{eid}:{action}",
        event_id=eid,
        rel=rel,
        rel_full=rel_full,
        action=action,
        syscall=action,
        start_ns=ns,
        end_ns=ns,
        result=0,
        bytes=0,
        effect="success",
        src_kind=sk,
        src_key=skey,
        src_host="demo",
        src_file_type=None,
        dst_kind=dk,
        dst_key=dkey,
        dst_host="demo",
        dst_file_type=None,
        agg_edge_index=0,
        report_status="confirmed",
        verdict="all",
        verdict_reason="",
        origin="confirmed",
        edge_class="story",
        reason="",
        bundle_triple=("", action, ""),
        dist=1,
        via_kind="",
        via_key="",
        support=1,
        llm_verdict="",
        decision_source="",
        llm_bundle_id="",
        llm_bundle_level=None,
        llm_bundle_size=None,
        prune_stage="",
        rag_rules=(),
        memberships=(),
    )


def _mk_edge(
    edge_id: str,
    src: str,
    dst: str,
    edge_kind: str,
    rel: str,
    action: str,
    keids: tuple[int, ...],
    ns: int,
    is_poi: bool = False,
) -> LogicEdge:
    return LogicEdge(
        edge_id=edge_id,
        src_node_id=src,
        dst_node_id=dst,
        edge_kind=edge_kind,
        rel=rel,
        primary_action=action,
        actions=(action,),
        raw_event_ids=tuple(f"{rel}:{x}:{action}" for x in keids),
        kernel_event_ids=keids,
        paired_kernel_event_ids=(),
        event_count=len(keids),
        start_ns=ns,
        end_ns=ns,
        last_folded_ns=ns,
        is_poi=is_poi,
        confirmed_count=len(keids),
        unexcluded_count=0,
        verdicts=("all",),
        bundle_triples=(),
        decision_sources=(),
        llm_verdicts=(),
        llm_bundle_ids=(),
        llm_bundle_levels=(),
        llm_bundle_sizes=(),
        rag_rules=(),
        syscalls=(action,),
        effects=("success",),
        total_bytes=0,
    )


class TestPhase2Step3(unittest.TestCase):
    def _build_fixture(self) -> tuple[VersionedDAG, ScenarioEvents, PathGroundTruth, Path]:
        raw = ScenarioEvents(
            scenario="demo",
            database="demo_v2",
            poi_events=(),
            events=(
                _mk_raw_event(90, "n2p", "NetworkToProcess", "accept", "Network", "1.1.1.1:1234->2.2.2.2:80", "Process", "p1", 900),
                _mk_raw_event(91, "n2p", "NetworkToProcess", "recv", "Network", "1.1.1.1:1234->2.2.2.2:80", "Process", "p1", 950),
                _mk_raw_event(100, "p2p", "ProcessToProcess", "exec", "Process", "p1", "Process", "p2", 1000),
                _mk_raw_event(101, "f2p", "FileToProcess", "read", "File", "/srv/biz/a.csv", "Process", "p2", 1100),
                _mk_raw_event(102, "p2f", "ProcessToFile", "write", "Process", "p2", "File", "/tmp/out", 1200),
                _mk_raw_event(200, "p2p", "ProcessToProcess", "exec", "Process", "p1", "Process", "recon", 1300),
                _mk_raw_event(300, "p2f", "ProcessToFile", "write", "Process", "p2", "File", "/var/log/normal.log", 1400),
                _mk_raw_event(400, "p2f", "ProcessToFile", "write", "Process", "benign_p", "File", "/tmp/out", 1500),
                _mk_raw_event(500, "f2p", "FileToProcess", "exec", "File", "/usr/bin/tar", "Process", "benign_p", 1600),
            ),
            entities={
                "Network:1.1.1.1:1234->2.2.2.2:80": _mk_entity("Network", "1.1.1.1:1234->2.2.2.2:80"),
                "Process:p1": _mk_entity("Process", "p1", "/bin/bash", 10),
                "Process:p2": _mk_entity("Process", "p2", "/usr/bin/tar", 11),
                "File:/srv/biz/a.csv": _mk_entity("File", "/srv/biz/a.csv"),
                "File:/tmp/out": _mk_entity("File", "/tmp/out"),
                "File:/var/log/normal.log": _mk_entity("File", "/var/log/normal.log"),
                "File:/usr/bin/tar": _mk_entity("File", "/usr/bin/tar"),
                "Process:recon": _mk_entity("Process", "recon", "/usr/bin/id", 98),
                "Process:benign_p": _mk_entity("Process", "benign_p", "/usr/bin/cron", 99),
            },
            stats={},
        )
        nodes = {
            "net1@v0": _mk_node("net1@v0", "NetworkIn", "1.1.1.1:1234->2.2.2.2:80", 0),
            "n1@v0": _mk_node("n1@v0", "Process", "p1", 0),
            "n2@v0": _mk_node("n2@v0", "Process", "p2", 0),
            "n2@v1": _mk_node("n2@v1", "Process", "p2", 1),
            "nf@v0": _mk_node("nf@v0", "File", "/srv/biz/a.csv", 0),
            "no@v0": _mk_node("no@v0", "File", "/tmp/out", 0),
            "nlog@v0": _mk_node("nlog@v0", "File", "/var/log/normal.log", 0),
            "nbin@v0": _mk_node("nbin@v0", "File", "/usr/bin/tar", 0),
            "nrec@v0": _mk_node("nrec@v0", "Process", "recon", 0),
            "nb@v0": _mk_node("nb@v0", "Process", "benign_p", 0),
        }
        edges = {
            "op:0": _mk_edge("op:0", "net1@v0", "n1@v0", "op", "n2p", "accept", (90,), 900),
            "op:0b": _mk_edge("op:0b", "net1@v0", "n1@v0", "op", "n2p", "recv", (91,), 950),
            "op:1": _mk_edge("op:1", "n1@v0", "n2@v0", "op", "p2p", "exec", (100,), 1000),
            "op:2": _mk_edge("op:2", "nf@v0", "n2@v0", "op", "f2p", "read", (101,), 1100),
            "carry:1": _mk_edge("carry:1", "n2@v0", "n2@v1", "state_carry", "carry", "state_carry", (), 1150),
            "op:3": _mk_edge("op:3", "n2@v1", "no@v0", "op", "p2f", "write", (102,), 1200, is_poi=True),
            "op:4": _mk_edge("op:4", "n1@v0", "nrec@v0", "op", "p2p", "exec", (200,), 1300),
            "op:5": _mk_edge("op:5", "n2@v1", "nlog@v0", "op", "p2f", "write", (300,), 1400),
            "op:6": _mk_edge("op:6", "nb@v0", "no@v0", "op", "p2f", "write", (400,), 1500),
            "op:7": _mk_edge("op:7", "nbin@v0", "nb@v0", "op", "f2p", "exec", (500,), 1600),
        }
        out_edges: dict[str, list[str]] = {}
        in_edges: dict[str, list[str]] = {}
        for eid_k, ed in edges.items():
            out_edges.setdefault(ed.src_node_id, []).append(eid_k)
            in_edges.setdefault(ed.dst_node_id, []).append(eid_k)

        dag = VersionedDAG(
            scenario="demo",
            database="demo_v2",
            nodes=nodes,
            edges=edges,
            in_edges={k: tuple(v) for k, v in in_edges.items()},
            out_edges={k: tuple(v) for k, v in out_edges.items()},
            poi_edge_ids=("op:3",),
            poi_node_ids=("no@v0",),
            candidate_entry_ids=("net1@v0", "nf@v0", "nb@v0", "nbin@v0"),
            topo_order=tuple(nodes.keys()),
            stats={},
        )
        gt = PathGroundTruth(
            format_version=SUPPORTED_PATH_GT_VERSION,
            scenario="demo",
            poi=PoiSpec(102, "ProcessToFile", "write", "p2", "/tmp/out"),
            physical_breaks=(),
            true_paths=(
                TruePath(
                    path_id="P1",
                    role="primary",
                    name="primary",
                    description="accept -> exec -> write",
                    reachable_in_phase1_dag=True,
                    entry_event_id=90,
                    entry_category="test",
                    steps=(
                        PathStep("S01", "A1", "accept", "exact", (90,), "NetworkToProcess", ("accept",), "1.1.1.1:1234->2.2.2.2:80", "p1"),
                        PathStep("S02", "A1", "exec", "exact", (100,), "ProcessToProcess", ("exec",), "p1", "p2"),
                        PathStep("S03", "A1", "write", "exact", (102,), "ProcessToFile", ("write",), "p2", "/tmp/out"),
                    ),
                ),
                TruePath(
                    path_id="P2_aux",
                    role="auxiliary",
                    name="aux possible",
                    description="bulk read -> write",
                    reachable_in_phase1_dag=True,
                    entry_event_id=101,
                    entry_category="bulk",
                    steps=(
                        PathStep(
                            "S01",
                            "A2",
                            "bulk read",
                            "possible",
                            possible_rule=PossibleRule(
                                rel_full="FileToProcess",
                                actions=("read",),
                                src_key_prefixes=("/srv/biz/",),
                                dst_key_prefixes=("p2",),
                                matched_event_ids=(),
                            ),
                        ),
                        PathStep("S02", "A1", "write", "exact", (102,), "ProcessToFile", ("write",), "p2", "/tmp/out"),
                    ),
                ),
            ),
            reviewed_by_human=True,
        )
        tmp_dir = Path(tempfile.mkdtemp())
        sgt_path = tmp_dir / "demo.groundtruth.json"
        sgt_path.write_text(
            json.dumps({"attack_path": [{"id": "A_recon", "edges": [{"edge_key": "ProcessToProcess:200:exec"}]}]}),
            encoding="utf-8",
        )
        return dag, raw, gt, sgt_path

    def test_prop_labels_five_way_split_upstream_attack_state(self) -> None:
        dag, raw, gt, sgt_path = self._build_fixture()
        res = derive_edge_prop_labels(dag, raw, gt, subgraph_gt_path=sgt_path)
        self.assertEqual(res.positive_count, 4)
        self.assertEqual(res.primary_positive_count, 3)
        self.assertEqual(res.unknown_excluded_count, 2)
        self.assertEqual(res.confirmed_negative_count, 1)
        self.assertEqual(res.upstream_benign_excluded_count, 2)
        self.assertEqual(res.state_carry_skipped_count, 1)

        self.assertEqual(res.labels["op:0"].bucket, BUCKET_POSITIVE)
        self.assertEqual(res.labels["op:0b"].bucket, BUCKET_UNKNOWN_EXCLUDED)
        self.assertEqual(res.labels["op:2"].bucket, BUCKET_POSITIVE)
        self.assertEqual(res.labels["op:4"].bucket, BUCKET_UNKNOWN_EXCLUDED)
        self.assertEqual(res.labels["op:5"].bucket, BUCKET_CONFIRMED_NEGATIVE)
        self.assertTrue(res.labels["op:5"].upstream_in_attack_state)
        self.assertEqual(res.labels["op:6"].bucket, BUCKET_UPSTREAM_BENIGN_EXCLUDED)
        self.assertFalse(res.labels["op:6"].upstream_in_attack_state)
        self.assertEqual(res.labels["op:7"].bucket, BUCKET_UPSTREAM_BENIGN_EXCLUDED)
        self.assertEqual(res.labels["carry:1"].bucket, BUCKET_STATE_CARRY_SKIPPED)

    def test_two_stage_path_eval_metrics_hit10_and_reachability_stratification(self) -> None:
        _, raw, gt, _ = self._build_fixture()
        cands = [
            CandidatePath("C1_fp", 0.99, (300, 102)),
            CandidatePath("C2_aux", 0.95, (101, 102)),
            CandidatePath("C3_fp", 0.90, (400, 102)),
            CandidatePath("C4_fp", 0.85, (400, 102)),
            CandidatePath("C5_fp", 0.80, (400, 102)),
            CandidatePath("C6_primary", 0.70, (90, 100, 102)),
        ]
        ev1 = evaluate_scenario_paths(gt, cands, raw=raw, latency_s=0.12)
        self.assertTrue(ev1.primary_reachable_in_phase1_dag)
        self.assertTrue(ev1.primary_covered)
        self.assertFalse(ev1.hit_at_5_primary)
        self.assertTrue(ev1.hit_at_10_primary)
        self.assertTrue(ev1.hit_at_3_any)
        self.assertAlmostEqual(ev1.mrr_primary, 1.0 / 6.0)
        self.assertAlmostEqual(ev1.fp_rate_at_5, 4.0 / 5.0)
        self.assertAlmostEqual(ev1.fp_rate_at_10, 4.0 / 6.0)

        wrong = [CandidatePath("reversed", 1.0, (100, 90, 102)),
                 CandidatePath("not_terminal", 0.9, (90, 100, 102, 300))]
        self.assertFalse(evaluate_scenario_paths(gt, wrong, raw=raw).primary_covered)

        # 空候选边界测试
        ev_empty = evaluate_scenario_paths(gt, [], raw=raw, latency_s=0.01)
        self.assertFalse(ev_empty.primary_covered)
        self.assertFalse(ev_empty.hit_at_10_any)
        self.assertEqual(ev_empty.mrr_primary, 0.0)

        # 显式物理断链场景（主路径在阶段一 DAG 可达）
        gt_broken = PathGroundTruth(
            format_version=gt.format_version,
            scenario="demo_broken",
            poi=gt.poi,
            physical_breaks=(PhysicalBreak("B1", "A1", "A2", "disconnected_session"),),
            true_paths=gt.true_paths[:1],
            reviewed_by_human=True,
        )
        ev2 = evaluate_scenario_paths(gt_broken, [CandidatePath("C1", 0.9, (90, 100, 102))], raw=raw, latency_s=0.08)

        # 无 physical_breaks 但主路径在阶段一 DAG 不可达的场景（不应混入 complete_no_break）
        p1_unreach = TruePath(
            path_id="P1_unreach",
            role="primary",
            name="unreachable",
            description="not reachable in phase1 dag",
            reachable_in_phase1_dag=False,
            entry_event_id=90,
            entry_category="test",
            steps=gt.true_paths[0].steps,
        )
        gt_unreach = PathGroundTruth(
            format_version=gt.format_version,
            scenario="demo_unreach",
            poi=gt.poi,
            physical_breaks=(),
            true_paths=(p1_unreach,),
            reviewed_by_human=True,
        )
        ev3 = evaluate_scenario_paths(gt_unreach, [], raw=raw, latency_s=0.02)
        self.assertFalse(ev3.primary_reachable_in_phase1_dag)

        strat = summarize_with_break_stratification([ev1, ev2, ev3])
        self.assertEqual(strat["all"].num_scenarios, 3)
        self.assertEqual(strat["complete_no_break"].num_scenarios, 1)
        self.assertEqual(strat["with_physical_break"].num_scenarios, 1)
        self.assertEqual(strat["unreachable_in_phase1_dag"].num_scenarios, 1)
        self.assertEqual(strat["restricted_or_broken"].num_scenarios, 2)
        self.assertAlmostEqual(strat["complete_no_break"].hit_at_10_primary, 1.0)
        self.assertAlmostEqual(strat["with_physical_break"].hit_at_1_primary, 1.0)
        self.assertAlmostEqual(strat["unreachable_in_phase1_dag"].hit_at_10_primary, 0.0)

    def test_exact_step_checks_the_relation_used_by_the_candidate(self) -> None:
        dag, raw, gt, _ = self._build_fixture()
        events = {ev.event_id: ev for ev in raw.events}
        wrong_exec = replace(events[100], id="other:100", rel_full="FileToProcess", src_kind="File", src_key="/tmp/p")
        raw = replace(raw, events=(*raw.events, wrong_exec))
        paths = (CandidatePath("wrong", 1.0, (90, 100, 102), ("op:0", "op:1", "op:3")),)
        edges = dict(dag.edges)
        for oid, ev in (("op:0", events[90]), ("op:1", wrong_exec), ("op:3", events[102])):
            edges[oid] = replace(edges[oid], raw_event_ids=(ev.id,))
        self.assertFalse(evaluate_scenario_paths(gt, paths, raw=raw, dag=replace(dag, edges=edges)).primary_covered)
        edges["op:1"] = replace(edges["op:1"], raw_event_ids=(events[100].id,))
        self.assertTrue(evaluate_scenario_paths(gt, paths, raw=raw, dag=replace(dag, edges=edges)).primary_covered)

    def test_phase1_cache_invalidates_each_input_and_code_revision(self) -> None:
        dag, raw, gt, _ = self._build_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = tuple(root / name for name in ("events.json.gz", "path.json", "subgraph.json"))
            for path in inputs:
                path.write_text("original", encoding="utf-8")
            cache = root / "cache"
            with (
                patch.object(run_phase3, "load_scenario_events", return_value=raw) as load,
                patch.object(run_phase3, "preprocess_scenario"),
                patch.object(run_phase3, "build_versioned_dag", return_value=dag),
                patch.object(run_phase3, "load_path_gt", return_value=gt),
                patch.object(run_phase3, "derive_edge_prop_labels", return_value={}),
            ):
                self.assertFalse(run_phase3._load_phase1_inputs(*inputs, cache, "code-a")[1])
                self.assertTrue(run_phase3._load_phase1_inputs(*inputs, cache, "code-a")[1])
                for path in inputs:
                    path.write_text("changed!", encoding="utf-8")
                    self.assertFalse(run_phase3._load_phase1_inputs(*inputs, cache, "code-a")[1])
                self.assertFalse(run_phase3._load_phase1_inputs(*inputs, cache, "code-b")[1])
                self.assertFalse(run_phase3._load_phase1_inputs(*inputs, None, "code-b")[1])
                self.assertEqual(load.call_count, 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
