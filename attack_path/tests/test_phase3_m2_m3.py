"""第三阶段模块二（特征提取）与模块三（参数估计）单元测试。"""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path.dag import LogicEdge, VersionNode, VersionedDAG
from attack_path.features import (
    FEATURE_DIM,
    BackgroundProfile,
    extract_edge_feature,
    extract_node_observation,
)
from attack_path.params import fit_bn_parameters
from attack_path.prop_labels import (
    BUCKET_CONFIRMED_NEGATIVE,
    BUCKET_POSITIVE,
    EdgePropLabel,
    ScenarioPropLabels,
)


def _mk_node(nid: str, kind: str, key: str) -> VersionNode:
    return VersionNode(nid, f"{kind}:{key}", kind, key, 0, 0, 0)


def _mk_edge(
    eid: str, src: str, dst: str, rel: str, act: str, ns: int,
    conf: int = 1, unexcl: int = 0, llm: tuple[str, ...] = ("all",),
    rag_lr: float = 0.0, bundle_id: str = "",
) -> LogicEdge:
    rag = ({"motif_id": "m1", "weighted_lr": rag_lr, "precision": 0.9},) if rag_lr > 0 else ()
    return LogicEdge(
        edge_id=eid,
        src_node_id=src,
        dst_node_id=dst,
        edge_kind="op",
        rel=rel,
        primary_action=act,
        actions=(act,),
        raw_event_ids=(f"{rel}:1:{act}",),
        kernel_event_ids=(1,),
        paired_kernel_event_ids=(),
        event_count=1,
        start_ns=ns,
        end_ns=ns,
        last_folded_ns=ns,
        is_poi=False,
        confirmed_count=conf,
        unexcluded_count=unexcl,
        verdicts=("all",) if conf else ("unexcluded",),
        bundle_triples=(),
        decision_sources=("llm_all",) if conf else ("unexcluded_kept",),
        llm_verdicts=llm,
        llm_bundle_ids=(bundle_id,) if bundle_id else (),
        llm_bundle_levels=(1,) if bundle_id else (),
        llm_bundle_sizes=(3,) if bundle_id else (),
        rag_rules=rag,
        syscalls=(act,),
        effects=("success",),
        total_bytes=4096,
    )


class TestPhase3M2M3(unittest.TestCase):
    def test_feature_extraction_and_parameter_fitting(self) -> None:
        nodes = {
            "p1@v0": _mk_node("p1@v0", "Process", "/bin/bash"),
            "f_evil@v0": _mk_node("f_evil@v0", "File", "/tmp/evil.sh"),
            "f_lib@v0": _mk_node("f_lib@v0", "File", "/usr/lib/x86_64/libc.so.6"),
            "p2@v0": _mk_node("p2@v0", "Process", "/usr/bin/curl"),
        }
        edges = {
            "op:pos1": _mk_edge("op:pos1", "p1@v0", "f_evil@v0", "p2f", "file_write", 100, conf=1, llm=("all",), rag_lr=15.0, bundle_id="b1"),
            "op:pos2": _mk_edge("op:pos2", "f_evil@v0", "p2@v0", "f2p", "exec", 200, conf=1, llm=("all",), rag_lr=12.0, bundle_id="b1"),
            "op:neg1": _mk_edge("op:neg1", "f_lib@v0", "p2@v0", "f2p", "mmap_read", 150, conf=0, unexcl=1, llm=("skipped",), rag_lr=0.0),
        }
        dag = VersionedDAG(
            scenario="demo", database="demo_v2", nodes=nodes, edges=edges,
            in_edges={"f_evil@v0": ("op:pos1",), "p2@v0": ("op:pos2", "op:neg1")},
            out_edges={"p1@v0": ("op:pos1",), "f_evil@v0": ("op:pos2",), "f_lib@v0": ("op:neg1",)},
            poi_edge_ids=("op:pos2",), poi_node_ids=("p2@v0",), candidate_entry_ids=("p1@v0", "f_lib@v0"),
            topo_order=("p1@v0", "f_evil@v0", "f_lib@v0", "p2@v0"), stats={},
        )
        pl = ScenarioPropLabels(
            scenario="demo",
            labels={
                "op:pos1": EdgePropLabel("op:pos1", BUCKET_POSITIVE, 1, True),
                "op:pos2": EdgePropLabel("op:pos2", BUCKET_POSITIVE, 1, True),
                "op:neg1": EdgePropLabel("op:neg1", BUCKET_CONFIRMED_NEGATIVE, 0, True),
            },
            positive_count=2,
            primary_positive_count=2,
            confirmed_negative_count=1,
            upstream_benign_excluded_count=0,
            unknown_excluded_count=0,
            state_carry_skipped_count=0,
        )
        ef = extract_edge_feature(dag, edges["op:pos1"])
        self.assertEqual(len(ef.vec), FEATURE_DIM)
        self.assertEqual(ef.op_type, "p2f:write")

        params = fit_bn_parameters([(dag, pl)])
        q_pos = params.predict_q(dag, edges["op:pos2"])
        q_neg = params.predict_q(dag, edges["op:neg1"])
        self.assertGreater(q_pos, q_neg)

        obs_pos = extract_node_observation(dag, edges["op:pos1"], params.bg_profile)
        obs_neg = extract_node_observation(dag, edges["op:neg1"], params.bg_profile)
        self.assertEqual(obs_pos.bundle_id, "b1")
        ll0_p, ll1_p = params.node_log_likelihoods(obs_pos, use_chain_rule=True, bundle_weight=0.5)
        ll0_n, ll1_n = params.node_log_likelihoods(obs_neg, use_chain_rule=True, bundle_weight=1.0)
        self.assertGreater(ll1_p - ll0_p, ll1_n - ll0_n)


if __name__ == "__main__":
    unittest.main(verbosity=2)
