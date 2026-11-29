"""第三阶段模块四单元测试：校验精确推理与近似重要性采样在联合后验 S(p_k) 上的一致性（问题 23）。"""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path.dag import LogicEdge, VersionNode, VersionedDAG
from attack_path.bn_inference import BNInferenceConfig, infer_full_dag_bn_posteriors, run_bn_inference
from attack_path.candidate_paths import generate_candidate_paths
from attack_path.params import fit_bn_parameters
from attack_path.prop_labels import (
    BUCKET_CONFIRMED_NEGATIVE,
    BUCKET_POSITIVE,
    EdgePropLabel,
    ScenarioPropLabels,
)


def _node(nid: str, kind: str, key: str, is_entry: bool = False, is_poi: bool = False) -> VersionNode:
    return VersionNode(nid, f"{kind}:{key}", kind, key, 0, 0, 0, is_poi_target=is_poi, is_candidate_entry=is_entry)


def _edge(
    eid: str, src: str, dst: str, rel: str, act: str, keid: int, ns: int,
    conf: int = 1, unexcl: int = 0, llm: tuple[str, ...] = ("all",), rag_lr: float = 0.0, is_poi: bool = False,
) -> LogicEdge:
    rag = ({"motif_id": "m1", "weighted_lr": rag_lr, "precision": 0.9},) if rag_lr > 0 else ()
    return LogicEdge(
        edge_id=eid, src_node_id=src, dst_node_id=dst, edge_kind="op", rel=rel,
        primary_action=act, actions=(act,), raw_event_ids=(f"{rel}:{keid}:{act}",),
        kernel_event_ids=(keid,), paired_kernel_event_ids=(), event_count=1,
        start_ns=ns, end_ns=ns, last_folded_ns=ns, is_poi=is_poi,
        confirmed_count=conf, unexcluded_count=unexcl, verdicts=("all",) if conf else ("unexcluded",),
        bundle_triples=(), decision_sources=("llm_all",) if conf else ("unexcluded_kept",),
        llm_verdicts=llm, llm_bundle_ids=(), llm_bundle_levels=(), llm_bundle_sizes=(),
        rag_rules=rag, syscalls=(act,), effects=("success",), total_bytes=1024,
    )


class TestBNInference(unittest.TestCase):
    def test_exact_vs_importance_sampling_consistency_and_attack_path_ranks_first(self) -> None:
        # 构造共享终点的两条路径：
        # 攻击链：net -> p1 -> /tmp/evil.sh -> p2 -> poi（高证据）
        # 干扰链：/usr/lib/libc.so -> p2 -> poi（无规则、未确认）
        nodes = {
            "net@v0": _node("net@v0", "NetworkIn", "1.2.3.4:80->5.6.7.8:80", is_entry=True),
            "p1@v0": _node("p1@v0", "Process", "/bin/bash"),
            "f_evil@v0": _node("f_evil@v0", "File", "/tmp/evil.sh"),
            "f_lib@v0": _node("f_lib@v0", "File", "/usr/lib/libc.so", is_entry=True),
            "p2@v0": _node("p2@v0", "Process", "/usr/bin/curl"),
            "out@v0": _node("out@v0", "File", "/srv/data/README.txt", is_poi=True),
        }
        edges = {
            "op:1": _edge("op:1", "net@v0", "p1@v0", "n2p", "net_recv", 10, 100, conf=1, llm=("all",), rag_lr=12.0),
            "op:2": _edge("op:2", "p1@v0", "f_evil@v0", "p2f", "file_write", 20, 200, conf=1, llm=("all",), rag_lr=15.0),
            "op:3": _edge("op:3", "f_evil@v0", "p2@v0", "f2p", "exec", 30, 300, conf=1, llm=("all",), rag_lr=14.0),
            "op:bg": _edge("op:bg", "f_lib@v0", "p2@v0", "f2p", "mmap_read", 35, 250, conf=0, unexcl=1, llm=("skipped",), rag_lr=0.0),
            "op:poi": _edge("op:poi", "p2@v0", "out@v0", "p2f", "file_write", 40, 400, conf=1, llm=("all",), rag_lr=20.0, is_poi=True),
        }
        in_e: dict[str, list[str]] = {}
        out_e: dict[str, list[str]] = {}
        for k, ed in edges.items():
            out_e.setdefault(ed.src_node_id, []).append(k)
            in_e.setdefault(ed.dst_node_id, []).append(k)

        dag = VersionedDAG(
            scenario="demo_bn", database="demo_v2", nodes=nodes, edges=edges,
            in_edges={k: tuple(v) for k, v in in_e.items()},
            out_edges={k: tuple(v) for k, v in out_e.items()},
            poi_edge_ids=("op:poi",), poi_node_ids=("out@v0",),
            candidate_entry_ids=("net@v0", "f_lib@v0"),
            topo_order=("net@v0", "p1@v0", "f_evil@v0", "f_lib@v0", "p2@v0", "out@v0"),
            stats={},
        )
        pl = ScenarioPropLabels(
            scenario="demo_bn",
            labels={
                "op:1": EdgePropLabel("op:1", BUCKET_POSITIVE, 1, True),
                "op:2": EdgePropLabel("op:2", BUCKET_POSITIVE, 1, True),
                "op:3": EdgePropLabel("op:3", BUCKET_POSITIVE, 1, True),
                "op:poi": EdgePropLabel("op:poi", BUCKET_POSITIVE, 1, True),
                "op:bg": EdgePropLabel("op:bg", BUCKET_CONFIRMED_NEGATIVE, 0, True),
            },
            positive_count=4, primary_positive_count=4, confirmed_negative_count=1,
            upstream_benign_excluded_count=0, unknown_excluded_count=0, state_carry_skipped_count=0,
        )
        params = fit_bn_parameters([(dag, pl)])
        gen = generate_candidate_paths(dag)
        self.assertEqual(len(gen.candidates), 2)

        res_exact = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(method="exact"),
        )
        res_is = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(method="importance_sampling", num_samples=5000, seed=7),
        )
        # 1. 攻击链均排第 1
        self.assertEqual(res_exact.scored_paths[0].candidate.entry_node_id, "net@v0")
        self.assertEqual(res_is.scored_paths[0].candidate.entry_node_id, "net@v0")
        # 2. 精确推理与近似重要性采样的 S(p_k) 数值误差 < 0.025
        exact_map = {sp.candidate.candidate_id: sp.posterior_prob for sp in res_exact.scored_paths}
        is_map = {sp.candidate.candidate_id: sp.posterior_prob for sp in res_is.scored_paths}
        res_gibbs = run_bn_inference(
            dag, gen.event_graph, gen.candidates, params,
            config=BNInferenceConfig(method="gibbs", seed=7),
        )
        self.assertEqual(res_gibbs.scored_paths[0].candidate.entry_node_id, "net@v0")
        gibbs_map = {sp.candidate.candidate_id: sp.posterior_prob for sp in res_gibbs.scored_paths}
        for cid in exact_map:
            self.assertAlmostEqual(exact_map[cid], is_map[cid], delta=0.025)
            self.assertAlmostEqual(exact_map[cid], gibbs_map[cid], delta=0.025)
        # 3. 校验三套引擎边传播联合后验 P(Z_{uv}=1 | O, X_poi=1) 一致性（误差 < 0.025）
        self.assertTrue(len(res_exact.edge_marginals) > 0)
        for ek, ev_exact in res_exact.edge_marginals.items():
            self.assertAlmostEqual(ev_exact, res_is.edge_marginals[ek], delta=0.025)
            self.assertAlmostEqual(ev_exact, res_gibbs.edge_marginals[ek], delta=0.025)
        # 4. 校验 X_poi = 1 硬证据钳制与全图信念传播方向正确性
        self.assertAlmostEqual(res_exact.node_marginals["op:poi"], 1.0, places=6)
        self.assertAlmostEqual(res_gibbs.node_marginals["op:poi"], 1.0, places=6)
        bp = infer_full_dag_bn_posteriors(dag, "op:poi", params)
        self.assertGreater(bp.op_posteriors["op:2"], bp.op_posteriors["op:bg"])
        self.assertGreater(bp.op_posteriors["op:1"], bp.op_posteriors["op:bg"])

    def test_dataflow_write_exec_outranks_metadata_chmod_exec_on_same_file(self) -> None:
        # 同文件实体上存在两条对称入口支路：一条先 write 再 exec，一条仅 chmod 再 exec
        nodes = {
            "net_w@v0": _node("net_w@v0", "NetworkIn", "1.2.3.4:1001->5.6.7.8:80", is_entry=True),
            "net_c@v0": _node("net_c@v0", "NetworkIn", "1.2.3.4:1002->5.6.7.8:80", is_entry=True),
            "pw@v0": _node("pw@v0", "Process", "/bin/sh"),
            "pc@v0": _node("pc@v0", "Process", "/bin/sh"),
            "f_sh@v0": _node("f_sh@v0", "File", "/var/tmp/run.sh"),
            "p_run@v0": _node("p_run@v0", "Process", "/var/tmp/run.sh"),
            "out@v0": _node("out@v0", "File", "/srv/secret.dat", is_poi=True),
        }
        edges = {
            "op:w0": _edge("op:w0", "net_w@v0", "pw@v0", "n2p", "net_recv", 10, 100, conf=1, rag_lr=10.0),
            "op:w1": _edge("op:w1", "pw@v0", "f_sh@v0", "p2f", "write", 11, 200, conf=2, rag_lr=12.0),
            "op:c0": _edge("op:c0", "net_c@v0", "pc@v0", "n2p", "net_recv", 12, 100, conf=1, rag_lr=10.0),
            "op:c1": _edge("op:c1", "pc@v0", "f_sh@v0", "p2f", "chmod", 13, 210, conf=1, rag_lr=12.0),
            "op:ex": _edge("op:ex", "f_sh@v0", "p_run@v0", "f2p", "exec", 14, 300, conf=1, rag_lr=14.0),
            "op:poi": _edge("op:poi", "p_run@v0", "out@v0", "p2f", "write", 15, 400, conf=1, rag_lr=18.0, is_poi=True),
        }
        in_e: dict[str, list[str]] = {}
        out_e: dict[str, list[str]] = {}
        for k, ed in edges.items():
            out_e.setdefault(ed.src_node_id, []).append(k)
            in_e.setdefault(ed.dst_node_id, []).append(k)

        dag = VersionedDAG(
            scenario="demo_df", database="demo_v2", nodes=nodes, edges=edges,
            in_edges={k: tuple(v) for k, v in in_e.items()},
            out_edges={k: tuple(v) for k, v in out_e.items()},
            poi_edge_ids=("op:poi",), poi_node_ids=("out@v0",),
            candidate_entry_ids=("net_w@v0", "net_c@v0"),
            topo_order=("net_w@v0", "net_c@v0", "pw@v0", "pc@v0", "f_sh@v0", "p_run@v0", "out@v0"),
            stats={},
        )
        pl = ScenarioPropLabels(
            scenario="demo_df",
            labels={
                "op:w0": EdgePropLabel("op:w0", BUCKET_POSITIVE, 1, True),
                "op:w1": EdgePropLabel("op:w1", BUCKET_POSITIVE, 1, True),
                "op:ex": EdgePropLabel("op:ex", BUCKET_POSITIVE, 1, True),
                "op:poi": EdgePropLabel("op:poi", BUCKET_POSITIVE, 1, True),
                "op:c0": EdgePropLabel("op:c0", BUCKET_CONFIRMED_NEGATIVE, 0, True),
                "op:c1": EdgePropLabel("op:c1", BUCKET_CONFIRMED_NEGATIVE, 0, True),
            },
            positive_count=4, primary_positive_count=4, confirmed_negative_count=2,
            upstream_benign_excluded_count=0, unknown_excluded_count=0, state_carry_skipped_count=0,
        )
        params = fit_bn_parameters([(dag, pl)])
        gen = generate_candidate_paths(dag)
        self.assertEqual(len(gen.candidates), 2)
        res = run_bn_inference(dag, gen.event_graph, gen.candidates, params, config=BNInferenceConfig(method="exact"))
        self.assertEqual(res.scored_paths[0].candidate.entry_node_id, "net_w@v0")
        self.assertTrue(BNInferenceConfig().bundle_dedup)


if __name__ == "__main__":
    unittest.main(verbosity=2)
