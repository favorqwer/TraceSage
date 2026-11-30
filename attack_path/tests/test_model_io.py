"""模型参数落盘保存、加载及独立查路径流程单元测试。"""
from __future__ import annotations

import ast
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path import infer as infer_mod  # noqa: E402
from attack_path.bn_inference import BNInferenceConfig, run_bn_inference  # noqa: E402
from attack_path.candidate_paths import generate_candidate_paths  # noqa: E402
from attack_path.dag import VersionedDAG  # noqa: E402
from attack_path.loader import RawEvent, ScenarioEvents  # noqa: E402
from attack_path.params import fit_bn_parameters, load_bn_params, save_bn_params  # noqa: E402
from attack_path.prop_labels import (  # noqa: E402
    BUCKET_CONFIRMED_NEGATIVE,
    BUCKET_POSITIVE,
    EdgePropLabel,
    ScenarioPropLabels,
)
from attack_path.tests.test_bn_inference import _edge, _node  # noqa: E402


def _build_demo_dag_and_labels() -> tuple[VersionedDAG, ScenarioPropLabels]:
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
        scenario="demo_io",
        database="demo_v2",
        nodes=nodes,
        edges=edges,
        in_edges={k: tuple(v) for k, v in in_e.items()},
        out_edges={k: tuple(v) for k, v in out_e.items()},
        poi_edge_ids=("op:poi",),
        poi_node_ids=("out@v0",),
        candidate_entry_ids=("net@v0", "f_lib@v0"),
        topo_order=("net@v0", "p1@v0", "f_evil@v0", "f_lib@v0", "p2@v0", "out@v0"),
        stats={},
    )
    pl = ScenarioPropLabels(
        scenario="demo_io",
        labels={
            "op:1": EdgePropLabel("op:1", BUCKET_POSITIVE, 1, True),
            "op:2": EdgePropLabel("op:2", BUCKET_POSITIVE, 1, True),
            "op:3": EdgePropLabel("op:3", BUCKET_POSITIVE, 1, True),
            "op:poi": EdgePropLabel("op:poi", BUCKET_POSITIVE, 1, True),
            "op:bg": EdgePropLabel("op:bg", BUCKET_CONFIRMED_NEGATIVE, 0, True),
        },
        positive_count=4,
        primary_positive_count=4,
        confirmed_negative_count=1,
        upstream_benign_excluded_count=0,
        unknown_excluded_count=0,
        state_carry_skipped_count=0,
    )
    return dag, pl


class TestModelIO(unittest.TestCase):
    def test_save_and_load_roundtrip_preserves_weights_and_inference(self) -> None:
        dag, pl = _build_demo_dag_and_labels()
        params = fit_bn_parameters([(dag, pl)])
        gen_orig = generate_candidate_paths(dag, params=params)
        inf_orig = run_bn_inference(
            dag, gen_orig.event_graph, gen_orig.candidates, params,
            config=BNInferenceConfig(method="exact", scoring_mode="bn_posterior"),
        )

        with TemporaryDirectory() as tmp_dir:
            for ext in ("model.json", "model.json.gz"):
                model_path = Path(tmp_dir) / ext
                save_bn_params(params, model_path, metadata={"training_scenarios": ["demo_io"], "threads": 1})
                loaded = load_bn_params(model_path)

                self.assertEqual(loaded.op_types, params.op_types)
                self.assertEqual(loaded.theta_by_op, params.theta_by_op)
                self.assertEqual(loaded.beta, params.beta)
                self.assertEqual(loaded.p_a_given_x, params.p_a_given_x)
                self.assertEqual(loaded.p_h_given_ax, params.p_h_given_ax)
                self.assertEqual(loaded.p_s_given_ahx, params.p_s_given_ahx)
                self.assertEqual(loaded.p_h_given_x, params.p_h_given_x)
                self.assertEqual(loaded.p_s_given_x, params.p_s_given_x)
                self.assertEqual(loaded.leak_by_category, params.leak_by_category)
                self.assertEqual(loaded.bg_profile.total, params.bg_profile.total)
                self.assertEqual(loaded.bg_profile.counts, params.bg_profile.counts)
                self.assertEqual(loaded.mlp_op_to_idx, params.mlp_op_to_idx)
                self.assertEqual(loaded.mlp_b2, params.mlp_b2)
                self.assertEqual(loaded.prop_b2, params.prop_b2)
                self.assertEqual(loaded.fit_stats, params.fit_stats)
                self.assertEqual(loaded.metadata["training_scenarios"], ["demo_io"])

                for attr in ("mlp_w1", "mlp_b1", "mlp_w2", "prop_w1", "prop_b1", "prop_w2"):
                    self.assertTrue(np.array_equal(getattr(loaded, attr), getattr(params, attr)), msg=attr)

                gen_loaded = generate_candidate_paths(dag, params=loaded)
                inf_loaded = run_bn_inference(
                    dag, gen_loaded.event_graph, gen_loaded.candidates, loaded,
                    config=BNInferenceConfig(method="exact", scoring_mode="bn_posterior"),
                )
                self.assertEqual(
                    [(sp.rank, sp.candidate.op_edge_ids, sp.composite_score, sp.posterior_prob) for sp in inf_loaded.scored_paths],
                    [(sp.rank, sp.candidate.op_edge_ids, sp.composite_score, sp.posterior_prob) for sp in inf_orig.scored_paths],
                )

    def test_infer_module_has_no_training_or_groundtruth_imports(self) -> None:
        source = (REPO_ROOT / "attack_path" / "infer.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
                imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        forbidden = (
            "attack_path.path_gt",
            "attack_path.prop_labels",
            "attack_path.eval_paths",
            "attack_path.params.fit_bn_parameters",
        )
        for mod in forbidden:
            self.assertNotIn(mod, imported)

    def test_override_poi_events_validation(self) -> None:
        ev = RawEvent(
            id="p2f:1:file_write", event_id=1, rel="p2f", rel_full="p2f", action="file_write",
            syscall="write", start_ns=10, end_ns=10, result=1, bytes=10, effect="success",
            src_kind="Process", src_key="p", src_host="h", src_file_type=None,
            dst_kind="File", dst_key="/tmp/a", dst_host="h", dst_file_type="file",
            agg_edge_index=0, report_status="confirmed", verdict="all", verdict_reason="",
            origin="llm", edge_class="op", reason="", bundle_triple=("", "", ""),
        )
        raw = ScenarioEvents("demo", "demo_v2", ("p2f:1:file_write",), (ev,), {}, {})
        updated = infer_mod._override_poi_events(raw, ["p2f:1:file_write"])
        self.assertEqual(updated.poi_events, ("p2f:1:file_write",))
        with self.assertRaises(ValueError):
            infer_mod._override_poi_events(raw, ["missing:99:write"])

    def test_fit_bn_parameters_accepts_custom_mlp_maxiter(self) -> None:
        dag, pl = _build_demo_dag_and_labels()
        params = fit_bn_parameters([(dag, pl)], full_mlp_maxiter=50, prop_mlp_maxiter=40)
        self.assertIsNotNone(params.mlp_w1)
        self.assertIsNotNone(params.prop_w1)
