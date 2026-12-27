"""验证 TSGSource 离线闭包、离线 POI 定位与本地规则知识库零 Neo4j 检索。"""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from causal import traversal as C  # noqa: E402
from causal.builder import fold, seed_events  # noqa: E402
from causal.builder import _anchor_triples  # noqa: E402
from causal.tsg_source import TSGSource  # noqa: E402
from rule_engine import SCHEMA_VERSION, UnifiedRuleKB  # noqa: E402
import config_loader as cfg  # noqa: E402

if str(cfg.REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(cfg.REPO_ROOT))
from parser.tsg_format import TSGWriter  # noqa: E402


class TSGOfflineTests(unittest.TestCase):
    def test_tsg_source_closure_and_poi_zero_neo4j(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tsg_path = Path(tmp) / "unit.tsg"
            w = TSGWriter(tsg_path, scenario="unit", database="unit-v2")
            w.add_vertex("Process", "h1|host|1|10", {
                "content": "/p1", "host_id": "h1", "container_id": "host",
                "pid": 1, "ppid": 0, "exepath": "/p1", "args": "/p1 -x",
            })
            w.add_vertex("Process", "h1|host|2|20", {
                "content": "/p2", "host_id": "h1", "container_id": "host",
                "pid": 2, "ppid": 1, "exepath": "/p2", "args": "/p2",
            })
            w.add_vertex("File", "/f", {"content": "/f", "host_id": "h1", "container_id": "host", "file_type": "file"})
            w.add_vertex("File", "/proc/1/limits", {"content": "/proc/1/limits", "host_id": "h1", "file_type": "file"})
            w.add_vertex("File", "/out", {"content": "/out", "host_id": "h1", "container_id": "host", "file_type": "file"})
            w.add_vertex("Network", "10.0.0.1:1->10.0.0.2:2", {
                "content": "10.0.0.1:1->10.0.0.2:2", "host_id": "h1", "protocol": "tcp",
            })

            w.add_edge(rel="p2p", src_kind="Process", src_key="h1|host|1|10",
                       dst_kind="Process", dst_key="h1|host|2|20",
                       event_id=1, start_ns=20, end_ns=21, syscall="clone", action="clone", result=0)
            w.add_edge(rel="p2f", src_kind="Process", src_key="h1|host|2|20",
                       dst_kind="File", dst_key="/f",
                       event_id=2, start_ns=40, end_ns=40, syscall="write", action="write", result=10)
            w.add_edge(rel="f2p", src_kind="File", src_key="/f",
                       dst_kind="Process", dst_key="h1|host|1|10",
                       event_id=3, start_ns=100, end_ns=105, syscall="read", action="read", result=7)
            w.add_edge(rel="p2f", src_kind="Process", src_key="h1|host|1|10",
                       dst_kind="File", dst_key="/out",
                       event_id=4, start_ns=120, end_ns=122, syscall="write", action="write", result=5)
            w.add_edge(rel="f2p", src_kind="File", src_key="/proc/1/limits",
                       dst_kind="Process", dst_key="h1|host|1|10",
                       event_id=5, start_ns=110, end_ns=111, syscall="read", action="read", result=4)
            w.finish()

            src = TSGSource(tsg_path)
            try:
                pois = src.find_poi(kind="file", rel="p2f", syscall="write", key="/out")
                self.assertEqual([r["event_id"] for r in pois], [4])
                self.assertEqual(src.parent_of_process("h1|host|2|20"), "h1|host|1|10")
                self.assertEqual(src.network_protocols(), {"10.0.0.1:1->10.0.0.2:2": "tcp"})
                self.assertEqual(src.process_info("h1|host|1|10")["args"], "/p1 -x")

                seed = C.Event(
                    event_id=4, rel="p2f", syscall="write", bytes=5, start=120, end=122,
                    pid="h1|host|1|10", owner="/p1", other="/out", other_label="File",
                    effect="success", action="write", result=5, src_host="h1", dst_host="h1",
                )
                res = C.run_closure(src, [seed], poi_t0=120)
                eids = {e.event_id for e in res["events"]}
                self.assertEqual(eids, {1, 2, 3, 4, 5})
                self.assertGreaterEqual(sum(src.nondelivery_not_expanded.values()), 1)

                poi = SimpleNamespace(kind="Process", rel="p2p")
                rows = src.find_poi(kind=poi.kind, rel=poi.rel, syscall="clone", key="h1|host|2|20", event_id=1)
                deps = SimpleNamespace(record=SimpleNamespace(poi_rows=rows), scenario=SimpleNamespace(poi=poi))
                process_seed, = seed_events(deps)
                self.assertEqual((process_seed.pid, process_seed.other_process_id), ("h1|host|2|20", "h1|host|1|10"))
                result = C.run_closure(src, [process_seed], poi_t0=20)
                anchor, = [edge for edge in fold(result["rows"], by_instance=True).edges if 1 in edge.event_ids]
                self.assertEqual((anchor.src, anchor.syscall, anchor.dst), ("/p1", "clone", "/p2"))
                self.assertEqual([anchor.candidate_key], _anchor_triples(deps, by_instance=True))
            finally:
                src.close()

    def test_unified_rule_kb_loader_zero_neo4j(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            kb_path = Path(tmp) / "knowledge_base.json"
            payload = {
                "schema_version": SCHEMA_VERSION,
                "leave_one_out": False,
                "source_scenarios": ["src_a", "src_b"],
                "attack_motifs_2hop": [{
                    "motif_id": "M2_unit001",
                    "direction": "F2",
                    "hop1": ["P:net_proc:mut", "WRITE", "F:tmp:W"],
                    "hop2": ["P:net_proc:mut", "EXEC", "F:tmp:W"],
                    "attack_hits": 12,
                    "background_hits": 1,
                    "precision": 0.9231,
                    "llr": 3.4,
                    "support_scenarios": 2,
                }],
                "benign_patterns_1hop": [{
                    "rule_id": "BEN_unit001",
                    "sig1": ["F:shlib:R", "READ", "P:tool:ro"],
                    "attack_hits": 0,
                    "background_hits": 200,
                    "support_scenarios": 4,
                }],
                "prior_stats_1hop": [{
                    "sig1": ["F:etc_cfg:R", "READ", "P:tool:ro"],
                    "attack_hits": 0,
                    "background_hits": 120,
                    "support_bg_scenarios": 4,
                }],
            }
            kb_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

            kb = UnifiedRuleKB(kb_path=kb_path, kb_mode="full")
            self.assertEqual(len(kb.attack_motifs_2hop), 1)
            self.assertEqual(len(kb.benign_patterns_1hop), 1)
            self.assertTrue(kb.check_in_sample("src_a"))
            self.assertFalse(kb.check_in_sample("unseen_new_dataset_scene"))

            kb_univ = UnifiedRuleKB(kb_path=kb_path, kb_mode="universal")
            self.assertEqual(len(kb_univ.attack_motifs_2hop), 0)
            self.assertFalse(kb_univ.check_in_sample("src_a"))

    def test_find_forward_seeds_fast_probe_matches_expand_process_exactly(self) -> None:
        """验证 TSGSource.last_process_sensitive_start 快速路径与原 expand_process 路径返回的前向种子 100% 一致。"""
        with tempfile.TemporaryDirectory() as tmp:
            tsg_path = Path(tmp) / "fwd.tsg"
            w = TSGWriter(tsg_path, scenario="fwd", database="fwd-v2")
            w.add_vertex("Process", "h1|host|1|10", {"content": "/writer", "host_id": "h1", "pid": 1, "ppid": 0})
            w.add_vertex("File", "/shared/data.txt", {"content": "/shared/data.txt", "host_id": "h1", "file_type": "file"})
            w.add_vertex("File", "/tmp/out", {"content": "/tmp/out", "host_id": "h1", "file_type": "file"})
            w.add_edge(rel="p2f", src_kind="Process", src_key="h1|host|1|10",
                       dst_kind="File", dst_key="/shared/data.txt",
                       event_id=1, start_ns=100, end_ns=101, syscall="write", action="write", result=64)

            eid = 2
            # 构造 15 个外部读者进程，统一校验读后存在对外状态变更（写/发/派生）才入选前向种子：
            # - 读后有写（应入选）
            # - 仅读前有写、读后无写（不应入选）
            # - 多次读跨越一次写（仅早于写的那次读应入选）
            # - 纯只读无写（不应入选）
            for idx in range(15):
                pk = f"h1|host|{100 + idx}|50"
                w.add_vertex("Process", pk, {"content": f"/r{idx}", "host_id": "h1", "pid": 100 + idx, "ppid": 1})
                if idx % 4 == 0:
                    w.add_edge(rel="f2p", src_kind="File", src_key="/shared/data.txt", dst_kind="Process", dst_key=pk,
                               event_id=eid, start_ns=200, end_ns=201, syscall="read", action="read", result=10)
                    eid += 1
                    w.add_edge(rel="p2f", src_kind="Process", src_key=pk, dst_kind="File", dst_key="/tmp/out",
                               event_id=eid, start_ns=250, end_ns=251, syscall="write", action="write", result=10)
                    eid += 1
                elif idx % 4 == 1:
                    w.add_edge(rel="p2f", src_kind="Process", src_key=pk, dst_kind="File", dst_key="/tmp/out",
                               event_id=eid, start_ns=150, end_ns=151, syscall="write", action="write", result=10)
                    eid += 1
                    w.add_edge(rel="f2p", src_kind="File", src_key="/shared/data.txt", dst_kind="Process", dst_key=pk,
                               event_id=eid, start_ns=200, end_ns=201, syscall="read", action="read", result=10)
                    eid += 1
                elif idx % 4 == 2:
                    w.add_edge(rel="f2p", src_kind="File", src_key="/shared/data.txt", dst_kind="Process", dst_key=pk,
                               event_id=eid, start_ns=180, end_ns=181, syscall="read", action="read", result=10)
                    eid += 1
                    w.add_edge(rel="p2f", src_kind="Process", src_key=pk, dst_kind="File", dst_key="/tmp/out",
                               event_id=eid, start_ns=220, end_ns=221, syscall="write", action="write", result=10)
                    eid += 1
                    w.add_edge(rel="f2p", src_kind="File", src_key="/shared/data.txt", dst_kind="Process", dst_key=pk,
                               event_id=eid, start_ns=260, end_ns=261, syscall="read", action="read", result=10)
                    eid += 1
                else:
                    w.add_edge(rel="f2p", src_kind="File", src_key="/shared/data.txt", dst_kind="Process", dst_key=pk,
                               event_id=eid, start_ns=200, end_ns=201, syscall="read", action="read", result=10)
                    eid += 1
            w.finish()

            src = TSGSource(tsg_path)
            try:
                rows = [{"rel": "p2f", "other_label": "File", "other": "/shared/data.txt",
                         "bytes": 64, "starttime": 100, "process_id": "h1|host|1|10"}]
                fast_seeds = C.find_forward_seeds(src, rows, {"h1|host|1|10"}, poi_t0=300)

                class _SlowWrapper:
                    def reads_after(self, *a, **kw):
                        return src.reads_after(*a, **kw)
                    def expand_process(self, *a, **kw):
                        return src.expand_process(*a, **kw)

                slow_seeds = C.find_forward_seeds(_SlowWrapper(), rows, {"h1|host|1|10"}, poi_t0=300)
                self.assertEqual([e.event_id for e in fast_seeds], [e.event_id for e in slow_seeds])
                self.assertGreater(len(fast_seeds), 0)
            finally:
                src.close()


if __name__ == "__main__":
    unittest.main()
