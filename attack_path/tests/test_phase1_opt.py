"""第一阶段优化原型专项单元测试。"""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path.dag import build_versioned_dag
from attack_path.loader import EntityAttr, RawEvent, ScenarioEvents
from attack_path.preprocess import PreprocessConfig, _backward_prune_from_poi, is_loopback_network_key, preprocess_scenario


def _ent(kind: str, key: str, **kw) -> EntityAttr:
    return EntityAttr(entity_id=f"{kind}:{key}", kind=kind, key=key, content=key, host_id="h1", **kw)


def _ev(
    eid_str: str,
    event_id: int,
    rel: str,
    action: str,
    ts: int,
    src_kind: str,
    src_key: str,
    dst_kind: str,
    dst_key: str,
    *,
    report_status: str = "confirmed",
    llm_bundle_id: str = "",
    llm_verdict: str = "",
    verdict: str = "",
    prune_stage: str = "kept",
    result: int = 10,
) -> RawEvent:
    rel_full_map = {
        "n2p": "NetworkToProcess",
        "p2n": "ProcessToNetwork",
        "p2f": "ProcessToFile",
        "f2p": "FileToProcess",
        "p2p": "ProcessToProcess",
    }
    return RawEvent(
        id=eid_str,
        event_id=event_id,
        rel=rel,
        rel_full=rel_full_map[rel],
        action=action,
        syscall=action,
        start_ns=ts,
        end_ns=ts,
        result=result,
        bytes=100,
        effect="success",
        src_kind=src_kind,
        src_key=src_key,
        src_host="h1",
        src_file_type=None,
        dst_kind=dst_kind,
        dst_key=dst_key,
        dst_host="h1",
        dst_file_type=None,
        agg_edge_index=0,
        report_status=report_status,
        verdict=verdict,
        verdict_reason="",
        origin="test",
        edge_class="test",
        reason="",
        bundle_triple=("", "", ""),
        llm_verdict=llm_verdict,
        decision_source="llm" if llm_verdict else "rule",
        llm_bundle_id=llm_bundle_id,
        prune_stage=prune_stage,
    )


class TestOptPhase1(unittest.TestCase):
    def test_same_timestamp_predecessor_becomes_reachable_on_later_query(self) -> None:
        for kind, key, in_rel, out_rel in (("Process", "shared", "p2p", "p2p"),
                                          ("File", "/tmp/shared", "p2f", "f2p")):
            with self.subTest(kind=kind):
                events = [
                    _ev("a-early", 10, out_rel, "read", 100, kind, key, "Process", "early"),
                    _ev("middle", 20, in_rel, "write", 100, "Process", "producer", kind, key),
                    _ev("z-late", 30, out_rel, "read", 100, kind, key, "Process", "late"),
                ]
                for pois, expected in (({"a-early"}, {"a-early"}), ({"a-early", "z-late"}, {ev.id for ev in events})):
                    kept, _, _ = _backward_prune_from_poi(events, pois, set(), truncate_recreated_unlinked=True)
                    self.assertEqual({ev.id for ev in kept}, expected)

    def test_later_same_timestamp_truncate_does_not_prune_an_earlier_read(self) -> None:
        events = [
            _ev("write", 10, "p2f", "write", 100, "Process", "writer", "File", "/tmp/f"),
            _ev("read", 20, "f2p", "read", 100, "File", "/tmp/f", "Process", "reader"),
            _ev("truncate", 30, "p2f", "truncate", 100, "Process", "writer", "File", "/tmp/f"),
        ]
        kept, _, _ = _backward_prune_from_poi(events, {"read"}, set(), truncate_recreated_unlinked=True)
        self.assertEqual({ev.id for ev in kept}, {"write", "read"})

    def test_truncate_marker_separates_reads_without_a_new_write(self) -> None:
        events = (
            _ev("write", 10, "p2f", "write", 10, "Process", "writer", "File", "/tmp/f"),
            _ev("early", 20, "f2p", "read", 20, "File", "/tmp/f", "Process", "early"),
            _ev("truncate", 30, "p2f", "truncate", 30, "Process", "writer", "File", "/tmp/f"),
            _ev("late", 40, "f2p", "read", 40, "File", "/tmp/f", "Process", "late"),
        )
        entities = {ev.src_entity_id: _ent(ev.src_kind, ev.src_key) for ev in events}
        entities.update({ev.dst_entity_id: _ent(ev.dst_kind, ev.dst_key) for ev in events})
        raw = ScenarioEvents("s_truncate", "s-v2", ("early", "late"), events, entities, {})
        dag = build_versioned_dag(preprocess_scenario(raw))
        edges = {rid: edge for edge in dag.edges.values() for rid in edge.raw_event_ids}
        self.assertEqual(edges["write"].dst_node_id, edges["early"].src_node_id)
        self.assertNotEqual(edges["write"].dst_node_id, edges["late"].src_node_id)
        self.assertEqual(dag.stats.file_carry_breaks, 1)

    def test_unlink_recreate_breaks_carry_and_isolates_generations(self) -> None:
        entities = {
            "Process:p1": _ent("Process", "p1", pid=100, exe_path="/bin/sh"),
            "Process:p2": _ent("Process", "p2", pid=101, exe_path="/bin/cat"),
            "File:/tmp/a": _ent("File", "/tmp/a"),
            "File:/tmp/out": _ent("File", "/tmp/out"),
        }
        # 旧代 e1 被 p1 读过并传给 out(非poi)，随后被 unlink(e2)，再由 p2 重建写入(e3)->读(e4)->写poi(e5)
        # 在预处理阶段验证 e1 被分代截断排除；在关闭预处理分代时验证 dag.py 的 file_carry_breaks=1
        events = (
            _ev("e1", 1, "p2f", "write", 10, "Process", "p1", "File", "/tmp/a"),
            _ev("e1b", 2, "f2p", "read", 15, "File", "/tmp/a", "Process", "p1"),
            _ev("e2", 3, "p2f", "unlink", 20, "Process", "p1", "File", "/tmp/a"),
            _ev("e3", 4, "p2f", "write", 30, "Process", "p2", "File", "/tmp/a"),
            _ev("e4", 5, "f2p", "read", 40, "File", "/tmp/a", "Process", "p2"),
            _ev("e5", 6, "p2f", "write", 50, "Process", "p2", "File", "/tmp/out"),
        )
        ds = ScenarioEvents("s_unlink", "s-v2", ("e5",), events, entities, {})
        pre = preprocess_scenario(ds)
        self.assertEqual(len(pre.file_reset_events), 1)
        dag = build_versioned_dag(pre)
        retained = {eid for edge in dag.edges.values() for eid in edge.raw_event_ids}
        self.assertNotIn("e1", retained)
        self.assertIn("e3", retained)
        self.assertIn("e4", retained)
        self.assertIn("e5", retained)

        # 关闭预处理分代截断但保留 file_reset_events 时，dag.py 独立断开状态延续边
        pre_no_trunc = preprocess_scenario(ds, config=PreprocessConfig(truncate_recreated_unlinked_files=False))
        dag2 = build_versioned_dag(pre_no_trunc)
        self.assertEqual(dag2.stats.file_carry_breaks, 1)

    def test_multi_entity_roundtrip_folds_without_time_inversion_or_dead_ends(self) -> None:
        entities = {
            "Network:1.2.3.4:80->5.6.7.8:80": _ent("Network", "1.2.3.4:80->5.6.7.8:80"),
            "Process:apache": _ent("Process", "apache", pid=10, exe_path="/usr/sbin/apache2"),
            "File:/var/run/mysqld/mysqld.sock": _ent("File", "/var/run/mysqld/mysqld.sock"),
            "Process:mysqld": _ent("Process", "mysqld", pid=20, exe_path="/usr/sbin/mysqld"),
            "File:/tmp/leak": _ent("File", "/tmp/leak"),
        }
        evs = [
            _ev("e0", 10, "n2p", "recv", 100, "Network", "1.2.3.4:80->5.6.7.8:80", "Process", "apache"),
        ]
        ts = 200
        eid = 20
        for _ in range(5):
            evs.append(_ev(f"e{eid}", eid, "p2f", "write", ts, "Process", "apache", "File", "/var/run/mysqld/mysqld.sock"))
            evs.append(_ev(f"e{eid+1}", eid + 1, "f2p", "read", ts + 1, "File", "/var/run/mysqld/mysqld.sock", "Process", "mysqld"))
            evs.append(_ev(f"e{eid+2}", eid + 2, "p2f", "write", ts + 2, "Process", "mysqld", "File", "/var/run/mysqld/mysqld.sock"))
            evs.append(_ev(f"e{eid+3}", eid + 3, "f2p", "read", ts + 3, "File", "/var/run/mysqld/mysqld.sock", "Process", "apache"))
            ts += 10
            eid += 4
        evs.append(_ev("epoi", 999, "p2f", "write", 1000, "Process", "apache", "File", "/tmp/leak"))

        ds = ScenarioEvents("s_fold", "s-v2", ("epoi",), tuple(evs), entities, {})
        pre = preprocess_scenario(ds)
        dag = build_versioned_dag(pre)
        self.assertTrue(dag.stats.is_acyclic)
        self.assertGreater(dag.stats.causal_rounds_folded, 0)
        poi_nodes = set(dag.poi_node_ids)
        for nid in dag.nodes:
            if nid not in poi_nodes:
                self.assertGreater(len(dag.out_edges[nid]), 0)
        for edge in dag.edges.values():
            if edge.edge_kind == "op":
                for oeid in dag.out_edges[edge.dst_node_id]:
                    oe = dag.edges[oeid]
                    if oe.edge_kind == "op":
                        self.assertLessEqual(edge.end_ns, oe.start_ns)

    def test_ipv6_mapped_loopback_and_chroot_inheritance(self) -> None:
        self.assertTrue(is_loopback_network_key("::ffff:127.0.0.1:12345->::ffff:127.0.0.1:8080"))
        entities = {
            "Process:p0": _ent("Process", "p0", pid=9, exe_path="/bin/cp"),
            "Process:p1": _ent("Process", "p1", pid=1, exe_path="/bin/srv"),
            "Process:p2": _ent("Process", "p2", pid=2, exe_path="/bin/worker"),
            "File:/var/jail": _ent("File", "/var/jail"),
            "File:/var/jail/secret.txt": _ent("File", "/var/jail/secret.txt"),
            "File:/secret.txt": _ent("File", "/secret.txt"),
            "File:/tmp/out": _ent("File", "/tmp/out"),
        }
        events = (
            _ev("e0", 0, "p2f", "write", 5, "Process", "p0", "File", "/var/jail/secret.txt"),
            _ev("e1", 1, "p2f", "chroot", 10, "Process", "p1", "File", "/var/jail", result=0),
            _ev("e2", 2, "p2p", "clone", 20, "Process", "p1", "Process", "p2"),
            _ev("e3", 3, "f2p", "read", 30, "File", "/secret.txt", "Process", "p2"),
            _ev("e4", 4, "p2f", "write", 40, "Process", "p2", "File", "/tmp/out"),
        )
        ds = ScenarioEvents("s_chroot", "s-v2", ("e4",), events, entities, {})
        pre = preprocess_scenario(ds)
        self.assertEqual(pre.stats.chroot_aliases_resolved, 1)
        self.assertEqual(pre.alias_rewrites[0][2], "/var/jail/secret.txt")
        self.assertIn("e0", {e.id for e in pre.events})

    def test_merge_key_isolates_poi_and_report_status_without_splitting_bundles(self) -> None:
        entities = {
            "Process:p1": _ent("Process", "p1", pid=1, exe_path="/bin/sh"),
            "Process:p2": _ent("Process", "p2", pid=2, exe_path="/bin/cat"),
            "File:/tmp/f": _ent("File", "/tmp/f"),
            "File:/tmp/out": _ent("File", "/tmp/out"),
        }
        events = (
            _ev("e1", 1, "p2f", "create", 10, "Process", "p1", "File", "/tmp/f", report_status="confirmed", llm_bundle_id="b1"),
            _ev("e2", 2, "p2f", "write", 20, "Process", "p1", "File", "/tmp/f", report_status="confirmed", llm_bundle_id="b2"),
            _ev("e2u", 25, "p2f", "write", 25, "Process", "p1", "File", "/tmp/f", report_status="unexcluded", llm_bundle_id="b2"),
            _ev("e3", 3, "f2p", "read", 30, "File", "/tmp/f", "Process", "p2", llm_bundle_id="b3"),
            _ev("e4", 4, "p2f", "write", 40, "Process", "p2", "File", "/tmp/out", llm_bundle_id="b4"),
        )
        ds = ScenarioEvents("s_iso", "s-v2", ("e4",), events, entities, {})
        pre = preprocess_scenario(ds)
        dag = build_versioned_dag(pre)
        # e1(create,b1) 与 e2(write,b2) 同节点同动作族同确认状态应合并为 1 条 op 边且保留双批次号；
        # e2u(unexcluded) 仍与 confirmed 严格隔离，共 4 条 op 边
        self.assertEqual(dag.stats.op_edges, 4)
        merged = next(e for e in dag.edges.values() if "e1" in e.raw_event_ids)
        self.assertIn("e2", merged.raw_event_ids)
        self.assertEqual(merged.llm_bundle_ids, ("b1", "b2"))
        self.assertNotIn("e2u", merged.raw_event_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
