"""时序剪枝纯内存零数据库契约测试。"""
from __future__ import annotations

from contextlib import redirect_stdout
import io
from itertools import permutations, product
import pathlib
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from causal.traversal import Event  # noqa: E402
from causal import temporal  # noqa: E402
from models import edge_key  # noqa: E402


class TemporalPruningInMemoryContractTests(unittest.TestCase):
    def test_multiple_writers_reach_the_same_readers_in_every_order(self) -> None:
        # 读取进程还会写入另一个文件，验证重新发现的进程继续参与传播。
        readers = {"f": [{"dst": "reader", "finish": 20}], "g": [{"dst": "next", "finish": 40}]}
        for times in product((None, 10, 20, 30), repeat=3):
            writers = {p: [{"dst": "f", "start": t}] for p, t in zip("abc", times)}
            writers["reader"] = [{"dst": "g", "start": 35}]
            expected = {"root", "a", "b", "c"}
            if any(t is None or t <= 20 for t in times):
                expected.update(("reader", "next"))
            for order in permutations("abc"):
                with self.subTest(times=times, order=order):
                    spawn = {"root": [{"dst": p} for p in order]}
                    actual = temporal._propagate_compromised_procs(
                        {"root"}, set(), set(), spawn, {}, writers, readers,
                    )
                    self.assertEqual(actual, expected)

    def test_earlier_write_respects_hub_and_supervisor_exclusions(self) -> None:
        writers = {"p": [{"dst": "f", "start": 30}, {"dst": "f", "start": 10}]}
        readers = {"f": [{"dst": "r", "finish": 20}, {"dst": "unknown", "finish": None}]}
        for supervisors, hubs, expected in [
            (set(), set(), {"p", "r", "unknown"}),
            ({"r"}, set(), {"p", "unknown"}),
            (set(), {"f"}, {"p"}),
        ]:
            with self.subTest(supervisors=supervisors, hubs=hubs):
                actual = temporal._propagate_compromised_procs(
                    {"p"}, supervisors, hubs, {}, {}, writers, readers,
                )
                self.assertEqual(actual, expected)

    def test_requires_in_memory_events_without_neo4j_fallback(self) -> None:
        deps = SimpleNamespace(record=SimpleNamespace(
            database="db-unit-v2", scenario="unit", run_id="r0",
            poi_rows=[{"event_id": 10, "rel": "p2f", "action": "write"}],
        ))
        with self.assertRaises(RuntimeError):
            temporal.run_bidirectional(deps, {}, [])

    def test_loads_memory_closure_events_directly(self) -> None:
        ev1 = Event(
            event_id=10, rel="p2f", syscall="write", bytes=12, start=100, end=101,
            pid="p1", owner="/bin/sh", other="/tmp/out", other_label="File",
            action="write", result=12, src_host="h1", dst_host="h1",
        )
        ev2 = Event(
            event_id=11, rel="f2p", syscall="read", bytes=8, start=80, end=90,
            pid="p1", owner="/bin/sh", other="/tmp/in", other_label="File",
            action="read", result=8, src_host="h1", dst_host="h1",
        )
        ev3 = Event(
            event_id=12, rel="f2p", syscall="read", bytes=8, start=200, end=210,
            pid="p2", owner="/bin/cat", other="/tmp/late", other_label="File",
            action="read", result=8, src_host="h1", dst_host="h1",
        )
        anchor = {
            "src": "/bin/sh", "syscall": "write", "dst": "/tmp/out",
            "rels": ["p2f"], "origin": "confirmed", "class": "anchor", "event_ids": [10],
        }
        pending = [
            {"src": "/tmp/in", "syscall": "read", "dst": "/bin/sh", "rels": ["f2p"], "origin": "kept", "event_ids": [11]},
            {"src": "/tmp/late", "syscall": "read", "dst": "/bin/cat", "rels": ["f2p"], "origin": "kept", "event_ids": [12]},
        ]
        deps = SimpleNamespace(record=SimpleNamespace(
            database="db-unit-v2", scenario="unit", run_id="r1",
            poi_rows=[{"event_id": 10, "rel": "p2f", "action": "write"}],
            closure_events=[ev1, ev2, ev3],
        ))
        with redirect_stdout(io.StringIO()):
            kept_conf, kept_unex, removed, stats = temporal.run_bidirectional(
                deps, {edge_key(anchor): anchor}, pending
            )
        self.assertEqual(len(kept_conf), 1)
        self.assertEqual([e["event_ids"] for e in kept_unex], [[11]])
        self.assertEqual([e["event_ids"] for e in removed], [[12]])
        self.assertEqual(stats["removed_pending_edges"], 1)

    def test_pending_spawn_kept_when_child_already_compromised(self) -> None:
        edge = {"syscall": "execve"}
        spawn = {"id": "e1", "start": 1, "finish": 2, "rel": "ProcessToProcess", "src": "systemd", "dst": "agent",
                 "action": "exec"}
        self.assertTrue(temporal._is_unexcluded_causal(edge, spawn, set(), {"agent"}, set(), set()))
        self.assertFalse(temporal._is_unexcluded_causal(edge, spawn, set(), set(), set(), set()))
        exit_ev = {**spawn, "id": "e2", "action": "exit"}
        self.assertFalse(temporal._is_unexcluded_causal({"syscall": "exit"}, exit_ev, set(), {"agent"}, set(), set()))

    def test_accept_is_restored_only_when_same_connection_has_retained_io(self) -> None:
        conn = "10.0.0.1:5000->10.0.0.2:22"
        other = "10.0.0.1:5001->10.0.0.2:22"
        kept_pending = [
            {"src": conn, "syscall": "read", "dst": "/usr/sbin/sshd", "origin": "kept", "event_ids": [1]},
        ]
        removed = [
            {"src": conn, "syscall": "accept", "dst": "/usr/sbin/sshd", "origin": "excluded",
             "prune_stage": "s6_5_temporal", "previous_reason": "old", "event_ids": [2]},
            {"src": other, "syscall": "accept", "dst": "/usr/sbin/sshd", "origin": "excluded",
             "prune_stage": "s6_5_temporal", "previous_reason": "old", "event_ids": [3]},
            {"src": conn, "syscall": "write", "dst": "/usr/sbin/sshd", "origin": "excluded",
             "prune_stage": "s6_5_temporal", "previous_reason": "old", "event_ids": [4]},
        ]
        restored, remaining = temporal._restore_session_accepts([], kept_pending, removed)
        self.assertEqual([e["event_ids"] for e in restored], [[2]])
        self.assertEqual(restored[0]["origin"], "kept")
        self.assertNotIn("prune_stage", restored[0])
        self.assertEqual([e["event_ids"] for e in remaining], [[3], [4]])

        confirmed = [{"src": conn, "syscall": "write", "dst": "/usr/sbin/sshd", "event_ids": [9]}]
        restored_by_confirmed, remaining = temporal._restore_session_accepts(confirmed, [], removed)
        self.assertEqual([e["event_ids"] for e in restored_by_confirmed], [[2]])
        self.assertEqual(len(remaining), 2)


if __name__ == "__main__":
    unittest.main()
