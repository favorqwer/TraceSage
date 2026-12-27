"""分组、逐事件关系和双向复核的离线边界测试。"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from bundle_judge.client import _guard_counts
from bundle_judge.clustering import LevelKey, build_levels
from causal.builder import fold_records
from causal.relationships import collect_relations
from rule_engine.controller import NeuroSymbolicRuleController
from test_session_evidence import raw


FLOW = "192.0.2.1:32300->198.51.100.1:2222"


def context(events, anchor=None):
    rows, _ = fold_records(events)
    keys = {eid: key for key, row in rows.items() for eid in row["event_ids"]}
    links = collect_relations(events, rows, {keys[anchor]} if anchor else set())
    return keys, links


class GroupReview(unittest.TestCase):
    def setUp(self):
        self.ctrl = NeuroSymbolicRuleController(enabled=True, kb_mode="universal", scenario="unit")

    def test_purpose_and_refinement(self):
        files = ["/run/backend.sock", "/var/log/app.log", "/var/log/access.log", "/srv/other.log"]
        rows, _ = fold_records([raw(i, i, "p2f", "p", obj, "write") for i, obj in enumerate(files, 1)])
        levels = build_levels(rows, rows, LevelKey({"p": "/app"}))
        self.assertEqual(list(map(len, levels)), [2, 3, 4])
        for parents, children in zip(levels, levels[1:]):
            for key, members in children.items():
                self.assertTrue(set(members) <= set(parents[key[:-1]]))
        reads, _ = fold_records([raw(i, i, "f2p", "p", obj, "read") for i, obj in enumerate(
            ["/etc/ssh/sshd_config", "/var/lib/example/service-state"], 1)])
        self.assertEqual(len(build_levels(reads, reads, LevelKey({}))[0]), 2)

    def test_bind_listen_accept_requires_matching_host_process_and_clock(self):
        bind = raw(1, 1, "p2n", "p", "::ffff:198.51.100.1:2222", "bind")
        listen = raw(2, 3, "p2n", "p", "198.51.100.1:2222", "listen")
        accept = raw(3, 5, "n2p", "p", FLOW, "accept")
        keys, links = context([accept, listen, bind])
        self.assertEqual(links.connected, set(keys.values()))
        for bad in [raw(3, 5, "n2p", "q", FLOW, "accept"), raw(3, 2, "n2p", "p", FLOW, "accept"),
                    raw(3, 5, "n2p", "p", FLOW, "accept", host="other")]:
            self.assertFalse(context([bad, listen, bind])[1].connected)
        listen.result = -1
        self.assertFalse(context([accept, listen, bind])[1].connected)

    def test_child_exchange_without_automatic_confirmation(self):
        events = [raw(1, 1, "n2p", "p", FLOW, "accept"), raw(2, 3, "p2p", "c", "/app", "clone", "p"),
                  raw(3, 5, "n2p", "c", FLOW, "recv"), raw(4, 9, "p2n", "c", FLOW, "send")]
        keys, self.ctrl.relations = context(events)
        self.assertEqual(self.ctrl.relations.exchanges, 1)
        self.assertFalse(self.ctrl.relations.connected)
        item = dict(id="a", members=[keys[2], keys[1]], sample=[keys[2]])
        lines = self.ctrl.render_bundle_evidence(item, {})
        self.assertTrue(any("【实测】" in s for s in lines))
        for verdict in ("all", "none"):
            rows = {"a": dict(verdict=verdict, reason="依据")}
            stats = self.ctrl.verify_batch_verdicts([item], rows)
            self.assertEqual(rows["a"]["verdict"], "mixed")
            self.assertEqual(stats["recheck_" + verdict], 1)
        self.assertFalse(context(events[:-1])[1].partners)

    def test_pipe_order_and_external_reader(self):
        events = [raw(1, 1, "p2p", "p", "/old", "exec", "old"),
                  raw(2, 3, "f2p", "p", "/etc/shadow", "read"),
                  raw(3, 5, "p2f", "p", "pipe:[3]", "write"),
                  raw(4, 7, "f2p", "c", "pipe:[3]", "read"),
                  raw(5, 9, "p2n", "c", FLOW, "send")]
        keys, links = context(events)
        self.assertEqual(links.connected, {keys[1], keys[2]})
        self.assertFalse(context(events[:-1])[1].connected)
        events[3].start = 4
        self.assertFalse(context(events)[1].connected)

    def test_same_instance_destructive_anchor_and_leaf(self):
        events = [raw(1, 1, "p2n", "p", FLOW, "send"), raw(2, 3, "p2f", "p", "/doc", "unlink")]
        self.assertFalse(context(events)[1].connected)
        keys, self.ctrl.relations = context(events, 2)
        item = dict(id="a", members=[keys[1]], sample=[keys[1]])
        rows = {"a": dict(verdict="none", witness_relevant="M1")}
        stats = self.ctrl.verify_batch_verdicts([item], rows, last_level=True)
        self.assertEqual(rows["a"]["verdict"], "mixed")
        self.assertNotIn("witness_relevant", rows["a"])
        self.assertEqual(stats["recheck_none"], 1)
        self.assertEqual(_guard_counts({"_rule_guard_stats": stats}), stats)

    def test_reference_must_cover_group(self):
        item = dict(id="a", members=[1, 2], sample=[1, 2], _rule_ids=["A1", "M2"],
                    _rag_rules=[dict(matched_members=1), dict(matched_members=2)])
        for ref, reason, expected in [("A1", "依据", "mixed"), ("X0", "依据", "mixed"), ("M2", "依据", "all"),
                                      ("", "独立依据", "all"), ("", "", "mixed")]:
            rows = {"a": dict(verdict="all", reason=reason, rule_ref=ref)}
            self.ctrl.verify_batch_verdicts([item], rows)
            self.assertEqual(rows["a"]["verdict"], expected)

    def test_invalid_negative_cannot_enable_positive_confirmation(self):
        item = dict(id="a", members=[1, 2, 3], sample=[1, 2])
        for verdict in ("mixed", "none"):
            row = dict(verdict=verdict, witness_relevant="M1", witness_irrelevant="M1,M3")
            self.ctrl.verify_batch_verdicts([item], {"a": row})
            self.assertNotIn("witness_relevant", row)
            self.assertNotIn("witness_irrelevant", row)
            self.assertEqual(row["verdict"], verdict)

    def test_witness_must_be_displayed_and_unambiguous(self):
        item = dict(id="a", members=[1, 2, 3], sample=[1, 2])
        for pos in ["M2", "M3", "M01", "M1,M2", "M1,M1", "M1-invalid", "M1"]:
            row = dict(verdict="mixed", witness_relevant=pos, witness_irrelevant="M2")
            stats = self.ctrl.verify_batch_verdicts([item], {"a": row})
            self.assertEqual("witness_relevant" in row, pos == "M1", pos)
            self.assertEqual(stats.get("bad_witness", 0), int(pos != "M1"))
        self.assertEqual(self.ctrl.audit_summary()["guard_bad_witness"], 6)
