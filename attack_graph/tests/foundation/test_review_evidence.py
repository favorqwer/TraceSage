"""离线检查网络证据、候选划分及事件级补全，不创建模型客户端。"""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from bundle_judge.judge import prepare_grouping
from causal.builder import fold_records
from causal.debris import run_prefilter
from causal.evidence import certify_healing
from causal.traversal import Event
from models import TopologyFacts, edge_key, incomplete_network, network_state
from rule_engine.semantics import extract_graph_semantics, edge_signature_1hop


class NetworkEvidenceTests(unittest.TestCase):
    def test_unknown_and_loopback(self):
        for endpoint in ("LOCAL:0->NA:0", "10.0.0.1:12->NA", "127.0.0.1:53->NA:0",
                         "0.0.0.0:12->10.0.0.1:53", "a:1->b:65536", "a:1->b:0"):
            self.assertEqual(network_state(endpoint), "unknown")
        for endpoint in ("127.0.0.2:53->127.0.0.1:40", "[::1]:90->[::1]:80", "::1:42->::1:80"):
            self.assertEqual(network_state(endpoint), "loopback")
        for endpoint in ("10.0.0.1:80->CHINA.example.com:80", "10.0.0.1:80->1127.0.0.1.example:53",
                         "2001:db8::1:80->2001:db8::2:80",
                         "127.0.0.1:1234->10.0.0.1:80", "10.0.0.1:80->[::1]:443"):
            self.assertEqual(network_state(endpoint), "external")

    def test_local_socket_and_deferred(self):
        row = dict(src="/bin/a", dst="0.0.0.0:80", src_label="Process", dst_label="Network",
                   syscall="bind", member_processes=["p1"], rels=["p2n"])
        for sc in ("bind", "listen"):
            row["syscall"] = sc
            self.assertFalse(incomplete_network(row))
            sem = extract_graph_semantics([row])
            self.assertEqual(edge_signature_1hop(row, sem)[2], "N:local_socket")
        row.update(syscall="write", dst="10.0.0.1:80->NA:0")
        sem = extract_graph_semantics([row])
        self.assertFalse(sem.ext_net_procs)
        self.assertEqual(edge_signature_1hop(row, sem)[2], "N:unknown")
        ready, other = run_prefilter([row], set(), TopologyFacts([row]), {"p2"})
        self.assertFalse(ready)
        self.assertEqual(other[0]["prune_stage"], "incomplete_network")
        self.assertNotIn("rule_id", other[0])
        self.assertEqual(run_prefilter([row], set(), TopologyFacts([row]), {"p1"}), ([row], []))
        self.assertFalse(incomplete_network(dict(dst="/a->b", dst_label="File")))

    def test_grouping_unknown_keys(self):
        row = dict(src="/bin/a", dst="/tmp/1", syscall="write", rels=["p2f"])
        missing = {**row, "dst": "/tmp/2"}
        inv = SimpleNamespace(edges={edge_key(row): row}, process_context={})
        ready, dropped, keyer = prepare_grouping(inv, [row, missing])
        self.assertEqual(ready, {edge_key(row)})
        self.assertEqual(dropped, [missing])
        self.assertIsNotNone(keyer.pipe_peers)


def event(eid, pid, start, rel="p2p", obj="/bin/a", host="h"):
    syscall, action, label = {
        "p2p": ("execve", "exec", "Process"), "p2f": ("write", "write", "File"),
        "f2p": ("read", "read", "File"), "n2p": ("accept", "accept", "Network"),
        "p2n": ("write", "send", "Network"),
    }[rel]
    return Event(eid, rel, syscall, 4, start, start + 1, pid, "/bin/b", obj, label,
                 "parent" if rel == "p2p" else "", action=action, result=4, src_host=host, dst_host=host)


def certify(proposals, direct, stage="s4_llm_none"):
    rows, _ = fold_records(proposals + direct)
    key = next(k for k, e in rows.items() if proposals[0].event_id in e["event_ids"])
    rows[key]["decision_source"] = "s5_causal_heal"
    excluded = [{**rows[key], "prune_stage": stage, "verdict": "none"}]
    removed = certify_healing(rows, proposals + direct, excluded)
    return rows.get(key), removed


class HealingEvidenceTests(unittest.TestCase):
    def test_member_subset(self):
        proposals = [event(1, "child", 1), event(2, "different", 2), event(3, "child", 20)]
        kept, removed = certify(proposals, [event(4, "child", 10, "p2f", "/tmp/r")])
        self.assertFalse(removed)
        self.assertEqual(kept["event_ids"], [1])
        self.assertEqual(kept["member_processes"], ["child"])
        self.assertEqual((kept["instances"], kept["bytes"], kept["t1"]), (1, 4, 2))
        self.assertEqual(kept["healing_audit"]["rejected_event_ids"], [2, 3])

    def test_support_constraints(self):
        proposal = event(1, "child", 10)
        later = event(2, "child", 20, "p2f", "/tmp/file")
        for stage in ("rule_v2_benign", "s4_fanout_skip"):
            self.assertIsNone(certify([proposal], [later], stage)[0])
        for field, value in (("result", -1), ("effect", "failure"), ("has_start", False),
                             ("has_end", False), ("bytes", 0), ("pid", "other"), ("start", 9)):
            w = event(2, "child", 20, "p2f", "/tmp/file")
            setattr(w, field, value)
            self.assertIsNone(certify([proposal], [w])[0], field)
        self.assertIsNone(certify([proposal], [event(2, "child", 20, "p2f", "/tmp/file", "other")])[0])

    def test_chain_needs_two_independent_ends(self):
        root = event(1, "p", 1)
        birth = event(2, "c", 3)
        birth.syscall, birth.action, birth.other_process_id, birth.result = "clone", "clone", "p", None
        execution = event(3, "x", 5, obj="/bin/b")
        execution.other_process_id = "c"
        output = event(4, "x", 7, "p2f", "pipe:1")
        for include_root, include_output in ((False, True), (True, False), (True, True)):
            events = [birth, execution, output] + ([root] if include_root else [])
            rows, _ = fold_records(events)
            pending = []
            for k in list(rows):
                if 4 in rows[k]["event_ids"]:
                    obs = rows.pop(k)
                    if include_output:
                        pending.append(obs)
                elif 1 not in rows[k]["event_ids"]:
                    rows[k]["decision_source"] = "s5_causal_heal"
            removed = certify_healing(rows, events, [], pending)
            self.assertEqual(len(removed), 0 if include_root and include_output else 2)

    def test_connection_and_pipe(self):
        ep = "10.0.0.1:8000->10.0.0.2:9000"
        proposal = event(1, "p", 3, "n2p", ep)
        self.assertTrue(certify([proposal], [event(2, "p", 5, "p2n", ep)])[0])
        self.assertIsNone(certify([proposal], [event(2, "p", 5, "p2n", ep + "1")])[0])
        self.assertIsNone(certify([proposal], [event(2, "other", 5, "p2n", ep)])[0])
        proposal = event(1, "p", 3, "p2f", "pipe:1")
        self.assertTrue(certify([proposal], [event(2, "q", 5, "f2p", "pipe:1")])[0])
        self.assertIsNone(certify([proposal], [event(2, "p", 5, "f2p", "pipe:1")])[0])
