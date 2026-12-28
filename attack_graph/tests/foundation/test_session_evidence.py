"""合成实例仅作反例和边界测试。生产代码不依赖标注。"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from causal.builder import fold_records
from causal.evidence import certify_healing, index_events
from causal.traversal import Event



def raw(n, t, rel, pid, obj, action, parent="", *, owner="/app", host="h", nbytes=1):
    other_label = {"p2p": "Process", "p2n": "Network", "n2p": "Network",
                   "f2p": "File", "p2f": "File"}[rel]
    call = {"exec": "execve", "send": "write", "recv": "read"}.get(action, action)
    return Event(n, rel, call, nbytes, t, t+1, pid, owner, obj, other_label, parent, action=action,
                 effect="success", result=nbytes, src_host=host, dst_host=host)


def verify(proposed, direct, raw_only=(), pending=(), excluded=()):
    events = proposed + direct + list(raw_only) + list(pending)
    rows, _ = fold_records(proposed + direct)
    keys = {k for k, r in rows.items() if any(e.event_id in r["event_ids"] for e in proposed)}
    for k in keys:
        rows[k]["decision_source"] = "s5_causal_heal"
    waiting, _ = fold_records(pending)
    removed = certify_healing(rows, events, list(excluded), list(waiting.values()))
    return [r for k, r in rows.items() if k in keys], removed


def chain():
    parent = raw(10, 1, "p2p", "parent", "/old", "exec", "prior")
    birth = raw(11, 5, "p2p", "child", "/app", "clone", "parent")
    birth.end, birth.result, birth.effect = 15, None, ""
    execution = raw(12, 7, "p2p", "after", "/app", "exec", "child", owner="/app")
    activity = raw(13, 20, "f2p", "after", "/data", "read")
    return parent, birth, execution, activity


class InstanceProofs(unittest.TestCase):
    def test_dual_view(self):
        _, _, ex, _ = chain()
        file = raw(ex.event_id, ex.start, "f2p", ex.pid, ex.other, "exec")
        rows, _ = fold_records([ex, file])
        k = next(iter(rows))
        for seq in ([ex, file], [file, ex]):
            self.assertCountEqual([w.rel for w in index_events(rows, seq)[k].values()], ["p2p", "f2p"])
        self.assertEqual(len(index_events(rows, [ex, file, ex])[k]), 0)
        other = raw(ex.event_id, ex.start, "p2p", "another", ex.other, "exec", "q")
        merged, _ = fold_records([other, ex])
        self.assertFalse(index_events(merged, [ex, other])[k])

    def test_fork_overlap(self):
        parent, birth, execution, read = chain()
        ok, _ = verify([birth], [parent, execution, read])
        self.assertEqual(ok[0]["event_ids"], [birth.event_id])
        for attr, value in (("result", -1), ("effect", "failure"), ("other_process_id", "wrong"),
                            ("start", 4), ("has_start", False), ("src_host", "other")):
            p, b, x, r = chain()
            setattr(x, attr, value)
            self.assertFalse(verify([b], [p, x, r])[0], attr)
        self.assertFalse(verify([birth], [execution, read])[0])
        self.assertFalse(verify([birth], [parent, execution])[0])
        self.assertFalse(verify([birth], [parent, execution, read], [execution])[0])
        self.assertFalse(verify([birth], [parent, execution], pending=[read])[0])

    def test_strict_file_clock(self):
        a = raw(1, 2, "p2f", "p", "/doc", "write")
        a.end = 9
        r = raw(2, 6, "f2p", "q", "/doc", "read")
        self.assertFalse(verify([r], [a])[0])


    def test_reexec_needs_more_than_activity(self):
        command = raw(14, 1, "p2p", "p2", "/app", "exec", "p1")
        for io in (raw(15, 8, "f2p", "p2", "/data", "read"), raw(16, 8, "p2f", "p2", "/log", "write")):
            self.assertFalse(verify([command], [io])[0])

    def test_same_operation_distinct_projections(self):
        proc = raw(20, 1, "p2p", "p2", "/cmd", "exec", "p1")
        file = raw(20, 1, "f2p", "p2", "/cmd", "exec")
        read = raw(21, 7, "f2p", "p2", "/data", "read")
        written = raw(22, 1, "p2f", "p0", "/cmd", "write")
        # 单次操作两种方向同时通过，折叠时保留两个图身份，操作数仅计一次。
        proc.start, proc.end, file.start, file.end = 4, 5, 4, 5
        verified, _ = verify([proc, file], [read, written])
        self.assertEqual(verified[0]["instances"], 1)
        self.assertCountEqual(verified[0]["rels"], ["p2p", "f2p"])
        self.assertEqual(verified[0]["event_ids"], [20])
        self.assertEqual(verified[0]["bytes"], 1)


def session():
    obj = "10.8.3.5:22422->10.9.2.9:81"
    accept = raw(1, 1, "n2p", "listener", obj, "accept")
    accept.effect, accept.result = "", None
    birth = raw(2, 3, "p2p", "child", "/app", "clone", "listener")
    execution = raw(3, 7, "p2p", "exec", "/app", "exec", "child")
    rx = raw(4, 10, "n2p", "exec", obj, "recv")
    tx = raw(5, 14, "p2n", "exec", obj, "send")
    return accept, birth, execution, rx, tx


class SessionTests(unittest.TestCase):
    def test_no_inference_from_cross_session_or_ambiguous_io(self):
        a, b, x, r, w = session()
        for invalid in [raw(22, 9, "p2p", "p2", "/app", "exec", x.pid),
                        raw(23, 8, "p2p", "p3", "/app", "clone", a.pid),
                        raw(24, 8, "p2p", "other", "/app", "clone", a.pid)]:
            if invalid.action == "clone":
                conflict = raw(25, 10, "p2n", invalid.pid, a.other, "send")
                evidence = [b, x, r, invalid, conflict]
            else:
                evidence = [b, x, r, invalid]
            self.assertFalse(verify([a], [w], evidence)[0])

    def test_accept_inherited(self):
        a, b, x, r, w = session()
        kept, _ = verify([a], [w], [b, x, r])
        self.assertEqual(kept[0]["event_ids"], [a.event_id])
        refs = kept[0]["healing_audit"]["evidence"][0]["support"]
        self.assertEqual({i["event_id"] for i in refs}, {2, 3, 4, 5})
        self.assertFalse(verify([a], [], [b, x, r, w])[0])
        self.assertFalse(verify([a], [w], [b, x])[0])
        self.assertFalse(verify([a], [w], [x, r])[0])

    def test_recheck_and_partial_proof(self):
        a, b, x, r, w = session()
        removed, _ = verify([a], [w], [b, x, r])
        self.assertEqual(len(removed), 1)
        rows = {tuple(removed[0][k] for k in ("src", "syscall", "dst")): removed[0]}
        self.assertEqual(len(certify_healing(rows, [a, b, x, r, w], [])), 1)
        self.assertFalse(rows)
        a1 = raw(41, 16, "n2p", "listener", a.other, "accept")
        a1.effect, a1.result = "", None
        kept, _ = verify([a, a1], [w], [b, x, r])
        self.assertEqual(kept[0]["event_ids"], [a.event_id])
        self.assertEqual(kept[0]["healing_audit"]["rejected_event_ids"], [41])

    def test_connection_reuse(self):
        a, b, x, r, w = session()
        self.assertFalse(verify([a], [w], [b, x, r, raw(39, 1, "n2p", "another", a.other, "accept")])[0])
        self.assertFalse(verify([a], [w], [b, x, r, raw(40, 2, "p2p", "other", "/app", "clone", "other")],
                                excluded=[{"src": a.other, "syscall": a.syscall, "dst": a.owner,
                                           "prune_stage": "rule_v2_benign"}])[0])
        r.start, r.end, w.start, w.end = 1, 2, 2, 3
        self.assertFalse(verify([a], [w], [b, x, r])[0])

    def test_separate_sessions_require_independent_confirmation(self):
        a, b, x, r, w = session()
        a2, b2, x2, r2, w2 = session()
        for q in (a2, b2, x2, r2, w2):
            q.event_id += 10
            q.start += 20
            q.end += 20
            if q.pid != a.pid:
                q.pid += "-other"
            if q.other_process_id and q.other_process_id != a.pid:
                q.other_process_id += "-other"
            if q.other == a.other:
                q.other = "10.8.3.5:30000->10.9.2.9:81"
        kept, _ = verify([a, a2], [w], [b, x, r, b2, x2, r2, w2])
        self.assertCountEqual([p["kind"] for row in kept for p in row["healing_audit"]["evidence"]],
                              ["direct_session", "listener_context"])
        b2.other_process_id = a2.pid = "other-service"
        self.assertEqual(len(verify([a, a2], [w], [b, x, r, b2, x2, r2, w2])[0]), 1)

    def test_connection_negatives(self):
        for i, attr, value in ((0, "effect", "failure"), (0, "result", -1), (0, "has_start", False),
                               (1, "other_process_id", "unrelated"), (1, "src_host", "other"),
                               (1, "start", 0), (2, "other_process_id", "other"), (2, "result", -1),
                               (3, "bytes", 0), (3, "bytes_known", False), (4, "start", 6),
                               (4, "pid", "wrong"), (4, "other", "a:3->b:4")):
            rows = session()
            setattr(rows[i], attr, value)
            a, b, x, r, w = rows
            self.assertFalse(verify([a], [w], [b, x, r])[0], (attr, value))
        a, b, x, r, w = session()
        collision = raw(9, 3, "p2p", "child", "/app", "clone", "other")
        self.assertFalse(verify([a], [w], [b, x, r, collision])[0])
        reopened = raw(7, 12, "n2p", "listener", a.other, "accept")
        self.assertFalse(verify([a], [w], [b, x, r, reopened])[0])
        for q in (a, r, w):
            q.other = "LOCAL:0->NA:0"
        self.assertFalse(verify([a], [w], [b, x, r])[0])

