"""离线重放（.trace.jsonl）单元测试：零大模型调用等价恢复三段式结论与引用守卫。"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from causal.builder import Deps  # noqa: E402
from models import PipelineContext  # noqa: E402
from bundle_judge import judge as s4_decision  # noqa: E402
from bundle_judge import judge as judging_mod  # noqa: E402
from bundle_judge.client import LlmBudget, LlmRequestLimit, _invoke_with_retry  # noqa: E402
from bundle_judge.client import INPUT_PROTOCOL, TraceReplay, TraceResume, request_sha256  # noqa: E402
from rule_engine import NeuroSymbolicRuleController  # noqa: E402
from test_judge_pass import ScriptedBundleModel, build_record  # noqa: E402


class TraceReplayTests(unittest.TestCase):
    def test_replay_restores_original_bundles_and_member_order(self) -> None:
        first = [("p", "write", "b"), ("p", "write", "a")]
        second = [("q", "write", "c")]
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "trace.jsonl"
            payload = [
                {**self.trace_identity(), "scenario": "unit",
                 "items": [{"id": identifier, "level": 0, "members": members}],
                 "result": {"ok": True, "verdicts": {}}}
                for identifier, members in (("B0010", second), ("B0002", first))
            ]
            path.write_text("\n".join(map(json.dumps, payload)) + "\n", encoding="utf-8")
            replay = TraceReplay.from_file(path, expected_scenario="unit",
                                           expected_model=self.trace_identity()["model"], strict=True)
            self.assertEqual(replay.order_members(set(first + second)), first + second)
            self.assertEqual(replay.order_first_bundles({"later": second, "earlier": first}),
                             ["earlier", "later"])
            with self.assertRaisesRegex(RuntimeError, "候选集合"):
                replay.order_members(set(first))

    def test_request_limit_counts_transport_failures(self) -> None:
        model = Mock()
        model.invoke.side_effect = RuntimeError("transport failure")
        budget = LlmBudget(request_limit=1)
        with patch("bundle_judge.client.time.sleep"), self.assertRaises(LlmRequestLimit):
            _invoke_with_retry(model, [], max_retries=1, request_budget=budget)
        self.assertEqual(budget.request_attempts, 1)
        self.assertEqual(model.invoke.call_count, 1)

    def test_resume_restores_failed_first_level_batch_order_without_reusing_its_result(self) -> None:
        identity = self.trace_identity()
        failed = {"id": "B0001", "level": 0, "members": [("p", "write", "a")]}
        passed = {"id": "B0002", "level": 0, "members": [("q", "write", "b")]}
        verdict = {"id": "B0002", "verdict": "none", "reason": "irrelevant"}
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "interrupted.trace.jsonl"
            rows = [
                {**identity, "scenario": "unit", "items": [passed],
                 "result": {"ok": True, "verdicts": {"B0002": verdict}}},
                {**identity, "scenario": "unit", "items": [failed], "result": {"ok": False}},
            ]
            path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
            resume = TraceResume.from_file(path, expected_scenario="unit",
                                           expected_model=identity["model"], successful_only=True)
            members = failed["members"] + passed["members"]
            self.assertEqual(resume.order_members(set(members)), members)
            self.assertEqual(resume.order_first_bundles({"passed": passed["members"], "failed": failed["members"]}),
                             ["failed", "passed"])
            self.assertEqual(resume.recorded_batches, 1)
            fingerprint = identity["request_sha256"]
            self.assertFalse(resume.has_batch([failed], fingerprint))
            self.assertTrue(resume.has_batch([passed], fingerprint))
            self.assertEqual(resume.judge_batch([passed], fingerprint)["verdicts"], {"B0002": verdict})
            with self.assertRaisesRegex(RuntimeError, "避免重复调用"):
                resume.has_batch([failed, passed], fingerprint)
            with self.assertRaisesRegex(RuntimeError, "避免重复调用"):
                resume.has_batch([passed], "another fingerprint")

    def test_resume_accepts_repeated_identical_first_level_batch_in_merged_trace(self) -> None:
        identity = self.trace_identity()
        first = {"id": "B0001", "level": 0, "members": [("p", "write", "a")]}
        second = {"id": "B0002", "level": 0, "members": [("q", "write", "b")]}
        v1 = {"id": "B0001", "verdict": "all", "reason": "confirmed"}
        v2 = {"id": "B0002", "verdict": "none", "reason": "irrelevant"}
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "merged.trace.jsonl"
            rows = [
                {**identity, "scenario": "unit", "items": [first], "result": {"ok": False}},
                {**identity, "scenario": "unit", "items": [second],
                 "result": {"ok": True, "verdicts": {"B0002": v2}}},
                {**identity, "scenario": "unit", "items": [first],
                 "result": {"ok": True, "verdicts": {"B0001": v1}}},
                {**identity, "scenario": "unit", "items": [second],
                 "result": {"ok": True, "verdicts": {"B0002": v2}}},
            ]
            path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
            resume = TraceResume.from_file(path, expected_scenario="unit",
                                           expected_model=identity["model"], successful_only=True)
            self.assertEqual(resume.recorded_batches, 2)
            fingerprint = identity["request_sha256"]
            self.assertTrue(resume.has_batch([first], fingerprint))
            self.assertEqual(resume.judge_batch([first], fingerprint)["verdicts"], {"B0001": v1})

            conflict_path = pathlib.Path(folder) / "conflict.trace.jsonl"
            conflict_rows = [
                {**identity, "scenario": "unit", "items": [first],
                 "result": {"ok": True, "verdicts": {"B0001": v1}}},
                {**identity, "scenario": "unit",
                 "items": [{"id": "B0001", "level": 0, "members": [("other", "write", "c")]}],
                 "result": {"ok": True, "verdicts": {"B0001": v1}}},
            ]
            conflict_path.write_text("\n".join(map(json.dumps, conflict_rows)) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "首层束编号无效或重复"):
                TraceResume.from_file(conflict_path, expected_scenario="unit",
                                      expected_model=identity["model"], successful_only=True)

    def test_report_counts_instances_and_render_controller_wiring(self) -> None:
        from bundle_judge import prompt as rag_render
        from reporting import build_report

        # 1) build_report aligns confirmed_count with candidate_key instances
        e1 = {"src": "/bin/sh", "syscall": "write", "dst": "/tmp/a", "src_label": "Process",
              "dst_label": "File", "candidate_key": ("/bin/sh", "write", "/tmp/a", "Process:h:p1", "File:h:/tmp/a")}
        e2 = {"src": "/bin/sh", "syscall": "write", "dst": "/tmp/a", "src_label": "Process",
              "dst_label": "File", "candidate_key": ("/bin/sh", "write", "/tmp/a", "Process:h:p2", "File:h:/tmp/a")}
        rep = build_report("unit", [e1, e2], [e1], [e2])
        self.assertEqual(rep["stats"]["confirmed_count"], 2)
        self.assertEqual(len(rep["edges"]), 2)

        # 2) single-pass render injects parent context & rule evidence without module globals
        ctrl = NeuroSymbolicRuleController(enabled=True, kb_mode="universal", scenario="unit")
        edge_p = {
            "src": "/bin/bash", "syscall": "write", "dst": "/etc/systemd/system/evil.service",
            "src_label": "Process", "dst_label": "File", "member_processes": ["p1"],
            "instances": 1, "bytes": 64, "t0": 100, "dist": 1, "via": "终点事件",
        }
        t_p = ("/bin/bash", "write", "/etc/systemd/system/evil.service")
        ctrl.analyze_pool([edge_p], set())
        item = {
            "id": "B0001", "level": 0, "size": 1, "members": [t_p], "sample": [t_p],
            "programs": ["/bin/bash"], "rels": ["p2f"], "syscall": "write",
            "dirs": ["/etc/systemd/system"], "all_dirs": ["/etc/systemd/system"],
            "objects": ["/etc/systemd/system/evil.service"], "objects_n": 1,
            "bytes": 64, "cmdlines": [],
        }
        decorated_on = rag_render.render(
            [item], {t_p: edge_p}, 100, level_name="L1",
            parent_map={"p1": "/usr/sbin/sshd [p0]"},
            rule_controller=ctrl, rules_enabled=True, decorate=True,
        )
        self.assertIn("/usr/sbin/sshd [p0]", decorated_on)
        self.assertIn("A3_PERSIST_MUT", decorated_on)
        item_off = dict(item)
        decorated_off = rag_render.render(
            [item_off], {t_p: edge_p}, 100, level_name="L1",
            parent_map={"p1": "/usr/sbin/sshd [p0]"},
            rule_controller=ctrl, rules_enabled=False, decorate=True,
        )
        self.assertNotIn("A3_PERSIST_MUT", decorated_off)
        self.assertEqual(item_off["_rag_rules"], [])

    def trace_identity(self):
        model = judging_mod.cfg.llm_model()
        return {"input_protocol": INPUT_PROTOCOL, "model": model, "request_sha256": request_sha256(
            model, judging_mod.BUNDLE_SYSTEM, "")}

    def test_s4_decision_replay_matches_live_without_llm_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            live_out = tmp_dir / "live.json"
            replay_out = tmp_dir / "replay.json"

            inv_live = build_record()
            model = ScriptedBundleModel()
            deps_live = Deps(scenario=inv_live.scenario, graph=None, record=inv_live, model=model, budget=LlmBudget(), log=lambda _s: None)
            ctx_live = PipelineContext(scenario=inv_live.scenario, out_path=str(live_out))
            candidates = list(inv_live.edges.values())

            live_conf, live_excl, live_kept = s4_decision.run_decision(ctx_live, candidates, None, deps_live)
            self.assertGreater(model.calls, 0)
            trace_file = live_out.with_suffix(".trace.jsonl")
            self.assertTrue(trace_file.is_file())

            inv_replay = build_record()
            deps_replay = Deps(scenario=inv_replay.scenario, graph=None, record=inv_replay, model=None, budget=LlmBudget(), log=lambda _s: None)
            ctx_replay = PipelineContext(
                scenario=inv_replay.scenario,
                out_path=str(replay_out),
                replay_trace=str(trace_file),
            )
            rep_conf, rep_excl, rep_kept = s4_decision.run_decision(ctx_replay, list(inv_replay.edges.values()), None, deps_replay)

            self.assertEqual(ctx_replay.budget.calls, 0)
            self.assertEqual(
                {(e["src"], e["syscall"], e["dst"]) for e in live_conf},
                {(e["src"], e["syscall"], e["dst"]) for e in rep_conf},
            )
            self.assertEqual(
                {(e["src"], e["syscall"], e["dst"]) for e in live_excl},
                {(e["src"], e["syscall"], e["dst"]) for e in rep_excl},
            )
            self.assertEqual(
                {(e["src"], e["syscall"], e["dst"]) for e in live_kept},
                {(e["src"], e["syscall"], e["dst"]) for e in rep_kept},
            )
            self.assertEqual(inv_live.origin, inv_replay.origin)

    def test_guarded_replay_preserves_rule_guard_downgrades(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_file = pathlib.Path(tmp) / "guarded.trace.jsonl"
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_mode="universal", scenario="unit")
            edge = {
                "src": "/bin/bash", "syscall": "write", "dst": "/etc/systemd/system/evil.service",
                "src_label": "Process", "dst_label": "File", "t0": 10, "t1": 10,
            }
            edge2 = {
                "src": "/bin/bash", "syscall": "write", "dst": "/etc/systemd/system/other.service",
                "src_label": "Process", "dst_label": "File", "t0": 11, "t1": 11,
            }
            ctrl.analyze_pool([edge, edge2], set())
            t1 = ("/bin/bash", "write", "/etc/systemd/system/evil.service")
            t2 = ("/bin/bash", "write", "/etc/systemd/system/other.service")
            items = [{
                "id": "B0001", "level": 0, "size": 2,
                "members": [t1, t2],
                "syscall": "write",
            }]
            verdicts = {"B0001": {"id": "B0001", "verdict": "none", "reason": "false dismiss"}}
            guard_stats = ctrl.verify_batch_verdicts(items, verdicts, records={t1: edge, t2: edge2})
            self.assertEqual(guard_stats["recall_downgraded"], 1)
            raw_text = json.dumps({"verdicts": [{"id": "B0001", "verdict": "none", "reason": "false dismiss"}]})
            trace_file.write_text(
                json.dumps({
                    **self.trace_identity(),
                    "scenario": "unit",
                    "items": [{"id": "B0001", "level": 0, "size": 2, "members": [list(t1), list(t2)]}],
                    "result": {
                        "ok": True,
                        "verdicts": verdicts,
                        "_rule_guard_stats": guard_stats,
                        "_raw_text": raw_text,
                        "calls": 1,
                    },
                }) + "\n",
                encoding="utf-8",
            )

            replay = TraceReplay.from_file(trace_file, expected_scenario="unit",
                                           expected_model=self.trace_identity()["model"])
            new_item = dict(items[0], id="B9999")
            res = judging_mod.judge_bundles(replay, [new_item], "", budget=LlmBudget())
            self.assertTrue(res["ok"])
            self.assertTrue(res.get("_replayed"))
            self.assertTrue(res.get("_replay_guarded"))
            self.assertEqual(res["_rule_guard_stats"], guard_stats)
            self.assertEqual(replay.replayed_guard_batches, 1)
            self.assertEqual(replay.replayed_guard_stats, {"guard_" + k: v for k, v in guard_stats.items()})
            self.assertEqual(res["verdicts"]["B9999"]["verdict"], "mixed")
            self.assertIn("recall_guard:A3_PERSIST_MUT", res["verdicts"]["B9999"]["_rule_guard"])

    def test_s4_decision_applies_rule_guard_directly_and_on_unguarded_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)

            def _make_sshd_multi_inv():
                inv = build_record()
                # 给 /usr/sbin/sshd（ScriptedBundleModel 会判 none）放入 2 条同束持久化写边，命中 A3_PERSIST_MUT
                for idx, path in enumerate(("/etc/systemd/system/evil.service", "/etc/systemd/system/other.service"), 90):
                    k_persist = ("/usr/sbin/sshd", "write", path)
                    inv.edges[k_persist] = {
                        "src": "/usr/sbin/sshd", "syscall": "write", "dst": path,
                        "src_label": "Process", "dst_label": "File",
                        "instances": 1, "bytes": 32, "t0": 100 + idx, "t1": 100 + idx,
                        "event_ids": [idx], "process_id": "p2", "dist": 1,
                        "rels": ["p2f"], "channels": 2, "member_processes": ["p2"],
                        "src_identities": [["Process", "p2"]], "dst_identities": [["File", path]],
                        "via": "", "via_kind": "", "via_key": "", "network_protocol": "",
                    }
                return inv

            # 1) 无规则实时运行，产出未经过规则守卫的 trace
            inv_plain = _make_sshd_multi_inv()
            plain_out = tmp_dir / "plain.json"
            deps_plain = Deps(scenario="unit", graph=None, record=inv_plain, model=ScriptedBundleModel(),
                              budget=LlmBudget(), log=lambda _s: None)
            ctx_plain = PipelineContext(scenario="unit", out_path=str(plain_out))
            s4_decision.run_decision(ctx_plain, list(inv_plain.edges.values()), None, deps_plain)
            plain_trace = plain_out.with_suffix(".trace.jsonl")

            # 2) 无规则轨迹的提示词与启用规则后的提示词指纹不一致，默认严格重放必须直接阻断
            inv_rep = _make_sshd_multi_inv()
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_mode="universal", scenario="unit")
            ctrl.analyze_pool(list(inv_rep.edges.values()), set())
            rep_blocked_out = tmp_dir / "blocked_replay.json"
            deps_blocked = Deps(scenario="unit", graph=None, record=inv_rep, model=None,
                                budget=LlmBudget(), log=lambda _s: None)
            ctx_blocked = PipelineContext(scenario="unit", out_path=str(rep_blocked_out), replay_trace=str(plain_trace))
            ctx_blocked.rule_controller = ctrl
            with self.assertRaisesRegex(RuntimeError, "trace 重放未命中束"):
                s4_decision.run_decision(ctx_blocked, list(inv_rep.edges.values()), None, deps_blocked)

            # 3) 启用规则引擎实时运行，产出已核验的新 trace（触发控制点 3 降级）
            inv_live_g = _make_sshd_multi_inv()
            ctrl_live = NeuroSymbolicRuleController(enabled=True, kb_mode="universal", scenario="unit")
            ctrl_live.analyze_pool(list(inv_live_g.edges.values()), set())
            live_g_out = tmp_dir / "guarded_live.json"
            deps_live_g = Deps(scenario="unit", graph=None, record=inv_live_g, model=ScriptedBundleModel(),
                               budget=LlmBudget(), log=lambda _s: None)
            ctx_live_g = PipelineContext(scenario="unit", out_path=str(live_g_out))
            ctx_live_g.rule_controller = ctrl_live
            s4_decision.run_decision(ctx_live_g, list(inv_live_g.edges.values()), None, deps_live_g)
            self.assertGreaterEqual(ctrl_live.stats["guard_recall_downgraded"], 1)

            # 4) 精确严格重放已核验的新 trace → 同指纹通过且不重复触发守卫改判
            guarded_trace = live_g_out.with_suffix(".trace.jsonl")
            inv_rep2 = _make_sshd_multi_inv()
            ctrl2 = NeuroSymbolicRuleController(enabled=True, kb_mode="universal", scenario="unit")
            ctrl2.analyze_pool(list(inv_rep2.edges.values()), set())
            rep2_out = tmp_dir / "guarded_replay_again.json"
            deps_rep2 = Deps(scenario="unit", graph=None, record=inv_rep2, model=None,
                             budget=LlmBudget(), log=lambda _s: None)
            ctx_rep2 = PipelineContext(scenario="unit", out_path=str(rep2_out), replay_trace=str(guarded_trace))
            ctx_rep2.rule_controller = ctrl2
            s4_decision.run_decision(ctx_rep2, list(inv_rep2.edges.values()), None, deps_rep2)
            self.assertEqual(ctrl2.stats["guard_recall_downgraded"], 0)
            self.assertEqual(deps_rep2.model.replayed_guard_stats["guard_recall_downgraded"],
                             ctrl_live.stats["guard_recall_downgraded"])

    def test_guard_counts_require_a_complete_exact_batch(self) -> None:
        identity = self.trace_identity()
        items = [{"id": "B0001", "level": 0, "members": [("a", "read", "b")]},
                 {"id": "B0002", "level": 0, "members": [("a", "read", "c")]}]
        counts = dict(checked_none=0, checked_all=2, recall_downgraded=0, precision_downgraded=1)
        record = {**identity, "scenario": "unit", "items": items,
                  "result": {"ok": True, "_rule_guard_stats": counts}}
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "trace.jsonl"
            path.write_text(json.dumps(record), encoding="utf-8")
            replay = TraceReplay.from_file(path, expected_scenario="unit", expected_model=identity["model"],
                                           strict=False)
            partial = replay.judge_batch(items[:1], identity["request_sha256"])
            relaxed = replay.judge_batch(items, "0" * 64)
            self.assertTrue(relaxed["_replay_relaxed"])
            self.assertNotIn("_rule_guard_stats", partial)
            self.assertNotIn("_rule_guard_stats", relaxed)
            self.assertEqual(replay.missing_guard_batches, 1)
            self.assertEqual(replay.replayed_guard_batches, 0)
            self.assertEqual(replay.replayed_guard_stats, {})

    def test_guard_history_distinguishes_missing_invalid_and_zero_counts(self) -> None:
        identity = self.trace_identity()
        items = [{"id": "B0001", "level": 0, "members": [("a", "read", "b")]}]
        zeros = dict(checked_none=0, checked_all=0, recall_downgraded=0, precision_downgraded=0)
        with tempfile.TemporaryDirectory() as folder:
            for i, counts in enumerate((None, {}, dict(zeros, checked_all=-1), dict(zeros, checked_all=True), zeros)):
                with self.subTest(counts=counts):
                    result = {"ok": True, "_replay_guarded": True}
                    if counts is not None:
                        result["_rule_guard_stats"] = counts
                    path = pathlib.Path(folder) / f"{i}.jsonl"
                    path.write_text(json.dumps({**identity, "scenario": "unit", "items": items, "result": result}),
                                    encoding="utf-8")
                    replay = TraceReplay.from_file(path, expected_scenario="unit", expected_model=identity["model"])
                    response = replay.judge_batch(items, identity["request_sha256"])
                    self.assertTrue(response["_replay_guarded"])
                    self.assertEqual(response.get("_rule_guard_stats"), zeros if counts == zeros else None)
                    self.assertEqual(replay.missing_guard_batches, int(counts != zeros))
                    self.assertEqual(replay.replayed_guard_batches, int(counts == zeros))

    def test_replay_rejects_mismatched_scenario_or_missing_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_file = pathlib.Path(tmp) / "x.trace.jsonl"
            trace_file.write_text(
                json.dumps({
                    **self.trace_identity(),
                    "scenario": "s1",
                    "items": [{"id": "B0001", "level": 0, "size": 1, "members": [["a", "write", "b"]]}],
                    "result": {"ok": True, "verdicts": {"B0001": {"id": "B0001", "verdict": "all", "reason": "ok"}}},
                }) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                TraceReplay.from_file(trace_file, expected_scenario="s2",
                                      expected_model=self.trace_identity()["model"])
            replay = TraceReplay.from_file(trace_file, expected_scenario="s1",
                                           expected_model=self.trace_identity()["model"], strict=True)
            with self.assertRaises(RuntimeError):
                replay.judge_batch([{"id": "B0002", "level": 0, "size": 1, "members": [("x", "read", "y")]}],
                                   self.trace_identity()["request_sha256"])
            with self.assertRaises(RuntimeError):
                judging_mod.judge_bundles(
                    replay, [{"id": "B0001", "level": 0, "members": [("a", "write", "b")]}],
                    "changed input", budget=LlmBudget())
            relaxed = TraceReplay.from_file(trace_file, expected_scenario="s1",
                                            expected_model=self.trace_identity()["model"], strict=False)
            res = judging_mod.judge_bundles(
                relaxed, [{"id": "B0009", "level": 0, "members": [("a", "write", "b")]}],
                "changed input", budget=LlmBudget())
            self.assertTrue(res["ok"])
            self.assertTrue(res["_replay_relaxed"])
            self.assertEqual(res["verdicts"]["B0009"]["verdict"], "all")
            self.assertEqual((relaxed.exact_batches, relaxed.relaxed_batches, relaxed.relaxed_items), (0, 1, 1))
            unseen_res = judging_mod.judge_bundles(
                relaxed, [{"id": "B0010", "level": 0, "members": [("x", "read", "y")]}],
                "changed input", budget=LlmBudget())
            self.assertTrue(unseen_res["ok"])
            self.assertEqual(unseen_res["verdicts"], {})
            self.assertEqual(relaxed.unmatched_items, 1)
            trace_file.write_text(json.dumps({"scenario": "s1"}) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "协议"):
                TraceReplay.from_file(trace_file, expected_scenario="s1",
                                      expected_model=self.trace_identity()["model"])

    def test_relaxed_replay_synthesizes_from_member_verdicts_when_bundle_changes(self) -> None:
        m_all = ("p", "write", "/a")
        m_none = ("p", "write", "/b")
        m_new = ("p", "write", "/c")
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "trace.jsonl"
            rows = [
                {**self.trace_identity(), "scenario": "unit",
                 "items": [{"id": "B0001", "level": 0, "members": [m_all, m_none]}],
                 "result": {"ok": True, "verdicts": {"B0001": {"id": "B0001", "verdict": "mixed", "reason": "split"}}}},
                {**self.trace_identity(), "scenario": "unit",
                 "items": [
                     {"id": "B0002", "level": 1, "members": [m_all]},
                     {"id": "B0003", "level": 1, "members": [m_none]},
                 ],
                 "result": {"ok": True, "verdicts": {
                     "B0002": {"id": "B0002", "verdict": "all", "reason": "attack"},
                     "B0003": {"id": "B0003", "verdict": "none", "reason": "benign"},
                 }}},
            ]
            path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
            replay = TraceReplay.from_file(path, expected_scenario="unit",
                                           expected_model=self.trace_identity()["model"], strict=False)
            ordered = replay.order_members({m_all, m_new})
            self.assertEqual(ordered, [m_all, m_new])
            self.assertEqual((replay.extra_members, replay.unmatched_members), (1, 1))
            mixed_res = judging_mod.judge_bundles(
                replay, [{"id": "B0010", "level": 0, "members": [m_all, m_new]}], "changed", budget=LlmBudget())
            self.assertEqual(mixed_res["verdicts"]["B0010"]["verdict"], "mixed")
            leaf_res = judging_mod.judge_bundles(
                replay, [{"id": "B0011", "level": 2, "members": [m_all]},
                         {"id": "B0012", "level": 2, "members": [m_none]},
                         {"id": "B0013", "level": 2, "members": [m_new]}], "changed", budget=LlmBudget())
            self.assertEqual(leaf_res["verdicts"]["B0011"]["verdict"], "all")
            self.assertEqual(leaf_res["verdicts"]["B0012"]["verdict"], "none")
            self.assertNotIn("B0013", leaf_res["verdicts"])

    def test_failed_batch_replays_once_without_retry_overcount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            live_out = tmp_dir / "live.json"
            replay_out = tmp_dir / "replay.json"

            inv_live = build_record()
            failing_model = Mock()
            failing_model.invoke.side_effect = RuntimeError("upstream timeout")
            deps_live = Deps(
                scenario=inv_live.scenario, graph=None, record=inv_live,
                model=failing_model, budget=LlmBudget(), log=lambda _s: None,
            )
            ctx_live = PipelineContext(scenario=inv_live.scenario, out_path=str(live_out))
            with patch("bundle_judge.client.time.sleep"), patch.object(judging_mod.cfg, "batch_attempts", return_value=2):
                s4_decision.run_decision(ctx_live, list(inv_live.edges.values()), None, deps_live)

            trace_file = live_out.with_suffix(".trace.jsonl")
            inv_replay = build_record()
            deps_replay = Deps(
                scenario=inv_replay.scenario, graph=None, record=inv_replay,
                model=None, budget=LlmBudget(), log=lambda _s: None,
            )
            ctx_replay = PipelineContext(
                scenario=inv_replay.scenario,
                out_path=str(replay_out),
                replay_trace=str(trace_file),
            )
            with patch.object(judging_mod.cfg, "batch_attempts", return_value=3):
                _conf, _excl, rep_kept = s4_decision.run_decision(
                    ctx_replay, list(inv_replay.edges.values()), None, deps_replay,
                )
            self.assertEqual(deps_replay.model.replayed_batches, deps_replay.model.recorded_batches)
            self.assertEqual(len(rep_kept), len(inv_replay.edges))


if __name__ == "__main__":
    unittest.main()
