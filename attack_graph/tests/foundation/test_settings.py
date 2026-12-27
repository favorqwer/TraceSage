"""参数文件读取的单测（不需要数据库、不需要模型）。

钉住三件事：参数文件的取值生效；缺项 / 类型不对 / 超范围都回落到内置默认值并留一条说明；
文件缺失时全部用默认值。
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from config_support import temp_config  # noqa: E402
import config_loader as settings  # noqa: E402


class ConfigFileTest(unittest.TestCase):
    def test_values_come_from_file(self) -> None:
        with temp_config({"bundle": {"batch": 5}, "llm": {"timeout_seconds": 9},
                          "logging": {"text_limit": 33}}):
            self.assertEqual(settings.bundle_batch(), 5)
            self.assertEqual(settings.llm_timeout_seconds(), 9)
            self.assertEqual(settings.log_text_limit(), 33)
            self.assertEqual(settings.config_warnings(), [])

    def test_missing_key_falls_back_to_default(self) -> None:
        with temp_config({"bundle": {"batch": 5}}):
            self.assertEqual(settings.bundle_batch(), 5)
            self.assertEqual(settings.max_concurrency(), 12, "没写的项用内置默认值")

    def test_missing_file_uses_all_defaults(self) -> None:
        with temp_config({}):
            path = settings.use_config(pathlib.Path(tempfile.gettempdir()) / "not-there.toml")
            try:
                self.assertEqual(settings.bundle_batch(), 40)
                self.assertEqual(settings.bundle_samples(), 8)
                self.assertEqual(settings.llm_timeout_seconds(), 60)
                self.assertTrue(settings.risk_schedule_enabled())
                self.assertFalse(settings.config_warnings(), "文件缺失不算问题，静默用默认值")
            finally:
                settings.use_config(None)
                self.assertFalse(path.exists())

    def test_bad_type_and_range_fall_back_with_warning(self) -> None:
        with temp_config({"bundle": {"batch": "很多", "cap_calls": -1},
                          "render": {"reason_max_chars": "40"}}):
            self.assertEqual(settings.bundle_batch(), 40)
            self.assertEqual(settings.bundle_cap_calls(), 0)
            self.assertEqual(settings.reason_max_chars(), 40)
            warnings = settings.config_warnings()
            self.assertEqual(len(warnings), 3, warnings)
            self.assertTrue(any("bundle.batch" in w for w in warnings))
            self.assertTrue(any("bundle.cap_calls" in w for w in warnings))
            self.assertTrue(any("render.reason_max_chars" in w for w in warnings))

    def test_boolean_switch_and_enum(self) -> None:
        with temp_config({"judge": {"thinking": True},
                          "bundle": {"vacuous_guard": False, "none_guard": "别的写法"}}):
            self.assertTrue(settings.thinking_enabled())
            self.assertFalse(settings.vacuous_guard_enabled())
            self.assertEqual(settings.none_guard(), "hot", "档位取值不认识时回到受支持的默认档")

    def test_default_file_is_the_repo_one(self) -> None:
        settings.use_config(None)
        self.assertEqual(settings.config_path(), settings.CONFIG_FILE)
        self.assertTrue(settings.config_path().is_file(), "默认参数文件必须存在")
        self.assertEqual(settings.bundle_batch(), 40)
        self.assertEqual(settings.warrant_rules(), ["deriv", "proc"])
        self.assertEqual(settings.config_warnings(), [])

    def test_darpa_scenarios_file_switch_and_restore(self) -> None:
        darpa_cfg = settings.CONFIG_DIR / "scenarios_darpa.json"
        self.assertTrue(darpa_cfg.is_file(), "DARPA 九场景清单必须存在")
        try:
            settings.use_scenarios_file(darpa_cfg)
            names = settings.available_scenarios()
            self.assertEqual(len(names), 9)
            self.assertIn("E3_THEIA_3.3_Firefox", names)
            self.assertIn("E5_TRACE_2_20190510_SSH", names)
            sc = settings.load_scenario("E5_TRACE_2_20190510_SSH")
            self.assertEqual(sc.poi.kind, "Process")
            self.assertEqual(sc.poi.rel, "p2p")
        finally:
            settings.use_scenarios_file(None)
        self.assertEqual(len(settings.available_scenarios()), 10)

    def test_llm_budget_thread_safe_charge(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from models import LlmBudget

        budget = LlmBudget()

        def worker(_idx: int) -> None:
            for _ in range(100):
                budget.charge("bundle", 10, 5, 1.5, ok=True, prompt_chars=50, out_chars=20)

        with ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(worker, range(12)))
        self.assertEqual(budget.calls, 1200)
        self.assertEqual(budget.tokens_in, 12000)
        self.assertEqual(budget.tokens_out, 6000)
        self.assertEqual(budget.by_node["bundle"], 1200)

    def test_fanout_allows_clone_and_heal_accepts_darpa_bare_process_name(self) -> None:
        from bundle_judge.gates import fanout_split
        from causal.heal import _is_valid_exec_target

        triple = ("/bin/sh", "clone", "/bin/sh")
        item = {"id": "B001", "size": 1, "parent": {"bid": "B000"}, "members": [triple]}
        records = {
            triple: {
                "src": "/bin/sh", "syscall": "clone", "dst": "/bin/sh",
                "src_label": "Process", "dst_label": "Process", "rels": ["p2p"],
            }
        }
        ask, skipped, skipped_kept, _ = fanout_split([item], set(), 1, records=records)
        self.assertEqual(len(ask), 1)
        self.assertEqual(skipped, set())
        self.assertEqual(skipped_kept, set())
        self.assertTrue(_is_valid_exec_target("firefox"))
        self.assertTrue(_is_valid_exec_target("/usr/bin/curl"))
        self.assertFalse(_is_valid_exec_target("pipe:[123]"))
        self.assertFalse(_is_valid_exec_target("10.0.0.1:80->10.0.0.2:443"))
        self.assertFalse(_is_valid_exec_target("<NA>"))


if __name__ == "__main__":
    unittest.main()
