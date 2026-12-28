"""确认、初筛、碎片过滤与纯内存时序剪枝都通过正式报告入口交付。"""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from causal.heal import collect_written_paths, is_passive_kernel_runtime_edge
from models import PipelineContext
from causal import debris as debris_mod, temporal
import reporting as s7_reporting
from models import edge_key, labels_of, normalize_rel
from models import CandidatePool

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import main as ag_main  # noqa: E402
import score_report_product as scorer_mod  # noqa: E402


def _raw_ev(
    eid: int,
    rel: str,
    src_key: str,
    dst_key: str,
    action: str,
    start: int | None,
    *,
    finish: int | None = None,
    result: int | None = 0,
    src_file_type: str | None = None,
    syscall: str = "",
) -> dict:
    rel_short = normalize_rel(rel)
    src_kind, dst_kind = labels_of(rel_short)
    rel_full = f"{src_kind}To{dst_kind}"
    end_val = start if finish is None else finish
    return {
        "id": f"{rel_full}:{eid}:{action}",
        "event_id": eid,
        "rel": rel_short,
        "rel_full": rel_full,
        "action": action,
        "syscall": syscall,
        "start_ns": start,
        "end_ns": end_val,
        "result": result,
        "src_kind": src_kind,
        "src_key": src_key,
        "src_host": "host",
        "src_file_type": src_file_type,
        "dst_kind": dst_kind,
        "dst_key": dst_key,
        "dst_host": "host",
    }


class TestGraphDelivery(unittest.TestCase):
    def test_temporal_pruning_records_process_protection_evidence(self):
        events = [
            _raw_ev(1, "p2p", "parent", "worker", "exec", 1, result=0),
            _raw_ev(2, "f2p", "pipe", "worker", "read", 2, result=12, src_file_type="pipe"),
            _raw_ev(3, "f2p", "file", "worker", "read", 2, result=12, src_file_type="file"),
            _raw_ev(4, "n2p", "network", "parent", "recv", 1, result=2),
            _raw_ev(5, "p2p", "worker", "parent", "exit", 3, result=None),
            _raw_ev(6, "p2n", "parent", "network", "send", 4, result=2),
            _raw_ev(7, "p2f", "other", "alert-file", "write", 5, result=2),
            _raw_ev(8, "f2p", "pipe", "other-worker", "read", 2, result=12, src_file_type="pipe"),
            # 用另一个已经确认的后续输出支持读取，待查的退出事件本身不参与证明。
            _raw_ev(9, "p2f", "worker", "out", "write", 3, result=2),
        ]
        confirmed_map = {
            (f"c{i}", "e", f"d{i}"): {"event_ids": [i], "rels": [rel], "origin": "confirmed", "class": "anchor"}
            for i, rel in [(1, "p2p"), (4, "n2p"), (6, "p2n"), (7, "p2f"), (9, "p2f")]
        }
        pending = [dict(event_ids=[i], rels=[rel], origin="kept") for i, rel in
                   [(2, "f2p"), (3, "f2p"), (5, "p2p"), (8, "f2p")]]
        deps = SimpleNamespace(record=SimpleNamespace(
            poi_rows=[dict(event_id=7, rel="p2f", action="write")],
            raw_events=events,
            database="unit-v2", scenario="unit", run_id="unit",
        ))
        with redirect_stdout(io.StringIO()):
            _kept_conf, kept, removed, stats = temporal.run_bidirectional(deps, confirmed_map, pending)
        self.assertEqual([e["event_ids"] for e in kept], [[2], [5]])
        self.assertEqual([e["event_ids"] for e in removed], [[3], [8]])
        self.assertEqual(kept[0]["process_guard_evidence"][2][1:], [1, 9])
        self.assertEqual(kept[1]["process_guard_evidence"][5][1:], [1, 4, 6])
        self.assertEqual(stats["protected_edges"], 2)

    def test_temporal_pruning_uses_alert_and_keeps_unresolved_events(self):
        events = [
            _raw_ev(4, "p2n", "process", "network", "send", 10, finish=12),
            _raw_ev(1, "f2p", "file1", "process", "read", 4, finish=5),
            _raw_ev(2, "f2p", "file2", "other2", "read", 13, finish=14),
            _raw_ev(3, "f2p", "file3", "other", "read", None, finish=5),
        ]
        pending = [dict(event_ids=[i], rels=["f2p"], origin="kept") for i in (1, 2, 3, 5)]
        deps = SimpleNamespace(record=SimpleNamespace(
            poi_rows=[dict(event_id=4, rel="p2n", action="send")],
            raw_events=events,
            database="unit-v2", scenario="unit", run_id="unit",
        ))
        with redirect_stdout(io.StringIO()):
            _kept_conf, kept, removed, stats = temporal.run_bidirectional(deps, {}, pending)
        self.assertEqual([e["event_ids"] for e in kept], [[1], [3], [5]])
        self.assertEqual([e["event_ids"] for e in removed], [[2]])
        self.assertEqual(removed[0]["origin"], "excluded")
        self.assertEqual(stats["kept_incomplete_edges"], 1)

    def test_scoring_excludes_explicitly_rejected_but_keeps_remaining_and_unclassified(self):
        alert = {"src": "/bin/tool", "syscall": "write", "dst": "/tmp/report",
                 "rels": ["p2f"], "origin": "confirmed", "class": "anchor", "event_ids": [3]}
        predecessor = {"src": "/tmp/cache", "syscall": "read", "dst": "/bin/tool",
                       "rels": ["f2p"], "event_ids": [2], "effects": ["success"]}
        rejected = {"src": "/usr/lib/libc.so.6", "syscall": "read", "dst": "/bin/tool",
                    "rels": ["f2p"], "event_ids": [4]}
        upstream = {"src": "/bin/helper", "syscall": "write", "dst": "/tmp/cache",
                    "rels": ["p2f"], "event_ids": [1]}
        alert_key = edge_key(alert)
        with tempfile.TemporaryDirectory() as folder:
            report_path = Path(folder) / "report.json"
            ctx = PipelineContext(scenario="unit", out_path=str(report_path))
            ctx.anchor_triples = [alert_key]
            ctx.anchor_keys = {alert_key}
            pool = CandidatePool([alert, predecessor, rejected, upstream])
            confirmed, debris, pending, excluded = debris_mod.run_post_pruning(
                ctx, {alert_key: alert}, pool, [], [],
                [dict(predecessor, verdict="skipped", reason="待复核")],
                [dict(rejected, origin="excluded", verdict="none", reason="模型判无关")],
            )

            def score(path, _gt, *, scenario):
                report = json.loads(Path(path).read_text(encoding="utf-8"))
                self.assertEqual(scenario, "unit")
                self.assertEqual([edge["event_ids"] for edge in report["edges"]], [[3], [2], [1]])
                self.assertEqual([edge["origin"] for edge in report["edges"]], ["confirmed", "kept", "kept"])
                self.assertNotIn("effects", report["edges"][1])
                self.assertEqual([edge["event_ids"] for edge in report["excluded"]], [[4]])
                self.assertEqual(report["stats"]["pruned_noise_count"], 1)
                return dict.fromkeys(("recall", "precision", "steps_hit", "steps_total", "reported_triples",
                                      "must_hits", "gt_edges", "rule_hits", "rules_total",
                                      "rule_misses", "correct_edges"), 0)

            with redirect_stdout(io.StringIO()):
                summary = s7_reporting.run_reporting(ctx, confirmed, pending, excluded, [], [], [], debris, {})
            with (patch.object(scorer_mod, "evaluate", side_effect=score) as scorer,
                  redirect_stdout(io.StringIO())):
                result = ag_main._score_report(ctx, summary)
            scorer.assert_called_once()
        self.assertEqual(result["retained_edges"], 3)
        self.assertEqual(result["confirmed_edges"], 1)

    def test_stage6_keeps_business_file_mmap_while_filtering_shlib_mmap(self):
        """验证碎片过滤 不再无条件删除业务文件的 mmap（如 Apache 读取 joomla.xml），同时继续排除被动共享库 mmap。"""
        alert = {"src": "/usr/sbin/apache2", "syscall": "write", "dst": "/tmp/out",
                 "src_label": "Process", "dst_label": "File",
                 "rels": ["p2f"], "origin": "confirmed", "class": "anchor", "event_ids": [1]}
        web_mmap = {"src": "/srv/www/portal/joomla.xml", "syscall": "mmap", "dst": "/usr/sbin/apache2",
                    "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "event_ids": [2]}
        shlib_mmap = {"src": "/lib/x86_64-linux-gnu/libc.so.6", "syscall": "mmap", "dst": "/usr/sbin/apache2",
                      "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "event_ids": [3]}
        ak = edge_key(alert)
        ctx = PipelineContext(scenario="unit", out_path="")
        ctx.anchor_triples = [ak]
        ctx.anchor_keys = {ak}
        pool = CandidatePool([alert, web_mmap, shlib_mmap])
        _conf, _debris, pending, excluded = debris_mod.run_post_pruning(
            ctx, {ak: alert}, pool, [], [],
            [dict(web_mmap, verdict="skipped"), dict(shlib_mmap, verdict="skipped")],
            [],
        )
        pending_srcs = {e["src"] for e in pending}
        excluded_srcs = {e["src"] for e in excluded}
        self.assertIn("/srv/www/portal/joomla.xml", pending_srcs)
        self.assertIn("/lib/x86_64-linux-gnu/libc.so.6", excluded_srcs)

    def test_runtime_passive_filter_handles_so_and_pyc_without_blocking_sock(self):
        self.assertTrue(is_passive_kernel_runtime_edge({
            "src": "/snap/firefox/8803/usr/lib/libxul.so", "syscall": "read", "dst": "/usr/bin/firefox",
        }))
        self.assertTrue(is_passive_kernel_runtime_edge({
            "src": "/usr/lib/python3/__pycache__/os.cpython-310.pyc", "syscall": "read", "dst": "/usr/bin/python3",
        }))
        self.assertFalse(is_passive_kernel_runtime_edge({
            "src": "/run/php/php8.1-fpm.sock", "syscall": "read", "dst": "/usr/sbin/php-fpm8.1",
        }))
        self.assertFalse(is_passive_kernel_runtime_edge(
            {"src": "/tmp/evil.so", "syscall": "read", "dst": "/usr/bin/app"},
            written_paths={"/tmp/evil.so"},
        ))
        # 新安装程序 /usr/bin/nmap 在 written_paths 里时，其加载未污染 libc.so.6 仍判定为被动运行库
        self.assertTrue(is_passive_kernel_runtime_edge(
            {"src": "/lib/x86_64-linux-gnu/libc.so.6", "syscall": "mmap", "dst": "/usr/bin/nmap",
             "src_label": "File", "dst_label": "Process", "rels": ["f2p"]},
            written_paths={"/usr/bin/nmap"},
        ))
        # ldconfig 更新 /etc/ld.so.cache 不计为篡改，非 ldconfig 写入则严格计为篡改
        written = collect_written_paths([
            {"src": "/sbin/ldconfig.real", "syscall": "rename", "dst": "/etc/ld.so.cache",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/bin/bash", "syscall": "write", "dst": "/etc/ld.so.preload",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
        ])
        self.assertNotIn("/etc/ld.so.cache", written)
        self.assertIn("/etc/ld.so.preload", written)

    def test_run_bidirectional_prunes_isolated_components_and_blocks_hub_traversal(self):
        events = [
            _raw_ev(1, "p2f", "anchor_proc", "payload_file", "write", 10),
            _raw_ev(2, "p2f", "fwupd_proc", "dev_null", "write", 2),
            _raw_ev(3, "f2p", "dev_null", "anchor_proc", "read", 5),
            _raw_ev(4, "f2p", "udev_file", "fwupd_proc", "read", 1),
            _raw_ev(5, "p2p", "child_cat", "postinst_proc", "exit", 12),
            _raw_ev(6, "p2f", "postinst_proc", "svc_unit", "write", 11),
            _raw_ev(7, "p2f", "child_cat", "sync_bin", "write", 12),
        ]
        confirmed_map = {}
        for edge in (
            {"src": "/bin/sh", "syscall": "write", "dst": "/tmp/payload", "rels": ["p2f"], "origin": "confirmed", "class": "anchor", "event_ids": [1]},
            {"src": "/usr/libexec/fwupd", "syscall": "write", "dst": "/dev/null", "rels": ["p2f"], "origin": "confirmed", "event_ids": [2]},
            {"src": "/run/udev/data/b7:5", "syscall": "read", "dst": "/usr/libexec/fwupd", "rels": ["f2p"], "origin": "confirmed", "event_ids": [4]},
            {"src": "/var/lib/dpkg/info/pkg.postinst", "syscall": "write", "dst": "/etc/systemd/system/x.service", "rels": ["p2f"], "origin": "confirmed", "event_ids": [6]},
        ):
            confirmed_map[edge_key(edge)] = edge
        pending = [
            {"src": "/dev/null", "syscall": "read", "dst": "/bin/sh", "rels": ["f2p"], "origin": "kept", "event_ids": [3]},
            {"src": "/usr/bin/cat", "syscall": "write", "dst": "/usr/local/bin/x-agent", "rels": ["p2f"], "origin": "kept", "event_ids": [7]},
            {"src": "/usr/bin/cat", "syscall": "exit", "dst": "/var/lib/dpkg/info/pkg.postinst", "rels": ["p2p"], "origin": "kept", "event_ids": [5]},
        ]
        deps = SimpleNamespace(record=SimpleNamespace(
            database="unit", scenario="unit", run_id="r1",
            poi_rows=[{"event_id": 1, "rel": "p2f", "action": "write"}],
            raw_events=events,
        ))
        with redirect_stdout(io.StringIO()):
            kept_conf, kept_unex, removed, _ = temporal.run_bidirectional(deps, confirmed_map, pending)

        kept_eids = {e["event_ids"][0] for e in kept_conf.values()} | {e["event_ids"][0] for e in kept_unex}
        self.assertIn(1, kept_eids)
        self.assertIn(6, kept_eids)
        self.assertIn(7, kept_eids)
        self.assertNotIn(4, kept_eids)
        removed_eids = {e["event_ids"][0] for e in removed}
        self.assertIn(4, removed_eids)

    def test_run_bidirectional_blocks_kept_dpkg_library_rename_and_bg_pkg_daemons(self):
        events = [
            _raw_ev(1, "p2f", "java_proc", "payload", "write", 10),
            _raw_ev(2, "f2p", "rt_jar", "java_proc", "read", 5),
            _raw_ev(3, "p2f", "dpkg_proc", "rt_jar", "rename", 2),
            _raw_ev(4, "p2p", "ua_proc", "dpkg_proc", "exec", 1),
            _raw_ev(5, "p2f", "ua_proc", "apt_state", "write", 1),
        ]
        confirmed_map = {}
        for edge in (
            {"src": "/usr/bin/java", "syscall": "write", "dst": "/tmp/p", "rels": ["p2f"], "origin": "confirmed", "class": "anchor", "event_ids": [1]},
            {"src": "/usr/lib/jvm/rt.jar", "syscall": "read", "dst": "/usr/bin/java", "rels": ["f2p"], "origin": "confirmed", "event_ids": [2]},
            {"src": "/usr/bin/unattended-upgrade", "syscall": "write", "dst": "/var/lib/apt/extended_states.x", "rels": ["p2f"], "origin": "confirmed", "event_ids": [5]},
        ):
            confirmed_map[edge_key(edge)] = edge
        pending = [
            {"src": "/usr/bin/dpkg", "syscall": "rename", "dst": "/usr/lib/jvm/rt.jar", "rels": ["p2f"], "origin": "kept", "event_ids": [3]},
            {"src": "/usr/bin/unattended-upgrade", "syscall": "execve", "dst": "/usr/bin/dpkg", "rels": ["p2p"], "origin": "kept", "event_ids": [4]},
        ]
        deps = SimpleNamespace(record=SimpleNamespace(
            database="unit", scenario="unit", run_id="r2",
            poi_rows=[{"event_id": 1, "rel": "p2f", "action": "write"}],
            raw_events=events,
        ))
        with redirect_stdout(io.StringIO()):
            kept_conf, kept_unex, removed, _ = temporal.run_bidirectional(deps, confirmed_map, pending)

        kept_eids = {e["event_ids"][0] for e in kept_conf.values()} | {e["event_ids"][0] for e in kept_unex}
        self.assertIn(1, kept_eids)
        self.assertIn(2, kept_eids)
        self.assertNotIn(4, kept_eids)
        self.assertNotIn(5, kept_eids)

    def test_run_bidirectional_preserves_pending_persistence_symlink(self):
        """验证时序剪枝 对待复核的持久化目录修改边（如 systemd symlink /etc/systemd/system/...）同步实施保护。"""
        events = [
            _raw_ev(1, "p2f", "agent_proc", "out_file", "write", 20),
            _raw_ev(2, "p2f", "systemd_proc", "timer_link", "symlink", 10, syscall="symlink"),
        ]
        anchor = {
            "src": "/usr/local/bin/agent", "syscall": "write", "dst": "/tmp/out",
            "rels": ["p2f"], "origin": "confirmed", "class": "anchor", "event_ids": [1],
        }
        pending_persist = {
            "src": "/usr/lib/systemd/systemd", "syscall": "symlink",
            "dst": "/etc/systemd/system/timers.target.wants/evil.timer",
            "rels": ["p2f"], "origin": "kept", "event_ids": [2],
        }
        deps = SimpleNamespace(record=SimpleNamespace(
            database="unit", scenario="unit", run_id="r3",
            poi_rows=[{"event_id": 1, "rel": "p2f", "action": "write"}],
            raw_events=events,
        ))
        with redirect_stdout(io.StringIO()):
            _kept_conf, kept_unex, removed, _ = temporal.run_bidirectional(
                deps, {edge_key(anchor): anchor}, [pending_persist]
            )
        self.assertEqual([e["event_ids"] for e in kept_unex], [[2]])
        self.assertEqual(removed, [])
