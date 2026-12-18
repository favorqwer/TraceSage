"""路径级标准答案 Schema 与 6 项校验门禁单元测试。"""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path.path_gt import (
    SUPPORTED_PATH_GT_VERSION,
    PathGroundTruth,
    PathStep,
    PoiSpec,
    PossibleRule,
    TruePath,
    load_path_gt,
    save_path_gt,
)
from attack_path.path_gt_validator import EdgeRecord, validate_path_gt


class _MemIndex:
    def __init__(self, edges: list[EdgeRecord]) -> None:
        self._by_eid: dict[int, list[EdgeRecord]] = {}
        for e in edges:
            self._by_eid.setdefault(e.event_id, []).append(e)

    def find_by_event_id(self, event_id: int) -> list[EdgeRecord]:
        return list(self._by_eid.get(event_id, ()))


class TestPathGTValidator(unittest.TestCase):
    def _sample_index(self) -> _MemIndex:
        return _MemIndex([
            EdgeRecord(10, "NetworkToProcess", "recv", "Network", "1.1.1.1:80->2.2.2.2:80", "Process", "p1", 100, 100, "", "/usr/sbin/nginx"),
            EdgeRecord(20, "ProcessToFile", "write", "Process", "p1", "File", "/tmp/a.sh", 200, 200, "/usr/sbin/nginx", ""),
            EdgeRecord(30, "FileToProcess", "exec", "File", "/tmp/a.sh", "Process", "p2", 300, 300, "", "/bin/sh"),
            EdgeRecord(40, "ProcessToFile", "write", "Process", "p2", "File", "/srv/data/f1.enc", 400, 400, "/bin/sh", ""),
            EdgeRecord(41, "ProcessToFile", "write", "Process", "p2", "File", "/srv/data/f2.enc", 410, 410, "/bin/sh", ""),
            EdgeRecord(50, "ProcessToFile", "write", "Process", "p2", "File", "/srv/data/README.txt", 500, 500, "/bin/sh", ""),
        ])

    def _valid_gt(self) -> PathGroundTruth:
        return PathGroundTruth(
            format_version=1,
            scenario="test_sc",
            poi=PoiSpec(50, "ProcessToFile", "write", "p2", "/srv/data/README.txt", "勒索信落盘"),
            physical_breaks=(),
            true_paths=(
                TruePath(
                    path_id="P1",
                    role="primary",
                    name="Web 漏洞至勒索信主链",
                    description="测试完整主链",
                    reachable_in_phase1_dag=True,
                    entry_event_id=10,
                    entry_category="external_network",
                    steps=(
                        PathStep("S1", "A1", "接收攻击请求", "exact", (10,), "NetworkToProcess", ("recv",), "1.1.1.1:80->2.2.2.2:80", "p1"),
                        PathStep("S2", "A2", "写入脚本", "exact", (20,), "ProcessToFile", ("write",), "p1", "/tmp/a.sh"),
                        PathStep("S3", "A3", "执行脚本", "exact", (30,), "FileToProcess", ("exec",), "/tmp/a.sh", "p2"),
                        PathStep("S4", "A4", "写出勒索信", "exact", (50,), "ProcessToFile", ("write",), "p2", "/srv/data/README.txt"),
                    ),
                ),
            ),
            reviewed_by_human=True,
        )

    def test_valid_path_and_roundtrip_json(self) -> None:
        gt = self._valid_gt()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test.path_gt.json"
            save_path_gt(gt, p)
            loaded = load_path_gt(p)
        rep = validate_path_gt(loaded, self._sample_index())
        self.assertTrue(rep.passed, rep.errors)

    def test_rejects_missing_event_id(self) -> None:
        gt = self._valid_gt()
        bad_step = PathStep("S2", "A2", "不存在事件", "exact", (999,), "ProcessToFile", ("write",), "p1", "/tmp/a.sh")
        bad = PathGroundTruth(
            1, gt.scenario, gt.poi, (),
            (TruePath("P1", "primary", "n", "d", True, 10, "external_network", (gt.true_paths[0].steps[0], bad_step, gt.true_paths[0].steps[3])),),
        )
        rep = validate_path_gt(bad, self._sample_index())
        self.assertFalse(rep.passed)
        self.assertTrue(any("999" in e for e in rep.errors))

    def test_rejects_broken_entity_chain_and_time_inversion(self) -> None:
        idx = self._sample_index()
        # 故意颠倒 S3 和 S2 顺序：既时间倒挂又实体不衔接
        s1, s2, s3, s4 = self._valid_gt().true_paths[0].steps
        bad = PathGroundTruth(
            1, "test_sc", self._valid_gt().poi, (),
            (TruePath("P1", "primary", "n", "d", True, 10, "external_network", (s1, s3, s2, s4)),),
        )
        rep = validate_path_gt(bad, idx)
        self.assertFalse(rep.passed)
        self.assertTrue(any("实体因果断开" in e for e in rep.errors))
        self.assertTrue(any("时间倒挂" in e for e in rep.errors))

    def test_rejects_missing_poi_at_end(self) -> None:
        s1, s2, s3, _ = self._valid_gt().true_paths[0].steps
        bad = PathGroundTruth(
            1, "test_sc", self._valid_gt().poi, (),
            (TruePath("P1", "primary", "n", "d", True, 10, "external_network", (s1, s2, s3)),),
        )
        rep = validate_path_gt(bad, self._sample_index())
        self.assertFalse(rep.passed)
        self.assertTrue(any("未包含场景 POI" in e for e in rep.errors))

    def test_possible_rule_step_validates(self) -> None:
        s1, s2, s3, _ = self._valid_gt().true_paths[0].steps
        rule = PossibleRule(
            rel_full="ProcessToFile",
            actions=("write",),
            dst_key_prefixes=("/srv/data/",),
            dst_key_suffixes=(".enc",),
            start_ns_min=350,
            start_ns_max=450,
            matched_event_ids=(40, 41),
        )
        s_enc = PathStep("S4", "A4", "批量加密业务文件", "possible", possible_rule=rule)
        # 末步由 p2 写 README.txt（注：s_enc 目标是文件，这里仅测 s3->s_enc 规则校验与终点）
        idx = self._sample_index()
        gt = PathGroundTruth(
            1, "test_sc", PoiSpec(40, "ProcessToFile", "write", "p2", "/srv/data/f1.enc"), (),
            (TruePath("P1", "primary", "n", "d", True, 10, "external_network", (s1, s2, s3, s_enc)),),
        )
        rep = validate_path_gt(gt, idx)
        self.assertTrue(rep.passed, rep.errors)



    def test_same_event_id_clone_before_exec_is_valid(self) -> None:
        idx = _MemIndex([
            EdgeRecord(10, "ProcessToProcess", "clone", "Process", "p1", "Process", "p2_init", 100, 100),
            EdgeRecord(10, "ProcessToProcess", "exec", "Process", "p2_init", "Process", "p2_bin", 100, 100),
            EdgeRecord(20, "ProcessToFile", "write", "Process", "p2_bin", "File", "/tmp/out", 200, 200),
        ])
        gt = PathGroundTruth(
            format_version=SUPPORTED_PATH_GT_VERSION,
            scenario="demo_clone_exec",
            poi=PoiSpec(event_id=20, rel_full="ProcessToFile", action="write", src_key="p2_bin", dst_key="/tmp/out"),
            physical_breaks=(),
            true_paths=(
                TruePath(
                    path_id="P1",
                    role="primary",
                    name="clone-exec",
                    description="same eid clone->exec",
                    reachable_in_phase1_dag=True,
                    entry_event_id=10,
                    entry_category="test",
                    steps=(
                        PathStep("S01", "A1", "clone", "exact", (10,), "ProcessToProcess", ("clone",), "p1", "p2_init"),
                        PathStep("S02", "A1", "exec", "exact", (10,), "ProcessToProcess", ("exec",), "p2_init", "p2_bin"),
                        PathStep("S03", "A1", "write", "exact", (20,), "ProcessToFile", ("write",), "p2_bin", "/tmp/out"),
                    ),
                ),
            ),
            reviewed_by_human=True,
        )
        rep = validate_path_gt(gt, idx)
        self.assertTrue(rep.passed, rep.errors)

    def test_all_10_formal_path_gt_files_load_cleanly(self) -> None:
        gt_dir = Path(__file__).resolve().parents[2] / "groundtruth" / "sysdig" / "path"
        files = sorted(gt_dir.glob("*.path_gt.json"))
        self.assertEqual(len(files), 10)
        for fp in files:
            gt = load_path_gt(fp)
            self.assertEqual(gt.format_version, SUPPORTED_PATH_GT_VERSION)
            self.assertTrue(gt.reviewed_by_human, f"{fp.name} must be human reviewed")
            self.assertGreaterEqual(len(gt.true_paths), 1, f"{fp.name} has no true_paths")


if __name__ == "__main__":
    unittest.main(verbosity=2)
