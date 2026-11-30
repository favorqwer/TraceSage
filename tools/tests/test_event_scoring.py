import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from score_event_product import load_evidence, output_event_ids, score_events


class EventScoringTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        gt_path = root / "gt.json"
        mapping_path = root / "mapping.json"
        anchor = {"uuid": "anchor", "host": "host", "member": "capture.json", "line": 1, "timestamp_ns": 5}
        required = {**anchor, "uuid": "other", "line": 2, "timestamp_ns": 4}
        self.gt = {"scenario": "fixture", "poi": anchor, "steps": [
            {"id": "entry", "events": [{**required, "role": "required"}], "groups": []},
            {"id": "cleanup", "events": [{**anchor, "role": "POI"}], "groups": []},
        ]}
        graph = str(root / "fixture.tsg")
        poi = {"event_id": 51, "start_ns": 5}
        gt_bytes = json.dumps(self.gt).encode()
        gt_path.write_bytes(gt_bytes)
        mapping_path.write_text(json.dumps({"scenario": "fixture", "graph": graph, "poi_edges": [poi], "events": [
            {"raw": anchor, "role": "POI", "step": "cleanup", "status": "mapped", "edges": [poi]},
            {"raw": required, "role": "required", "step": "entry", "status": "mapped", "edges": [{"event_id": 52}]},
        ]}), encoding="utf-8")
        self.config = {"raw_gt": str(gt_path), "raw_gt_sha256": hashlib.sha256(gt_bytes).hexdigest(),
                       "graph": graph, "mapping": str(mapping_path), "poi": poi}
        self.evidence = load_evidence(self.config)

    def test_all_native_formats_score_poi_only_from_retained_events(self):
        header = {"poi": {"event_id": 51}, "poi_event_id": 51}
        for method, edge_key in (("backward", None), ("depcomm", None), ("depimpact", "final_edges"), ("tracesage", "edges")):
            for ids, hit in (([], False), ([52], False), ([51], True), ([51, 51], True)):
                product = {**header, **({"event_ids": ids} if edge_key is None else
                                       {edge_key: [{"event_ids": [event_id]} for event_id in ids]})}
                with self.subTest(method=method, ids=ids):
                    result = score_events(output_event_ids(method, product), self.evidence)
                    whole = result["scopes"]["all"]
                    cleanup = next(step for step in whole["steps"] if step["step"] == "cleanup")
                    self.assertEqual(whole["required_total"], 2)
                    self.assertEqual(whole["total_steps"], 2)
                    self.assertEqual(whole["required_hits"], int(hit) + (52 in ids))
                    self.assertEqual(result["poi_hit"], hit)
                    self.assertEqual(cleanup["complete"], hit)
                    self.assertEqual(len(cleanup["required"]), 1)
                    self.assertEqual(result["scopes"]["after_poi"]["required_total"], 0)

    def test_duplicate_gt_anchor_is_rejected(self):
        cleanup = self.gt["steps"][1]
        cleanup["events"].append(cleanup["events"][0])
        revised = json.dumps(self.gt).encode()
        Path(self.config["raw_gt"]).write_bytes(revised)
        self.config["raw_gt_sha256"] = hashlib.sha256(revised).hexdigest()
        with self.assertRaisesRegex(ValueError, "scored more than once"):
            load_evidence(self.config)

    def test_cli_has_no_poi_exclusion_switch(self):
        result = subprocess.run([sys.executable, "-B", str(TOOLS / "score_event_product.py"),
                                 "--scope", "unused", "batch", "--runs-dir", "unused", "--out-dir", "unused",
                                 "--exclude-poi"], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unrecognized arguments: --exclude-poi", result.stderr)
