"""Trace a DARPA CDM ground-truth event through the importer to its TSG edges."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from parser.tsg_format import TSGReader  # noqa: E402


def raw_key(host: str, uuid: str, timestamp: int) -> tuple[str, str, int]:
    return host.upper(), uuid.upper(), timestamp


def map_groundtruth(gt: dict, event_log: Path, graph: Path) -> dict:
    targets = {}
    for step in gt["steps"]:
        for event in step["events"]:
            key = raw_key(event["host"], event["uuid"], event["timestamp_ns"])
            if key in targets:
                raise ValueError(f"重复的 GT 原始事件：{key}")
            targets[key] = {"step": step["id"], "role": event["role"], "raw": event}
        for group in step["groups"]:
            for event in group["events"]:
                key = raw_key(event["host"], event["uuid"], event["timestamp_ns"])
                if key in targets:
                    raise ValueError(f"重复的 GT 原始事件：{key}")
                targets[key] = {"step": step["id"], "role": "activity_group", "raw": event}

    matches = {}
    with event_log.open(encoding="utf-8", newline="") as source:
        rows = csv.DictReader(source)
        required = {"source_host_uuid", "uuid", "timestamp_ns", "event_id", "member", "line_no",
                    "bucket", "reason", "edge_count"}
        if not required <= set(rows.fieldnames or ()):
            raise ValueError("CDM 事件流水缺少事件身份或入图结算字段")
        for row in rows:
            key = raw_key(row["source_host_uuid"], row["uuid"], int(row["timestamp_ns"]))
            if key not in targets:
                continue
            if key in matches:
                raise ValueError(f"导入流水的原始事件身份不唯一：{key}")
            matches[key] = row

    coverage = Counter()
    resolved = []
    poi_edges = []
    with TSGReader(graph) as reader:
        for key, target in targets.items():
            logged = matches.get(key)
            edges = []
            if logged is None:
                status = "outside_import_or_missing"
            else:
                original = target["raw"]
                if (logged["member"], int(logged["line_no"])) != (original["member"], original["line"]):
                    raise ValueError(f"导入流水的位置与 GT 不一致：{key}")
                edges = reader.find_edges_by_event_id(int(logged["event_id"]), with_extras=False)
                if len(edges) != int(logged["edge_count"]) or any(edge.start_ns != key[2] for edge in edges):
                    raise ValueError(f"TSG 边与 CDM 结算不一致：{key}")
                status = "mapped" if edges else "not_emitted"
            coverage[f'{target["role"]}/{status}'] += 1
            edge_rows = [asdict(edge) for edge in edges]
            resolved.append({**target, "status": status, "import": logged, "edges": edge_rows})
            if target["role"] == "POI":
                poi_edges.extend(edge_rows)
    return {"scenario": gt["scenario"], "graph": str(graph), "event_log": str(event_log),
            "coverage": dict(coverage), "poi_edges": poi_edges, "events": resolved}


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--gt", type=Path, required=True)
    cli.add_argument("--event-log", type=Path, required=True)
    cli.add_argument("--tsg", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    gt = json.loads(args.gt.read_text(encoding="utf-8"))
    result = map_groundtruth(gt, args.event_log, args.tsg)
    with args.out.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(result, out, ensure_ascii=False, indent=2)
        out.write("\n")
    print(json.dumps(result["coverage"], ensure_ascii=False), flush=True)
    if len(result["poi_edges"]) != 1:
        raise SystemExit("[BLOCKED] 调查起点未唯一入图，详见对照表")


if __name__ == "__main__":
    main()
