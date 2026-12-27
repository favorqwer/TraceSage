"""为离线对照生成单独的标注副本。逐事件核对原图，原标注和正式评分协议保持不变。"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "attack_graph")]
from models import process_content_or_na
from parser.tsg_format import TSGReader
from score_graph_product import strip_endpoint_key


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def endpoint(reader: TSGReader, ev: Any, side: str, label: str) -> str | None:
    """仅接受图上同类型、同主机且与原始实体一致的端点。"""
    kind = getattr(ev, side + "_kind")
    key = getattr(ev, side + "_key")
    host = getattr(ev, side + "_host")
    prefix = re.fullmatch(r"([pfn]):([^:]+):(.*)", label)
    if prefix:
        tag, scope, value = prefix.groups()
        if {"p": "Process", "f": "File", "n": "Network"}[tag] != kind or scope.split("/")[0] != host:
            return None
        if "/" in scope and kind in ("Process", "File"):
            container = scope.split("/", 1)[1]
            parts = key.split("|")
            actual = parts[1] if kind == "Process" and len(parts) >= 4 else parts[0] if "|/" in key else ""
            if (actual or "host") != container:
                return None
    else:
        value = label
    if kind == "Process":
        content = reader.vertex_props(getattr(ev, side + "_vid")).get("content") or key
        rendered = process_content_or_na(content)
        if value == content == key and rendered == "<NA>":
            return rendered
        return value if value == rendered else None
    target = strip_endpoint_key(key)
    if value == target:
        return value
    if kind == "File":
        match = re.fullmatch(r"(/[^()]*)\((/[^()]*)\)(/[^()]*)?", value)
        if match:
            head, duplicate, suffix = match.groups()
            if head in (duplicate, duplicate + "/.") and duplicate + (suffix or "") == target:
                return target
    return None


def check(reader: TSGReader, row: dict[str, Any]) -> dict[str, Any]:
    """多事件标注要求每个声明的事件均唯一匹配并给出相同内容。"""
    ids = list(row.get("event_ids") or [])
    rel, action = row.get("rel_full"), row.get("action")
    if row.get("edge_key"):
        rel, eid, verb = row["edge_key"].split(":")
        if (action and verb != action) or (ids and int(eid) not in ids):
            return {"status": "conflicting_metadata"}
        action, ids = verb, ids or [int(eid)]
    if "required_event_id" in row:
        required = row["required_event_id"]
        if ids and required not in ids:
            return {"status": "conflicting_requirement"}
        ids = ids or [required]
    before = [strip_endpoint_key(row[k]) for k in ("src", "dst")]
    record = {"before": before, "ids": ids, "syscall": row.get("syscall") or action, "events": []}
    outputs = set()
    for eid in ids:
        matches = []
        for ev in reader.find_edges_by_event_id(int(eid), with_extras=False):
            if ev.syscall != record["syscall"] or (rel and rel != ev.rel_full) or (action and action != ev.action):
                continue
            pair = tuple(endpoint(reader, ev, k, row[k]) for k in ("src", "dst"))
            if None not in pair:
                matches.append((ev, pair))
        if len(matches) != 1:
            return {**record, "status": "ambiguous" if matches else "unmatched", "failed_id": eid}
        ev, pair = matches[0]
        record["events"].append([eid, ev.rel_full, ev.action, ev.src_host, ev.src_key, ev.dst_host, ev.dst_key])
        outputs.add(pair)
    if len(outputs) != 1:
        return {**record, "status": "inconsistent" if ids else "missing_id"}
    after = list(outputs.pop())
    if before == after:
        return {**record, "status": "unchanged"}
    if len(ids) != 1:
        return {**record, "status": "ambiguous"}
    for side, old, new in zip(("src", "dst"), before, after):
        if new != old:
            row[side] = new
    row["required_event_id"] = int(ids[0])
    return {**record, "status": "normalized", "after": after}


def normalize(source: Path, graph: Path, output: Path) -> dict[str, Any]:
    data = json.loads(source.read_text(encoding="utf-8-sig"))
    if data["scenario"] != graph.stem:
        raise ValueError("标注与图的场景名不匹配")
    rows = []
    with TSGReader(graph) as reader:
        for i, phase in enumerate(data["attack_path"]):
            for j, row in enumerate(phase.get("edges", [])):
                rows.append({"phase": i, "index": j, **check(reader, row)})
    data["label_view"] = "event-verified-v1"
    with output.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
    return {"scene": graph.stem, "gt": digest(source), "graph": digest(graph), "copy": digest(output), "rows": rows}


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=False)
    manifest = []
    for folder in ("sysdig/subgraph", "darpa-e3", "darpa-e5"):
        for source in sorted((ROOT / "groundtruth" / folder).glob("*.groundtruth.json")):
            name = source.name.removesuffix(".groundtruth.json")
            print(name, flush=True)
            manifest.append(normalize(source, ROOT / "output/parser-v2" / (name + ".tsg"), out / source.name))
    with (out / "manifest.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    main(parser.parse_args().output)
