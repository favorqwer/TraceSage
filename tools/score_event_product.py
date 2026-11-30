"""Score frozen raw-event ground truth against native investigation outputs."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

SCORING_PROTOCOL = "event-v1"
METHODS = ("backward", "depcomm", "depimpact", "tracesage")
BASELINES = METHODS[:3]
METHOD_DIRS = {"depimpact": "depimpact-verified"}


def read_json(path: Path) -> dict:
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            return json.load(stream)
    return json.loads(path.read_bytes())


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def load_evidence(config: dict) -> tuple[dict, str, list]:
    """Resolve the scored events, including the uniquely declared POI."""
    raw_bytes = Path(config["raw_gt"]).read_bytes()
    if hashlib.sha256(raw_bytes).hexdigest() != config["raw_gt_sha256"]:
        raise ValueError("Ground truth digest changed")
    gt = json.loads(raw_bytes)
    mapping = read_json(Path(config["mapping"]))
    if mapping["scenario"] != gt["scenario"] or Path(mapping["graph"]) != Path(config["graph"]):
        raise ValueError("Ground truth, mapping and graph do not describe the same case")
    poi, = mapping["poi_edges"]
    if poi != config["poi"]:
        raise ValueError("POI differs from the frozen evaluation input")
    by_location = {(row["raw"]["member"], row["raw"]["line"]): row for row in mapping["events"]}
    if len(by_location) != len(mapping["events"]):
        raise ValueError("Duplicate raw event location in mapping")
    seen_locations: set[tuple[str, int]] = set()

    def evidence_row(event: dict, role: str, step_id: str) -> dict:
        location = event["member"], event["line"]
        if location in seen_locations:
            raise ValueError(f"An event is scored more than once: {location}")
        seen_locations.add(location)
        row = by_location[location]
        identity = ("uuid", "host", "timestamp_ns")
        if (row["status"] != "mapped" or row["role"] != role or row["step"] != step_id
                or any(row["raw"][field] != event[field] for field in identity)):
            raise ValueError(f"Ground truth does not match mapped evidence: {location}")
        ids = sorted({edge["event_id"] for edge in row["edges"]})
        if not ids:
            raise ValueError(f"Scored event has no graph edge: {location}")
        return {"uuid": event["uuid"], "member": event["member"], "line": event["line"],
                "ns": event["timestamp_ns"], "edge_ids": ids, "role": role}

    steps = []
    poi_steps = []
    step_ids = set()
    for step in gt["steps"]:
        step_id = step["id"]
        if step_id in step_ids:
            raise ValueError(f"Duplicate GT step ID: {step_id}")
        step_ids.add(step_id)
        required = []
        for event in step["events"]:
            role = event["role"]
            if role not in {"required", "POI"}:
                continue
            record = evidence_row(event, role, step_id)
            if role == "POI":
                if (record["edge_ids"] != [poi["event_id"]] or record["ns"] != poi["start_ns"]
                        or any(event[field] != value for field, value in gt["poi"].items())):
                    raise ValueError("GT POI does not match the unique graph event")
                poi_steps.append(step_id)
            required.append(record)
        groups: dict[str, list[dict]] = {}
        for index, group in enumerate(step["groups"], 1):
            name = group.get("shared_step") or f"{step_id}-{index}"
            groups.setdefault(name, []).extend(evidence_row(row, "activity_group", step_id) for row in group["events"])
        if required or groups:
            steps.append((step_id, required, groups))
    if len(poi_steps) != 1:
        raise ValueError("Event ground truth must score exactly one POI")
    return poi, poi_steps[0], steps


def output_event_ids(method: str, product: dict) -> Iterable[int]:
    """Read evidence from final events or edges. Header fields carry run metadata."""
    if method in {"backward", "depcomm"}:
        return product["event_ids"]
    if method in {"depimpact", "tracesage"}:
        key = "final_edges" if method == "depimpact" else "edges"
        return (event_id for edge in product[key] for event_id in edge["event_ids"])
    raise ValueError(f"Unknown event product: {method}")


def score_events(retained_ids: Iterable[int], evidence: tuple[dict, str, list]) -> dict:
    poi, poi_step, steps = evidence
    retained = set(retained_ids)
    if any(type(event_id) is not int or event_id < 1 for event_id in retained):
        raise ValueError("Output event IDs must be positive integers")
    scopes = {}
    for scope in ("all", "through_poi", "after_poi"):
        def in_scope(row: dict) -> bool:
            return scope == "all" or ((row["ns"] <= poi["start_ns"]) == (scope == "through_poi"))

        scored_steps = []
        for name, required, groups in steps:
            events = [{**row, "hit": not retained.isdisjoint(row["edge_ids"])} for row in required if in_scope(row)]
            activities = {}
            for group, members in groups.items():
                scoped = [row for row in members if in_scope(row)]
                if scoped:
                    hits = [row["uuid"] for row in scoped if not retained.isdisjoint(row["edge_ids"])]
                    activities[group] = {"total": len(scoped), "hit": len(hits), "matched_uuids": hits}
            if events or activities:
                scored_steps.append({"step": name, "required": events, "activity_groups": activities,
                                     "complete": all(row["hit"] for row in events) and all(g["hit"] for g in activities.values())})
        scopes[scope] = {
            "steps": scored_steps, "complete_steps": sum(row["complete"] for row in scored_steps),
            "total_steps": len(scored_steps),
            "required_hits": sum(e["hit"] for row in scored_steps for e in row["required"]),
            "required_total": sum(len(row["required"]) for row in scored_steps),
            "activity_hits": sum(g["hit"] for row in scored_steps for g in row["activity_groups"].values()),
            "activity_total": sum(g["total"] for row in scored_steps for g in row["activity_groups"].values()),
        }
    return {"scoring_protocol": SCORING_PROTOCOL, "poi_event_id": poi["event_id"], "poi_step": poi_step,
            "poi_hit": poi["event_id"] in retained, "retained_events": len(retained), "scopes": scopes}


def score_product(case: str, method: str, run_path: Path, config: dict,
                  evidence: tuple[dict, str, list], scope_digest: str) -> dict:
    run = read_json(run_path)
    if (run["scope_sha256"] != scope_digest or Path(run["graph"]) != Path(config["graph"])
            or run["poi"]["event_id"] != evidence[0]["event_id"]):
        raise ValueError(f"{case}/{method}: output input differs from frozen evaluation input")
    product = read_json(Path(run["method_output"]))
    scenario = product["meta"].get("scenario") if method == "depimpact" else product.get("scenario")
    if scenario != case:
        raise ValueError(f"{case}/{method}: product has scenario {scenario!r}")
    return {"run": run, **score_events(output_event_ids(method, product), evidence)}


def row_summary(score: dict) -> dict:
    fields = ("poi_event_id", "poi_step", "poi_hit", "retained_events")
    return {**{key: score[key] for key in fields},
            **{key: value for key, value in score["scopes"]["all"].items() if key != "steps"}}


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--scope", type=Path, required=True)
    sub = cli.add_subparsers(dest="command", required=True)
    single = sub.add_parser("case")
    single.add_argument("--scenario", required=True)
    single.add_argument("--method", choices=METHODS, required=True)
    single.add_argument("--run", type=Path, required=True)
    single.add_argument("--out", type=Path, required=True)
    batch = sub.add_parser("batch")
    batch.add_argument("--runs-dir", type=Path, required=True)
    batch.add_argument("--out-dir", type=Path, required=True)
    args = cli.parse_args()

    scope_bytes = args.scope.read_bytes()
    digest = hashlib.sha256(scope_bytes).hexdigest()
    cases = json.loads(scope_bytes)["cases"]
    if args.command == "case":
        config = cases[args.scenario]
        result = score_product(args.scenario, args.method, args.run, config, load_evidence(config), digest)
        write_json(args.out, {"scenario": args.scenario, "method": args.method, "scope_sha256": digest, **result})
        print(json.dumps(row_summary(result), ensure_ascii=False))
        return

    regression = read_json(args.runs_dir / METHOD_DIRS["depimpact"] / "regression.json")
    if not regression or not all(run["exact"] and all(run["exact"].values()) for run in regression.values()):
        raise ValueError("DEPIMPACT historical regression did not pass")
    summary: dict[str, Any] = {"scoring_protocol": SCORING_PROTOCOL, "scope": str(args.scope.resolve()),
                               "scope_sha256": digest, "poi_scoring": "required", "cases": {}, "micro": {}}
    args.out_dir.mkdir(parents=True, exist_ok=False)
    for case, config in cases.items():
        evidence = load_evidence(config)
        results = {}
        for method in BASELINES:
            path = args.runs_dir / METHOD_DIRS.get(method, method) / case / "run.json"
            results[method] = score_product(case, method, path, config, evidence, digest)
        write_json(args.out_dir / "scores" / f"{case}.json", results)
        summary["cases"][case] = {method: row_summary(result) for method, result in results.items()}
    totals = ("complete_steps", "total_steps", "required_hits", "required_total")
    summary["micro"] = {method: {key: sum(row[method][key] for row in summary["cases"].values()) for key in totals}
                        for method in BASELINES}
    write_json(args.out_dir / "comparison.json", summary)
    print(json.dumps(summary["micro"], ensure_ascii=False))


if __name__ == "__main__":
    main()
