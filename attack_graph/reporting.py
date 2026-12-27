"""调查结果状态结构定义与调查报告导出。"""
from __future__ import annotations

from collections import defaultdict
import gzip
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

import config_loader as cfg
from models import (
    PipelineContext,
    RouteOutcome,
    edge_key,
    labels_of,
    normalize_rel,
    process_content_or_na,
    split_process_key,
)
from bundle_judge.client import TraceReplay
from causal.builder import event_to_raw_dict

EVENTS_EXPORT_FORMAT_VERSION = 1


def report_endpoint(value: Any, label: Any) -> Any:
    """报告端点内容：进程取不到可执行文件时按官方口径写 `<NA>`。"""
    if str(label or "") == "Process" or not label:
        value = process_content_or_na(value)
    if split_process_key(value) is not None:
        raise ValueError(f"报告端点内容不能是进程主键：{value!r}")
    return value


def report_edges(edges: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for edge in edges or []:
        rec = dict(edge)
        rec.pop("candidate_key", None)
        rec["src"] = report_endpoint(rec.get("src"), rec.get("src_label"))
        rec["dst"] = report_endpoint(rec.get("dst"), rec.get("dst_label"))
        out.append(rec)
    return out


def build_report(
    scenario_name: str,
    confirmed_edges: list,
    unexcluded_edges: list,
    excluded_edges: list = None,
    pruned_count: int = 0,
    elapsed_seconds: float = 0.0,
    llm_calls: int = 0,
    llm_enabled: bool = False,
    anchor_confirmed_count: int = 0,
    mode: str = "nsre-v2",
    library: dict = None,
) -> dict:
    if excluded_edges is None:
        excluded_edges = []

    unique_confirmed = {}
    for e in confirmed_edges:
        key = edge_key(e)
        unique_confirmed[key] = e

    return {
        "scenario": scenario_name,
        "edges": report_edges(unique_confirmed.values()),
        "unexcluded": report_edges(unexcluded_edges),
        "excluded": report_edges(excluded_edges),
        "stats": {
            "mode": mode,
            "confirmed_count": len(unique_confirmed),
            "unexcluded_count": len(unexcluded_edges),
            "excluded_count": len(excluded_edges),
            "pruned_noise_count": pruned_count,
            "anchor_confirmed_count": anchor_confirmed_count,
            "llm_enabled": bool(llm_enabled),
            "llm_calls": int(llm_calls),
            "elapsed_seconds": round(elapsed_seconds, 3),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "rules_library": library or {},
    }


def build_report_from_outcome(outcome: RouteOutcome, scenario_name: str, *,
                              elapsed_seconds: float = 0.0, llm_calls: int = 0,
                              llm_enabled: bool = False, library: dict = None) -> dict:
    audit = outcome.audit
    return build_report(
        scenario_name=scenario_name,
        confirmed_edges=list(outcome.confirmed.values()),
        unexcluded_edges=outcome.unexcluded,
        excluded_edges=outcome.excluded,
        pruned_count=audit.get("pruned_count", 0),
        elapsed_seconds=elapsed_seconds,
        llm_calls=llm_calls,
        llm_enabled=llm_enabled,
        anchor_confirmed_count=audit.get("anchor_confirmed_count", 0),
        mode=audit.get("mode", "nsre-v2"),
        library=library,
    )


def save_report(report: dict, out_path: str, *, overwrite: bool = True) -> None:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w" if overwrite else "x", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


def default_events_path(report_out_path: str | Path) -> Path:
    """由聚合报告路径推导同目录伴生事件级明细文件路径（*.events.json.gz）。"""
    p = Path(report_out_path)
    name = p.name
    if name.endswith(".json.gz"):
        stem = name[:-8]
    elif name.endswith(".json"):
        stem = name[:-5]
    else:
        stem = p.stem
    return p.with_name(f"{stem}.events.json.gz")


_MEMBERSHIP_COPY_FIELDS = (
    "verdict", "llm_verdict", "decision_source", "verdict_reason",
    "llm_bundle_id", "llm_bundle_level", "llm_bundle_size", "rag_rules",
    "origin", "class", "reason", "bundle_triple",
)


def _build_edge_membership(
    agg_index: int, report_status: str, edge: dict[str, Any]
) -> dict[str, Any]:
    """构造单条聚合边对伴生事件明细的归属元数据。"""
    return {
        "agg_edge_index": agg_index,
        "report_status": report_status,
        "bundle_triple": [
            str(edge.get("src") or ""),
            str(edge.get("syscall") or ""),
            str(edge.get("dst") or ""),
        ],
        "verdict": str(edge.get("verdict") or ""),
        "llm_verdict": str(edge.get("llm_verdict") or edge.get("verdict") or ""),
        "decision_source": str(edge.get("decision_source") or ""),
        "verdict_reason": str(edge.get("verdict_reason") or ""),
        "llm_bundle_id": str(edge.get("llm_bundle_id") or ""),
        "llm_bundle_level": (int(edge["llm_bundle_level"]) if edge.get("llm_bundle_level") is not None else None),
        "llm_bundle_size": (int(edge["llm_bundle_size"]) if edge.get("llm_bundle_size") is not None else None),
        "rag_rules": list(edge.get("rag_rules") or ()),
        "origin": str(edge.get("origin") or ""),
        "class": str(edge.get("class") or ""),
        "reason": str(edge.get("reason") or ""),
        "dist": int(edge.get("dist") or 0),
        "via": str(edge.get("via") or ""),
        "channels": int(edge.get("channels") or 0),
    }


def _match_raw_events_for_edge(
    edge: dict[str, Any],
    raw_eid: int,
    allowed_rels: set[str],
    src_idents: set[tuple[str, str]],
    dst_idents: set[tuple[str, str]],
    raw_by_eid_rel: dict[tuple[int, str], list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """按事件编号、关系类型、系统调用与端点实例身份回配原始事件。"""
    edge_sc = str(edge.get("syscall") or "")
    matched: list[dict[str, Any]] = []
    for rel_short in allowed_rels:
        for ev in raw_by_eid_rel.get((raw_eid, rel_short), ()):
            ev_sc = str(ev.get("syscall") or "")
            if edge_sc and ev_sc and ev_sc != edge_sc:
                continue
            if src_idents and (str(ev["src_kind"]), str(ev["src_key"])) not in src_idents:
                continue
            if dst_idents and (str(ev["dst_kind"]), str(ev["dst_key"])) not in dst_idents:
                continue
            matched.append(ev)
    return matched


def _new_exported_event_record(
    ev: dict[str, Any], agg_index: int, report_status: str, membership: dict[str, Any]
) -> dict[str, Any]:
    return {
        "id": str(ev["id"]),
        "event_id": int(ev["event_id"]),
        "rel": str(ev["rel"]),
        "rel_full": str(ev["rel_full"]),
        "action": str(ev.get("action") or ""),
        "syscall": str(ev.get("syscall") or ""),
        "start_ns": ev.get("start_ns"),
        "end_ns": ev.get("end_ns"),
        "result": ev.get("result"),
        "bytes": int(ev.get("bytes") or 0),
        "bytes_known": bool(ev.get("bytes_known", True)),
        "time_kind": str(ev.get("time_kind") or ""),
        "effect": str(ev.get("effect") or ""),
        "src_kind": str(ev["src_kind"]),
        "src_key": str(ev["src_key"]),
        "src_host": str(ev.get("src_host") or ""),
        "src_file_type": ev.get("src_file_type"),
        "dst_kind": str(ev["dst_kind"]),
        "dst_key": str(ev["dst_key"]),
        "dst_host": str(ev.get("dst_host") or ""),
        "dst_file_type": ev.get("dst_file_type"),
        "dist": int(ev.get("dist") or 0),
        "via_kind": str(ev.get("via_kind") or ""),
        "via_key": str(ev.get("via_key") or ""),
        "support": int(ev.get("support") or 0),
        "agg_edge_index": agg_index,
        "report_status": report_status,
        **{k: membership[k] for k in _MEMBERSHIP_COPY_FIELDS},
        "memberships": [membership],
    }


def build_events_export(
    scenario_name: str,
    database: str,
    *,
    confirmed_edges: list[dict[str, Any]],
    unexcluded_edges: list[dict[str, Any]],
    raw_events: list[dict[str, Any]],
    vertex_attrs: dict[str, dict[str, Any]],
    poi_rows: list[dict[str, Any]],
    aggregate_indices: dict[tuple[Any, Any, Any], int] | None = None,
) -> dict[str, Any]:
    """按最终保留的聚合边筛选并导出完整单事件明细与去重实体属性表。"""
    raw_by_eid_rel: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for ev in raw_events:
        rel_short = normalize_rel(str(ev.get("rel") or ev.get("rel_full") or ""))
        raw_by_eid_rel[(int(ev["event_id"]), rel_short)].append(ev)

    retained_entries: list[tuple[int, str, dict[str, Any]]] = [
        (idx, "confirmed", edge) for idx, edge in enumerate(confirmed_edges)
    ] + [
        (len(confirmed_edges) + offset, "unexcluded", edge)
        for offset, edge in enumerate(unexcluded_edges)
    ]

    exported_by_key: dict[tuple[int, str, str], dict[str, Any]] = {}
    multi_membership_events = 0
    missing_refs: list[dict[str, Any]] = []

    for agg_index, report_status, edge in retained_entries:
        if aggregate_indices is not None:
            agg_index = aggregate_indices[(edge["src"], edge["syscall"], edge["dst"])]
        allowed_rels = {normalize_rel(str(r)) for r in (edge.get("rels") or ())}
        src_idents = {
            (str(pair[0]), str(pair[1]))
            for pair in (edge.get("src_identities") or ())
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[1]
        }
        dst_idents = {
            (str(pair[0]), str(pair[1]))
            for pair in (edge.get("dst_identities") or ())
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[1]
        }
        membership = _build_edge_membership(agg_index, report_status, edge)

        proofs = {
            p["event"]["event_id"]: p
            for p in (edge.get("healing_audit") or {}).get("evidence") or ()
            if isinstance(p, dict) and isinstance(p.get("event"), dict) and "event_id" in p["event"]
        }
        for raw_eid in (edge.get("event_ids") or ()):
            eid = int(raw_eid)
            proof = proofs.get(eid)
            if proof is not None:
                membership = {**membership, "healing_evidence": proof}
            matched = _match_raw_events_for_edge(edge, eid, allowed_rels, src_idents, dst_idents, raw_by_eid_rel)
            if not matched:
                missing_refs.append({
                    "agg_edge_index": agg_index,
                    "event_id": eid,
                    "rels": sorted(allowed_rels),
                    "bundle_triple": membership["bundle_triple"],
                })
                continue
            for ev in matched:
                ev_key = (int(ev["event_id"]), str(ev["rel_full"]), str(ev.get("action") or ""))
                existing = exported_by_key.get(ev_key)
                if existing is None:
                    exported_by_key[ev_key] = _new_exported_event_record(ev, agg_index, report_status, membership)
                elif membership not in existing["memberships"]:
                    existing["memberships"].append(membership)
                    if len(existing["memberships"]) == 2:
                        multi_membership_events += 1
                    if report_status == "confirmed" and existing["report_status"] != "confirmed":
                        existing["agg_edge_index"] = agg_index
                        existing["report_status"] = "confirmed"
                        for field_name in _MEMBERSHIP_COPY_FIELDS:
                            existing[field_name] = membership[field_name]

    if missing_refs:
        raise RuntimeError(
            f"阶段 7 事件明细导出阻断：{len(missing_refs)} 条保留边事件编号在阶段 1 原始事件中未命中，样例：{missing_refs[:10]}"
        )

    events = sorted(
        exported_by_key.values(),
        key=lambda e: (
            -1 if e["start_ns"] is None else int(e["start_ns"]),
            int(e["event_id"]),
            str(e["rel_full"]),
            str(e["action"]),
        ),
    )

    entities: dict[str, dict[str, Any]] = {}
    for ev in events:
        for kind, key in ((ev["src_kind"], ev["src_key"]), (ev["dst_kind"], ev["dst_key"])):
            vkey = f"{kind}:{key}"
            if vkey not in entities:
                entities[vkey] = dict(vertex_attrs.get(vkey) or {"kind": kind, "key": key})

    poi_events: list[str] = []
    for row in poi_rows:
        rel_short = normalize_rel(str(row.get("rel") or ""))
        src_label, dst_label = labels_of(rel_short)
        poi_id = f"{src_label}To{dst_label}:{int(row['event_id'])}:{str(row.get('action') or '')}"
        if poi_id not in poi_events:
            poi_events.append(poi_id)

    return {
        "format_version": EVENTS_EXPORT_FORMAT_VERSION,
        "scenario": scenario_name,
        "database": database,
        "poi_events": poi_events,
        "stats": {
            "retained_aggregated_edges": len(retained_entries),
            "confirmed_aggregated_edges": len(confirmed_edges),
            "unexcluded_aggregated_edges": len(unexcluded_edges),
            "retained_events": len(events),
            "entities": len(entities),
            "multi_membership_events": multi_membership_events,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "events": events,
        "entities": entities,
    }


def save_events_export(payload: dict[str, Any], out_path: str | Path, *, overwrite: bool = False) -> Path:
    """将事件级明细原子写盘为 gzip 压缩 JSON（*.events.json.gz）。"""
    p = Path(out_path)
    if p.exists() and not overwrite:
        raise FileExistsError(f"事件明细文件已存在：{p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    try:
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=1) as fh:
            json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return p


_TOOLS_DIR = cfg.REPO_ROOT / "tools"
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))
import score_report_product as scorer  # noqa: E402
from triplet_report import merge_report_edges, refresh_event_totals  # noqa: E402


def _export_companion_events(
    ctx: PipelineContext,
    deps: Any,
    report: dict[str, Any],
    confirmed_edges_list: list[dict[str, Any]],
    unexcluded_edges_list: list[dict[str, Any]],
) -> tuple[str | None, int | None]:
    """按保留边筛选阶段 1 原始事件并落盘伴生 `*.events.json.gz` 文件。"""
    rec_obj = getattr(deps, "record", None)
    closure_events = getattr(rec_obj, "closure_events", None)
    raw_events = getattr(rec_obj, "raw_events", None)
    if not closure_events and not raw_events:
        return None, None

    if closure_events and not raw_events:
        retained_eids = {int(eid) for edge in report["edges"] for eid in (edge.get("event_ids") or ())}
        raw_events = [event_to_raw_dict(ev) for ev in closure_events if ev.event_id in retained_eids]
        vertex_attrs: dict[str, dict[str, Any]] = {}
        tsg_path = str(getattr(rec_obj, "tsg_path", "") or "")
        if tsg_path and Path(tsg_path).is_file():
            if str(cfg.REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(cfg.REPO_ROOT))
            from parser.tsg_format import TSGReader
            with TSGReader(tsg_path) as tsg_r:
                for ev in raw_events:
                    for kind, key in ((ev["src_kind"], ev["src_key"]), (ev["dst_kind"], ev["dst_key"])):
                        vkey = f"{kind}:{key}"
                        if vkey not in vertex_attrs:
                            vid = tsg_r.find_vertex_id(kind, key)
                            vertex_attrs[vkey] = (
                                dict(tsg_r.vertex_props(vid)) if vid is not None else {"kind": kind, "key": key}
                            )
    else:
        vertex_attrs = getattr(rec_obj, "vertex_attrs", None) or {}

    agg_indices = {
        (edge["src"], edge["syscall"], edge["dst"]): index
        for index, edge in enumerate(report["edges"])
    }
    events_payload = build_events_export(
        ctx.scenario,
        str(getattr(rec_obj, "database", "") or ""),
        confirmed_edges=confirmed_edges_list,
        unexcluded_edges=unexcluded_edges_list,
        raw_events=raw_events,
        vertex_attrs=vertex_attrs,
        poi_rows=getattr(rec_obj, "poi_rows", None) or [],
        aggregate_indices=agg_indices,
    )
    refresh_event_totals(report["edges"], events_payload["events"])
    events_out = save_events_export(events_payload, default_events_path(ctx.out_path), overwrite=False)
    return str(events_out), len(events_payload["events"])


def run_reporting(
    ctx: PipelineContext,
    final_confirmed_map: dict[tuple[Any, Any, Any], dict[str, Any]],
    final_unexcluded: list[dict[str, Any]],
    final_excluded: list[dict[str, Any]],
    pruned_background: list[dict[str, Any]],
    ambiguous_candidates: list[dict[str, Any]],
    llm_confirmed: list[dict[str, Any]],
    debris_pruned: list[dict[str, Any]],
    audit_dict: dict[str, Any],
    temporal_stats: dict[str, Any] | None = None,
    deps: Any = None,
) -> dict[str, Any]:
    """汇总输出聚合报告、伴生单事件明细并按需执行官方三元组评分。"""
    outcome = RouteOutcome(
        confirmed=final_confirmed_map,
        unexcluded=final_unexcluded,
        excluded=final_excluded,
        audit={
            "mode": "nsre-v2",
            "pruned_count": len(final_excluded),
            "ambiguous_count": len(ambiguous_candidates),
            "llm_confirmed_count": len(llm_confirmed),
            "anchor_confirmed_count": len(ctx.anchor_keys),
            "debris_pruned_count": len(debris_pruned),
        },
    )

    elapsed = time.time() - ctx.t0
    kb_info = audit_dict.get("kb") or {}
    report = build_report_from_outcome(
        outcome,
        ctx.scenario,
        elapsed_seconds=elapsed,
        llm_calls=ctx.budget.calls,
        llm_enabled=True,
        library={
            "path": kb_info.get("kb_path"),
            "mode": "nsre-v2",
            "schema_version": kb_info.get("schema_version"),
            "kb_mode": audit_dict.get("kb_mode"),
            "rules_enabled": bool(ctx.config.rules_enabled),
            "leave_one_out": False,
            "attack_motifs_2hop_count": int(kb_info.get("attack_motifs_2hop_count") or 0),
            "benign_patterns_1hop_count": int(kb_info.get("benign_patterns_1hop_count") or 0),
            "source_scenarios": list(kb_info.get("source_scenarios") or ()),
            "in_sample_warning": bool(kb_info.get("in_sample_warning")),
            "test_scenario": ctx.scenario,
            "variant": ctx.config.variant,
            "fastpath_benign_pruned": int(audit_dict.get("fastpath_benign_pruned") or 0),
            "guard_recall_downgraded": int(audit_dict.get("guard_recall_downgraded") or 0),
            "guard_precision_downgraded": int(audit_dict.get("guard_precision_downgraded") or 0),
            "residual_unconfirmed_pruned": int(audit_dict.get("residual_unconfirmed_pruned") or 0),
            **({"replay_trace": ctx.replay_trace} if ctx.replay_trace else {}),
            **({"resume_trace": ctx.resume_trace} if ctx.resume_trace else {}),
        },
    )

    confirmed_edges_list = report_edges(final_confirmed_map.values())
    unexcluded_edges_list = list(report["unexcluded"])
    report["edges"] = merge_report_edges(confirmed_edges_list + unexcluded_edges_list)
    if ctx.score_triplets:
        report["scoring_protocol"] = scorer.rm.SCORING_PROTOCOL
    report["stats"].update({
        "retained_count": len(report["edges"]),
        "llm_request_attempts": ctx.budget.request_attempts,
        "llm_tokens_in": ctx.budget.tokens_in,
        "llm_tokens_out": ctx.budget.tokens_out,
        "prefilter_deferred_count": sum(
            e.get("prune_stage") != "incomplete_network" for e in pruned_background
        ),
        "incomplete_network_deferred_count": sum(
            e.get("prune_stage") == "incomplete_network" for e in pruned_background
        ),
        "postfilter_deferred_count": len(debris_pruned),
        "rule_engine": audit_dict,
    })
    model_obj = getattr(deps, "model", None)
    if isinstance(model_obj, TraceReplay):
        report["rules_library"]["guard_note"] = (
            "guard_* 统计本次执行的核验。replayed_guard_stats 统计完整精确重放复用的历史核验，"
            "missing_guard_batches 记录复用了判定但缺少完整历史计数的已核验批次。"
        )
        report["rules_library"]["replay_mode"] = (
            "relaxed_group_match" if model_obj.relaxed_batches > 0 else "exact_prompt_match"
        )
        report["stats"].update({
            "replay_exact_batches": model_obj.exact_batches,
            "replay_relaxed_batches": model_obj.relaxed_batches,
            "replay_relaxed_items": model_obj.relaxed_items,
            "replay_unmatched_items": model_obj.unmatched_items,
        })
        if model_obj.relaxed_batches > 0:
            report["rules_library"]["replay_note"] = (
                "部分或全部批次因提示词或候选集变化按分组/成员复用历史判定，非新提示词下的大模型实测结果"
            )
    if temporal_stats is not None:
        report["stats"]["temporal_pruning"] = temporal_stats

    events_file, events_count = _export_companion_events(
        ctx, deps, report, confirmed_edges_list, unexcluded_edges_list
    )
    save_report(report, ctx.out_path, overwrite=False)
    summary = {
        "scenario": ctx.scenario,
        "confirmed_edges": len(final_confirmed_map),
        "unexcluded_count": len(final_unexcluded),
        "excluded_count": len(final_excluded),
        "retained_edges": report["stats"]["retained_count"],
        "temporal_pruning": temporal_stats,
        "llm_calls": ctx.budget.calls,
        "elapsed": elapsed,
        "report_file": ctx.out_path,
        **({"events_file": events_file, "retained_events": events_count} if events_file is not None else {}),
    }
    if not ctx.score_triplets:
        return summary

    gt_path = str(cfg.REPO_ROOT / f"groundtruth/sysdig/subgraph/{ctx.scenario}.groundtruth.json")
    try:
        ev = scorer.evaluate(ctx.out_path, gt_path, scenario=ctx.scenario)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"未找到 Sysdig 子图标注 {gt_path}；如运行 DARPA 等外部数据集，"
            f"请传入 --external-event-scoring 后使用 tools/score_report_product.py 配合对应数据集 GT 评分"
        ) from exc

    recall_pct = ev["recall"] * 100
    precision_pct = ev["precision"] * 100
    print(
        f"[{time.strftime('%H:%M:%S')}] <<< 完成场景: {ctx.scenario} | "
        f"召回: {recall_pct:.1f}% ({ev['steps_hit']}/{ev['steps_total']}) | "
        f"查准: {precision_pct:.1f}% ({ev['correct_edges']}/{ev['reported_triples']}) | "
        f"保留边数: {report['stats']['retained_count']}，其中确认 {len(final_confirmed_map)} | 耗时: {elapsed:.1f}s | "
        f"LLM调用: {ctx.budget.calls}次"
    )
    return {
        **summary,
        "scoring_protocol": scorer.rm.SCORING_PROTOCOL,
        "recall": ev["recall"],
        "steps_hit": ev["steps_hit"],
        "steps_total": ev["steps_total"],
        "must_hit": ev["must_hits"],
        "must_total": ev["gt_edges"],
        "rules_hit": ev["rule_hits"],
        "rules_total": ev["rules_total"],
        "precision": ev["precision"],
        "correct_edges": ev["correct_edges"],
        "reported_triples": ev["reported_triples"],
    }
