"""三级束仲裁调度器：并发批执行、双向规则核验调用、四值推进状态机与 LlmJudge。"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import config_loader as cfg
from models import PipelineContext, edge_key, short
from bundle_judge.clustering import (  # noqa: F401
    LEVEL_NAMES,
    LevelKey,
    build_items,
    build_levels,
    build_pipe_peers,
    build_scale_index,
    channel_class,
    check_partition,
    dir_class,
    level_members,
    object_side,
    pipe_peer_class,
    program_of,
    program_table,
    record_object_class,
    sample_members,
    scale_stats,
    sort_text,
)
from bundle_judge.client import (
    INPUT_PROTOCOL,
    TraceReplay,
    TraceResume,
    request_sha256,
    BudgetCallback,
    call_json,
    make_model,
    parse_bundle_verdicts,
)
from bundle_judge.gates import (  # noqa: F401
    BundleState,
    anchor_facts,
    fanout_split,
    hot_guard,
    is_leaf,
    is_specific_hot_class,
    run_structural_guards,
    vacuous_ids,
    warrant_guard,
)
from bundle_judge.prompt import (  # noqa: F401
    VERDICT_TEXT,
    _batch_tables,
    _extra_lines,
    build_task_header,
    edge_line,
    fmt_bytes,
    level_name,
    observation_bytes,
    render,
    tier_of,
)

BUNDLE_SYSTEM = cfg.render_prompt(
    "system_judge.md", REASON_MAX_CHARS=str(cfg.reason_max_chars())
)

_TRACE_SINK = None


def set_trace_sink(sink) -> None:
    """设置逐批 trace 回调（传 None 关闭）。回调签名：sink(payload: dict)。"""
    global _TRACE_SINK
    _TRACE_SINK = sink


def _emit_trace(payload: dict[str, Any], sink: Callable[[dict[str, Any]], None] | None = None) -> None:
    target = sink if sink is not None else _TRACE_SINK
    if target is None:
        return
    try:
        target(payload)
    except Exception as exc:  # noqa: BLE001
        print(f"[trace] sink failed: {type(exc).__name__}: {exc}", file=sys.stderr)


def judge_bundles(model: Any, items: list[dict[str, Any]], listing: str, *, budget: Any,
                  trace_raw: bool | None = None) -> dict[str, Any]:
    """单批模型判定：发出 JSON 结构化请求并解析结论字典。"""
    if isinstance(model, TraceReplay):
        fingerprint = request_sha256(cfg.llm_model(), BUNDLE_SYSTEM, listing)
        if not isinstance(model, TraceResume) or model.has_batch(items, fingerprint):
            return model.judge_batch(items, fingerprint)
        model = model.live_model
    config = {"callbacks": [BudgetCallback(budget, node="bundle")]}
    result = call_json(
        model, BUNDLE_SYSTEM, listing, config=config, role="bundle",
        request_budget=budget, trace_raw=trace_raw,
    )
    if not result.get("_raw_ok", True):
        out = {"ok": False, "error": result.get("_error") or "未知错误", "calls": 1}
        if "_raw_text" in result:
            out["_raw_text"] = result["_raw_text"]
        return out
    verdicts, invalid = parse_bundle_verdicts(result, {item["id"] for item in items})
    out = {"ok": True, "verdicts": verdicts, "invalid": invalid, "calls": 1}
    if "_raw_text" in result:
        out["_raw_text"] = result["_raw_text"]
    return out


def run_batches(deps: Any, items: list[dict[str, Any]], batches: list[list[dict[str, Any]]],
                inv: Any, ref_t: int, *, level_name: str, scale_index: dict[str, Any],
                aggregate: bool, state: Any, last_level: bool = False,
                rule_controller: Any = None, parent_map: dict[str, str] | None = None,
                rules_enabled: bool = True, decorate_listing: bool = True,
                trace_sink: Callable[[dict[str, Any]], None] | None = None,
                trace_raw: bool | None = None,
                ) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """将当级的批次切片并发投递模型，执行双向后置规则核验并汇聚统计。"""
    verdicts: dict[str, dict[str, Any]] = {}
    out = {"calls": 0, "chars_max": 0, "invalid": 0, "missing": 0, "failed_batches": 0}
    if not batches:
        return verdicts, out
    header = build_task_header(inv.poi_rows)
    annotate = cfg.annotate_marks_enabled()
    controller = rule_controller if rules_enabled else None
    stopped = threading.Event()

    def _run_single_batch(batch: list[dict[str, Any]]) -> dict[str, Any]:
        listing = render(batch, inv.edges, ref_t, level_name=level_name, header=header,
                         scale_index=scale_index, aggregate=aggregate, annotate=annotate,
                         state=state, parent_map=parent_map, rule_controller=rule_controller,
                         rules_enabled=rules_enabled, decorate=decorate_listing)
        result: dict[str, Any] = {}
        calls = 0
        is_replay = isinstance(deps.model, TraceReplay) and not isinstance(deps.model, TraceResume)
        attempts = 1 if is_replay else cfg.batch_attempts()
        for attempt in range(attempts):
            if stopped.is_set():
                raise RuntimeError("本场景已有模型批次失败，取消后续请求")
            try:
                result = judge_bundles(deps.model, batch, listing, budget=deps.budget, trace_raw=trace_raw)
            except Exception:
                stopped.set()
                raise
            calls += 1
            if result.get("ok"):
                break
            deps.log(f"    [judge] 一批调用失败（第 {attempt + 1}/{attempts} 次，"
                     f"{len(batch)} 个束 / {len(listing)} 字符）：{short(result.get('error'))}")
        already_guarded = bool(
            result.get("_replayed")
            and result.get("_replay_guarded")
            and not result.get("_replay_relaxed")
        )
        if (
            result.get("ok")
            and controller is not None
            and getattr(controller, "enabled", False)
            and not already_guarded
        ):
            guard_stats = controller.verify_batch_verdicts(
                batch,
                result.get("verdicts") or {},
                records=inv.edges,
                last_level=last_level,
            )
            result["_rule_guard_stats"] = guard_stats
            print("RULE_GUARD " + json.dumps(guard_stats, ensure_ascii=False), flush=True)
        _emit_trace({
            "request_sha256": request_sha256(cfg.llm_model(), BUNDLE_SYSTEM, listing),
            "level_name": level_name,
            "items": [{
                "id": item["id"], "level": item["level"], "size": item["size"],
                "members": [list(t) for t in item["members"]],
                "programs": item["programs"], "rels": item["rels"],
                "syscall": item["syscall"], "dirs": item["dirs"],
                "rag_rule_ids": list(item.get("_rag_rule_ids") or item.get("_rule_ids") or []),
            } for item in batch],
            "listing": listing,
            "result": result,
        }, sink=trace_sink)
        if deps.budget.request_limit is not None and not result.get("ok"):
            stopped.set()
            raise RuntimeError(f"模型批次在重试后失败：{level_name}，停止场景验证")
        ok = bool(result.get("ok"))
        return {
            "ok": ok, "verdicts": result.get("verdicts") or {}, "calls": calls,
            "invalid": int(result.get("invalid") or 0), "chars": len(listing),
            "missing": sum(1 for item in batch if item["id"] not in (result.get("verdicts") or {})),
        }

    with ThreadPoolExecutor(max_workers=min(cfg.max_concurrency(), max(1, len(batches)))) as pool:
        results = list(pool.map(_run_single_batch, batches))
    for result in results:
        out["calls"] += int(result.get("calls") or 0)
        out["chars_max"] = max(out["chars_max"], int(result.get("chars") or 0))
        out["invalid"] += int(result.get("invalid") or 0)
        out["missing"] += int(result.get("missing") or 0)
        if not result.get("ok"):
            out["failed_batches"] += 1
        verdicts.update(result.get("verdicts") or {})
    return verdicts, out


def _remove_confirmed_from_future_levels(
    levels: list[dict[Any, list[Any]]],
    key_of: list[dict[Any, Any]],
    confirmed_set: set[Any],
    from_lvl: int,
) -> None:
    """将已确认的边从后续更细层级束中移除，避免重复送判。"""
    for lvl in range(from_lvl, len(levels)):
        for m in confirmed_set:
            ckey = key_of[lvl].get(m)
            if ckey and ckey in levels[lvl] and m in levels[lvl][ckey]:
                levels[lvl][ckey].remove(m)


def _apply_level_verdicts(
    items: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    *,
    level: int,
    last: int,
    level_text: str,
    pass_no: int,
    vacuous: set[str],
    skipped: set[str],
    skipped_kept: set[str],
    cap_ids: set[str],
    warrant_facts: dict[str, dict[str, Any]],
    inv: Any,
    state: Any,
    levels: list[dict[Any, list[Any]]],
    key_of: list[dict[Any, Any]],
    parent_map: dict[Any, tuple],
    detail: list[dict[str, Any]],
) -> tuple[dict[str, int], list[Any]]:
    """将当层模型结论沉淀到图边、状态记忆与审阅明细，并返回下层待细拆子束键列表。"""
    counts: dict[str, int] = {}
    item_verdicts: list[tuple[dict[str, Any], str, str, set[Any]]] = []

    for item in items:
        v_info = _resolve_item_verdict(
            item, verdicts.get(item["id"]), vacuous, skipped, cap_ids,
            last == level, cfg.bundle_fanout_min(), skipped_kept=skipped_kept,
        )
        verdict, reason, witnesses = v_info["verdict"], v_info["reason"], v_info["witnesses"]
        counts[verdict] = counts.get(verdict, 0) + 1

        bundle_uid = f"L{level}:{item['id']}"
        rag_rules = list(item.get("_rag_rules") or ())
        note = {
            "verdict": verdict,
            "llm_verdict": verdict,
            "verdict_reason": short(reason),
            "llm_bundle_id": bundle_uid,
            "llm_bundle_level": int(level),
            "llm_bundle_size": int(item["size"]),
            "rag_rules": rag_rules,
        }
        for member in item["members"]:
            if inv.origin.get(member) != "confirmed":
                inv.edges[member].update(note)

        detail.append({
            "pass": pass_no, "level": level, "level_name": level_text, "id": item["id"],
            "size": item["size"], "verdict": verdict, "tier": tier_of(verdict),
            "reason": short(reason), "witnesses": witnesses,
            "programs": item["programs"], "rels": item["rels"], "syscall": item["syscall"],
            "dirs": item["dirs"], "objects_n": item["objects_n"], "bytes": item["bytes"],
            "parent_bid": (item.get("parent") or {}).get("bid"),
            "sample": [list(t) for t in item["sample"][:4]],
            **({"warrant_facts": warrant_facts[item["id"]]} if item["id"] in warrant_facts else {}),
        })

        confirmed_witnesses: set[Any] = set()
        if cfg.witness_guard_enabled() and verdict == "mixed" and witnesses.get("witness_relevant"):
            for w_idx_str in re.findall(r"M(\d+)", str(witnesses["witness_relevant"])):
                try:
                    w_idx = int(w_idx_str) - 1
                    if 0 <= w_idx < len(item["sample"]):
                        confirmed_witnesses.add(item["sample"][w_idx])
                except (ValueError, IndexError):
                    pass

        if confirmed_witnesses:
            inv.mark(confirmed_witnesses, "confirmed")
            for w_m in confirmed_witnesses:
                inv.edges[w_m].update({
                    "verdict": "witness_confirmed",
                    "llm_verdict": "witness_confirmed",
                    "decision_source": "llm_witness",
                    "verdict_reason": f"大模型在混杂束中明确指认为攻击证据 ({short(reason)})",
                    "llm_bundle_id": bundle_uid,
                    "llm_bundle_level": int(level),
                    "llm_bundle_size": int(item["size"]),
                    "rag_rules": rag_rules,
                })
            w_item = {
                "all_dirs": item.get("all_dirs") or [],
                "programs": item.get("programs") or [],
                "members": list(confirmed_witnesses),
                "t0": min(
                    int(inv.edges[m].get("t0") or inv.edges[m].get("starttime") or item["t0"])
                    for m in confirmed_witnesses
                ),
                "t1": max(
                    int(inv.edges[m].get("t1") or inv.edges[m].get("endtime") or item["t1"])
                    for m in confirmed_witnesses
                ),
            }
            state.note_confirmed(w_item, inv.edges)
            _remove_confirmed_from_future_levels(levels, key_of, confirmed_witnesses, level + 1)

        if verdict == "all":
            inv.mark(item["members"], "confirmed")
            for member in item["members"]:
                inv.edges[member].setdefault("decision_source", "llm_all")
            state.note_confirmed(item, inv.edges)
            _remove_confirmed_from_future_levels(levels, key_of, set(item["members"]), level + 1)

        item_verdicts.append((item, verdict, reason, confirmed_witnesses))

    children: list[Any] = []
    for item, verdict, reason, confirmed_witnesses in item_verdicts:
        if verdict in ("mixed", "unknown", "missing", "vacuous_kept"):
            unconfirmed_members = [
                m for m in item["members"]
                if m not in confirmed_witnesses and inv.origin.get(m) != "confirmed"
            ]
            if last == level:
                if unconfirmed_members:
                    inv.mark(unconfirmed_members, "kept")
            else:
                carried_parent = (
                    parent_map.get(item["key"])
                    if (verdict == "vacuous_kept" and item["key"] in parent_map)
                    else (item, verdict, reason)
                )
                for member in unconfirmed_members:
                    child_key = key_of[level + 1][member]
                    children.append(child_key)
                    parent_map.setdefault(child_key, carried_parent)
        elif verdict in ("none", "skipped"):
            unconfirmed_members = [m for m in item["members"] if inv.origin.get(m) != "confirmed"]
            if unconfirmed_members:
                inv.mark(unconfirmed_members, "excluded")
        elif verdict != "all":
            unconfirmed_members = [m for m in item["members"] if inv.origin.get(m) != "confirmed"]
            if unconfirmed_members:
                inv.mark(unconfirmed_members, "kept")

    return counts, children


# ==== 4. 单轮推进 ====
def _judge_pass(deps: Any, triples: set[Any], *, keyer: Any, state: Any,
                inv: Any, stats: dict[str, Any], detail: list[dict[str, Any]], pass_no: int,
                cap_calls: int, rule_controller: Any = None,
                process_parent_map: dict[str, str] | None = None,
                rules_enabled: bool = True, decorate_listing: bool = True,
                consumed_files: frozenset[str] | set[str] | None = None,
                trace_sink: Callable[[dict[str, Any]], None] | None = None,
                trace_raw: bool | None = None) -> dict[str, Any]:
    """单轮判定推进：从第 1 级开始，对判为混杂的束逐级细化推进。"""
    started = time.time()
    replay = deps.model if isinstance(deps.model, TraceReplay) else None
    ordered_triples = replay.order_members(triples) if replay else triples
    levels = build_levels(ordered_triples, inv.edges, keyer)
    key_of = level_members(levels)
    last = len(levels) - 1
    scale_index = build_scale_index(ordered_triples, inv.edges, keyer)
    ref_t = int(inv.poi_t0 or 0)
    parent_map: dict[Any, tuple] = {}
    frontier = (replay.order_first_bundles(levels[0]) if replay
                else _frontier_order(levels[0], inv.edges, ref_t))
    seq = 0
    calls_before = stats["calls"]
    level_stats: list[dict[str, Any]] = []

    def _next_id() -> str:
        nonlocal seq
        seq += 1
        return f"B{seq:04d}"

    ctrl = rule_controller if rules_enabled else None
    sample_priority_fn = None
    if ctrl is not None and getattr(ctrl, "enabled", False):
        def _hit(triple: tuple[str, ...], rec: dict[str, Any]) -> bool:
            a = ctrl.assessment_of(triple) or ctrl.assessment_of(rec)
            return bool(a is not None and a.has_attack_evidence)
        sample_priority_fn = _hit

    for level in range(len(levels)):
        if not frontier:
            break
        items = build_items(frontier, level, levels, inv.edges, inv.process_context,
                            samples=cfg.bundle_samples(), next_id=_next_id,
                            parents=parent_map, priority_fn=sample_priority_fn,
                            pipe_peers=keyer.pipe_peers)
        level_text = level_name(level)

        vacuous = vacuous_ids(items) if cfg.vacuous_guard_enabled() else set()
        if vacuous:
            stats["guards"]["vacuous"] += len(vacuous)
            deps.log(f"    [vacuous] 空拆闸门：{len(vacuous)}/{len(items)} 个子束与上一级成员相同，直接归「未排除」")

        skipped: set[str] = set()
        skipped_kept: set[str] = set()
        ask_items = items
        if cfg.fanout_guard_enabled():
            ask_items, skipped, skipped_kept, fanout_edges = fanout_split(
                items, vacuous, cfg.bundle_fanout_min(), records=inv.edges,
                fanout_max=cfg.bundle_fanout_max(), last_level=(last == level),
                consumed_files=consumed_files, evidence_fn=sample_priority_fn,
                pipe_peers=keyer.pipe_peers,
            )
            if skipped or skipped_kept:
                stats["guards"]["fanout"]["bundles"] += len(skipped) + len(skipped_kept)
                stats["guards"]["fanout"]["edges"] += fanout_edges
                deps.log(
                    f"    [fanout] 有界扇出闸门：排除 {len(skipped)} 个背景单边、"
                    f"交后置裁决 {len(skipped_kept)} 个同质批量单边（共 {len(items)} 个子束）"
                )

        batches = [ask_items[i:i + cfg.bundle_batch()] for i in range(0, len(ask_items), cfg.bundle_batch())]
        kept_by_cap: list[dict[str, Any]] = []
        if cap_calls > 0 and stats["calls"] + len(batches) > cap_calls:
            keep = max(0, cap_calls - stats["calls"])
            deps.log(f"    [cap] 调用上限 {cap_calls}；本层只判 {keep}/{len(batches)} 批，其余按保留处理")
            kept_by_cap = [item for batch in batches[keep:] for item in batch]
            batches = batches[:keep]

        deps.log(f"  L{level + 1} {level_text}：{len(items)} 个束 / {len(batches)} 批（第 {pass_no} 轮）")
        if isinstance(replay, TraceResume):
            print(f"RESUME_PROGRESS level={level + 1} batches={len(batches)}", flush=True)
        verdicts, batch_stats = run_batches(
            deps, items, batches, inv, ref_t, level_name=level_text,
            scale_index=scale_index, aggregate=cfg.aggregate_enabled(), state=state,
            last_level=(last == level), rule_controller=rule_controller,
            parent_map=process_parent_map, rules_enabled=rules_enabled,
            decorate_listing=decorate_listing, trace_sink=trace_sink, trace_raw=trace_raw,
        )
        stats["calls"] += batch_stats["calls"]
        stats["missing_bundles"] += batch_stats["missing"]

        hot_cnt, warrant_cnt, warrant_facts = run_structural_guards(
            items,
            verdicts,
            facts_of=lambda item: state.facts(item, inv.edges),
            enable_hot=(cfg.none_guard() == "hot"),
            enable_warrant=cfg.warrant_guard_enabled(),
            warrant_rules=set(cfg.warrant_rules()),
            last_level=(last == level),
            samples=cfg.bundle_samples(),
            fanout_max=cfg.bundle_fanout_max(),
        )
        stats["guards"]["hot"] += hot_cnt
        stats["guards"]["warrant"] += warrant_cnt

        counts, children = _apply_level_verdicts(
            items, verdicts, level=level, last=last, level_text=level_text, pass_no=pass_no,
            vacuous=vacuous, skipped=skipped, skipped_kept=skipped_kept,
            cap_ids={item["id"] for item in kept_by_cap},
            warrant_facts=warrant_facts, inv=inv, state=state, levels=levels, key_of=key_of,
            parent_map=parent_map, detail=detail,
        )

        level_stats.append({
            "level": level, "name": level_text, "bundles": len(items), "batches": len(batches),
            "verdicts": dict(sorted(counts.items())), "children": len(set(children)),
            "chars_max": batch_stats["chars_max"], "invalid": batch_stats["invalid"],
        })
        stats["levels"].append({"pass": pass_no, **level_stats[-1]})
        deps.log(f"    L{level + 1} 结论：{dict(sorted(counts.items()))}；"
                 f"拆出子束 {len(set(children))} 个；单批最大输入 {batch_stats['chars_max']} 字符")

        active_children = {key: levels[level + 1][key] for key in set(children)
                           if level + 1 < len(levels) and levels[level + 1].get(key)}
        frontier = _frontier_order(active_children, inv.edges, ref_t, risk=False) if active_children else []

    return {
        "pass": pass_no, "candidates": len(triples), "calls": stats["calls"] - calls_before,
        "levels": len(level_stats), "level_stats": level_stats,
        "seconds": round(time.time() - started, 1),
    }


def _resolve_item_verdict(item: dict[str, Any], row: dict[str, Any] | None,
                          vacuous: set[str], skipped: set[str], cap_ids: set[str],
                          last_level: bool, fanout_min: int,
                          *, skipped_kept: set[str] | None = None) -> dict[str, Any]:
    """解析单束的有效结论、原因及闸门修饰。"""
    witnesses: dict[str, Any] = {}
    if item["id"] in vacuous:
        verdict, reason = "vacuous_kept", "（空拆闸门：与上一级成员相同、没有新信息，不重判）"
    elif item["id"] in skipped:
        verdict, reason = "skipped", "（有界扇出闸门：大扇出背景同质单边，归入排除）"
    elif skipped_kept and item["id"] in skipped_kept:
        verdict, reason = "fanout_kept", "（有界扇出闸门：大扇出活跃同质单边，交模块二/四统一裁决）"
    elif item["id"] in cap_ids:
        verdict, reason = "cap_kept", "（达到调用上限，按保留处理）"
    elif row is None:
        verdict, reason = "missing", "（模型没给这个束结论）"
    else:
        verdict = str(row.get("verdict") or "").lower()
        reason = str(row.get("reason") or "")
        witnesses = {k: row.get(k) for k in ("witness_relevant", "witness_irrelevant")}

    if (row or {}).get("_rule_guard"):
        reason = f"（双向规则守卫：{row['_rule_guard']}）" + reason
    if (row or {}).get("_guard"):
        reason = f"（类一致性闸门：{row['_guard']}）" + reason
    if (row or {}).get("_warrant"):
        reason = f"（凭证闸门：{row['_warrant']}）" + reason
    if is_leaf(item, verdict, last_level, fanout_min):
        verdict = "leaf_kept"
        reason = "（单条边无可拆，按未排除留）" + reason

    return {"verdict": verdict, "reason": reason, "witnesses": witnesses}



def _frontier_order(bundles_at_level: dict[Any, list[Any]], edges: dict[Any, Any], ref_t: int,
                    *, risk: bool = True) -> list[Any]:
    """确定当前层级的待判束队列顺序（第 1 级支持风险分数调度，其余层级采用结构键）。"""
    keys = list(bundles_at_level)
    if risk and cfg.risk_schedule_enabled():
        return sorted(keys, key=lambda key: _risk_key(bundles_at_level[key], edges, ref_t))
    return sorted(keys, key=lambda key: sort_text(key))


def _risk_key(members: list[Any], edges: dict[Any, Any], ref_t: int) -> tuple:
    """计算束的风险排序元组（网络边优先、离锚点近优先、含写边优先）。"""
    records = [edges[t] for t in members]
    has_net = any(str(r.get("src_label") or "") == "Network"
                  or str(r.get("dst_label") or "") == "Network" for r in records)
    has_producer = any(set(r.get("rels") or ()) & set(("p2f", "p2n")) for r in records)
    min_dist = min(int(r.get("dist") or 0) for r in records)
    gap = max(0, int(ref_t) - max(int(r.get("t1") or 0) for r in records))
    return (0 if has_net else 1, min_dist, 0 if has_producer else 1, gap, -len(members))




def prepare_grouping(
    inv: Any, candidates: list[dict[str, Any]],
) -> tuple[set[tuple[Any, ...]], list[dict[str, Any]], LevelKey]:
    """预估与判定共用候选匹配、程序映射和全图管道对端。"""
    eligible, missing = set(), []
    for row in candidates:
        key = edge_key(row)
        if key in inv.edges:
            eligible.add(key)
        else:
            missing.append(row)
    return eligible, missing, LevelKey(program_table(inv.process_context), pipe_peers=build_pipe_peers(inv.edges))


# ==== 5. LLM 通道 ====
class LlmJudge:
    """大语言模型候选边语义仲裁客户端。"""
    def __init__(self, deps=None, max_calls=None, replay_trace: str | None = None,
                 resume_trace: str | None = None, rule_controller: Any = None,
                 parent_map: dict[str, str] | None = None, rules_enabled: bool = True,
                 decorate_listing: bool = True,
                 trace_sink: Callable[[dict[str, Any]], None] | None = None,
                 trace_raw: bool | None = None):
        self.deps = deps
        self.replay_trace = replay_trace
        self.rule_controller = rule_controller
        self.parent_map = parent_map
        self.rules_enabled = bool(rules_enabled)
        self.decorate_listing = bool(decorate_listing)
        self.trace_sink = trace_sink
        self.trace_raw = trace_raw
        cfg.load_dotenv()
        self.max_calls = max_calls if max_calls is not None else cfg.bundle_cap_calls()
        if self.deps is not None:
            if resume_trace or replay_trace:
                scenario = getattr(getattr(self.deps, "record", None), "scenario", None) or ""
                if not scenario:
                    raise ValueError("trace 重放缺少当前场景名")
                if resume_trace:
                    self.deps.model = TraceResume.from_file(resume_trace, expected_scenario=scenario,
                                                           expected_model=cfg.llm_model(), successful_only=True)
                    self.deps.model.live_model = make_model()
                else:
                    self.deps.model = TraceReplay.from_file(
                        replay_trace, expected_scenario=scenario, expected_model=cfg.llm_model())
            elif self.deps.model is None:
                self.deps.model = make_model()

    def judge(self, ambiguous_candidates: list[dict[str, Any]], topology_facts=None) -> dict[str, Any]:
        """对候选歧义边执行三级束聚合、模型仲裁与结论结算。"""
        if self.deps is None or not ambiguous_candidates:
            return {"confirmed": [], "excluded": [], "kept": ambiguous_candidates, "calls": 0,
                    "seconds": 0.0, "detail": [], "stats": {}}

        inv = self.deps.record
        t0 = time.time()

        triples_to_judge, missing_edges, keyer = prepare_grouping(inv, ambiguous_candidates)
        if not triples_to_judge:
            return {"confirmed": [], "excluded": [], "kept": list(ambiguous_candidates), "calls": 0,
                    "seconds": 0.0, "detail": [], "stats": {}}

        state = BundleState(anchor=anchor_facts(inv.poi_rows), program_of=keyer.program_of)

        stats: dict[str, Any] = {
            "candidates": len(triples_to_judge), "calls": 0, "seconds": 0.0, "levels": [],
            "guards": {"vacuous": 0, "fanout": {"bundles": 0, "edges": 0}, "hot": 0, "warrant": 0},
            "cap_kept_edges": 0, "missing_bundles": 0,
        }
        detail: list[dict[str, Any]] = []

        # 运行束级推进判定（严格受限于配置的调用上限硬约束）
        consumed_files = getattr(topology_facts, "consumed_files", None)
        pass_res = _judge_pass(
            self.deps, triples_to_judge, keyer=keyer, state=state, inv=inv,
            stats=stats, detail=detail, pass_no=1, cap_calls=self.max_calls,
            rule_controller=self.rule_controller,
            process_parent_map=self.parent_map,
            rules_enabled=self.rules_enabled,
            decorate_listing=self.decorate_listing,
            consumed_files=consumed_files,
            trace_sink=self.trace_sink,
            trace_raw=self.trace_raw,
        )
        if isinstance(self.deps.model, TraceReplay):
            rp = self.deps.model
            if rp.strict and rp.replayed_batches != rp.recorded_batches:
                raise RuntimeError("重放结束时仍有轨迹批次未使用")
            if rp.relaxed_batches > 0:
                self.deps.log(
                    f"  [replay] 放宽重放完成：精确命中 {rp.exact_batches} 批，"
                    f"按分组/成员复用历史判定 {rp.relaxed_batches} 批（{rp.relaxed_items} 个束，"
                    f"未命中保守保留 {rp.unmatched_items} 个束；非新提示词实测）"
                )

        elapsed = time.time() - t0

        # 4. 结算判定结论
        confirmed_edges = []
        excluded_edges = []
        kept_edges = []

        for key in triples_to_judge:
            origin = inv.origin.get(key, "kept")
            edge_rec = dict(inv.edges[key])
            if origin == "confirmed":
                edge_rec["origin"] = "confirmed"
                edge_rec["class"] = "story"
                edge_rec.setdefault("decision_source", "llm_all")
                edge_rec["reason"] = f"慢速通道：大语言模型判定整束相关 ({edge_rec.get('verdict_reason', '')})"
                confirmed_edges.append(edge_rec)
            elif origin == "excluded":
                edge_rec["origin"] = "excluded"
                if edge_rec.get("verdict") == "skipped":
                    edge_rec["prune_stage"] = "s4_fanout_skip"
                    edge_rec["reason"] = "扇出闸门：拆分产生的无高危特征且无证据单边子束，归入排除"
                else:
                    edge_rec["prune_stage"] = "s4_llm_none"
                    edge_rec["reason"] = f"慢速通道：大语言模型判定整束无关 ({edge_rec.get('verdict_reason', '')})"
                excluded_edges.append(edge_rec)
            else:
                edge_rec["origin"] = "kept"
                kept_edges.append(edge_rec)

        return {
            "confirmed": confirmed_edges,
            "excluded": excluded_edges,
            "kept": kept_edges + missing_edges,
            "calls": pass_res.get("calls", 0),
            "seconds": elapsed,
            "detail": detail,
            "stats": stats,
        }


def run_decision(
    ctx: PipelineContext,
    ambiguous_candidates: list[dict[str, Any]],
    tf: Any,
    deps: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """执行阶段 4 束级大模型仲裁并落盘 .trace.jsonl 轨迹记录。"""
    trace_path = Path(ctx.out_path).with_suffix(".trace.jsonl")
    trace_path.parent.mkdir(parents=True, exist_ok=True)
    trace_path.touch(exist_ok=False)
    trace_lock = threading.Lock()

    def _trace_sink(payload: dict[str, Any]) -> None:
        items = []
        for item in payload.get("items", []):
            rec = dict(item)
            rec["rag_rule_ids"] = list(
                item.get("rag_rule_ids")
                or item.get("_rag_rule_ids")
                or item.get("_rule_ids")
                or []
            )
            items.append(rec)
        record = {
            "input_protocol": INPUT_PROTOCOL,
            "model": cfg.llm_model(),
            "request_sha256": payload["request_sha256"],
            "scenario": ctx.scenario,
            "ts": time.time(),
            "level_name": payload.get("level_name"),
            "items": items,
            "listing": payload.get("listing", ""),
            "result": payload.get("result", {}),
        }
        with trace_lock:
            with trace_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    trace_details: list[dict[str, Any]] = []
    deps.budget = ctx.budget
    llm_judge = LlmJudge(
        deps=deps,
        replay_trace=ctx.replay_trace,
        resume_trace=ctx.resume_trace,
        rule_controller=ctx.rule_controller,
        parent_map=ctx.parent_map,
        rules_enabled=ctx.config.rules_enabled,
        decorate_listing=True,
        trace_sink=_trace_sink,
        trace_raw=True,
    )
    llm_results = llm_judge.judge(ambiguous_candidates, tf)
    llm_confirmed = llm_results.get("confirmed", [])
    excluded_edges = llm_results.get("excluded", [])
    remaining_ambiguous = llm_results.get("kept", [])
    trace_details.extend(llm_results.get("detail") or [])

    with trace_lock:
        with trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "scenario": ctx.scenario,
                "input_protocol": INPUT_PROTOCOL,
                "model": cfg.llm_model(),
                "kind": "detail",
                "detail": trace_details,
            }, ensure_ascii=False, default=str) + "\n")

    return llm_confirmed, excluded_edges, remaining_ambiguous
