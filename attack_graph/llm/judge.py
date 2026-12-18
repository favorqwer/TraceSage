"""LLM 模式：束划分、四道结构闸门、提示词渲染、批调用、单轮推进与通道适配。

本文件只依赖 `domain`、`settings` 与 `llm.*`，不导入 `rules`、`closure`、`routing`。
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterable, List

import settings as cfg
from domain.edge import (
    CHANNEL_BITS,
    CONSUMER_RELS,
    DERIVATION_REL,
    PRODUCER_RELS,
    content_triple_of,
    edge_key,
    labels_of,
)
from llm.text import rel_time, short
from llm.verdict import parse_bundle_verdicts
from llm.client import BudgetCallback, call_json, make_model
from llm.replay import TraceReplay, TraceResume, request_sha256

# ==== 1. 束划分与结构闸门（已委托至 core.bundling 实现高内聚） ====
from core.bundling import (  # noqa: F401
    LEVEL_NAMES,
    LevelKey,
    build_items,
    build_levels,
    build_scale_index,
    channel_class,
    check_partition,
    dir_class,
    level_members,
    object_side,
    program_of,
    program_table,
    sample_members,
    scale_stats,
    sort_text,
    BundleState,
    anchor_facts,
    fanout_split,
    hot_guard,
    is_leaf,
    vacuous_ids,
    warrant_guard,
)


# ==== 3. 渲染与模型调用 ====
# 判定文字说明字典
VERDICT_TEXT = {
    "all": "整束相关",
    "none": "整束无关",
    "mixed": "混杂（继续拆）",
    "unknown": "信息不足（继续拆）",
    "missing": "没给结论（继续拆）",
    "vacuous_kept": "空拆（与父束相同，按未排除留）",
    "fanout_kept": "扇出（拆分产生的单条边，按未排除留）",
    "leaf_kept": "单条边无可拆（按未排除留）",
    "cap_kept": "未判（达到调用上限）",
}

# 提示词系统模板
BUNDLE_SYSTEM = cfg.render_prompt(
    "system_judge.md", REASON_MAX_CHARS=str(cfg.reason_max_chars())
)

# 观测钩子：默认关闭；实验入口设置后，逐批把「束元数据 + 完整提示词 + 原始结论」交给 sink。
# 只做旁路记录，任何 sink 异常都不得影响判定。
_TRACE_SINK = None


def set_trace_sink(sink) -> None:
    """设置逐批 trace 回调（传 None 关闭）。回调签名：sink(payload: dict)。"""
    global _TRACE_SINK
    _TRACE_SINK = sink


def _emit_trace(payload: dict[str, Any]) -> None:
    if _TRACE_SINK is None:
        return
    try:
        _TRACE_SINK(payload)
    except Exception as exc:  # noqa: BLE001 - 观测是旁路，失败不能影响判定
        print(f"[trace] sink failed: {type(exc).__name__}: {exc}", file=sys.stderr)


def tier_of(verdict: str) -> str:
    """相关结论归为确认，其余结论保留为待复核。"""
    return "confirmed" if verdict == "all" else "kept"


def level_name(level: int) -> str:
    """获取当前层级的规范显示名称。"""
    return LEVEL_NAMES[level] if 0 <= level < len(LEVEL_NAMES) else f"第 {level + 1} 级"


def fmt_bytes(value: Any) -> str:
    """字节数字节格式化为人类可读字符串。"""
    n = int(value or 0)
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} MB"
    if n >= 1_000:
        return f"{n / 1_000:.1f} KB"
    return f"{n} B"


def observation_bytes(record: dict[str, Any]) -> str:
    counts = record.get("observations") or {}
    known = counts.get("bytes_known", 0)
    unknown = counts.get("bytes_unknown", 0)
    if not counts or known and not unknown:
        return fmt_bytes(record.get("bytes"))
    if known:
        return f"已知 {fmt_bytes(record.get('bytes'))}，另有 {unknown} 条字节数未知"
    return f"{unknown} 条字节数未知" if unknown else "字节数不适用"


def edge_line(mid: str, record: dict[str, Any], ref_t: int) -> str:
    """将一条样本边格式化为紧凑行。"""
    members = sorted(record.get("member_processes") or [])
    observations = record.get("observations") or {}
    time = rel_time(record.get("t0"), ref_t)
    return cfg.render_prompt(
        "listing_sample_edge.md",
        MID=mid, PROCESS=members[0] if members else "?",
        SRC_LABEL=record.get("src_label"), SRC=short(record.get("src"), 70),
        SYSCALL=record.get("syscall"),
        DST_LABEL=record.get("dst_label"), DST=short(record.get("dst"), 70),
        INSTANCES=record.get("instances"),
        BYTES=observation_bytes(record) if observations else record.get("bytes"),
        TIME=f"首个观测点 {time}" if observations.get("point_times") else time,
        DIST=record.get("dist"), VIA=short(record.get("via"), 30) or "终点事件",
    )


def build_task_header(poi_rows: list[dict[str, Any]]) -> str:
    """生成本批任务说明头（阐明调查终点、时间原点与规则口径）。"""
    if not poi_rows:
        return ""
    row = poi_rows[0]
    rel = str(row.get("rel") or "")
    other_label = str(row.get("other_label") or "")
    src_label, dst_label = labels_of(rel)
    owner = str(row.get("process_content") or "")
    other = str(row.get("other") or "")
    if other_label == "Network":
        protocol = str(row.get("other_protocol") or "").strip()
        if protocol:
            other = other + cfg.render_section("task_scope.md", "network_suffix",
                                                PROTOCOL=protocol)
    syscall = str(row.get("syscall") or "")
    src, _syscall, dst, _src_label = content_triple_of(rel, syscall, owner, other)
    t0 = min(int(r.get("starttime") or 0) for r in poi_rows)
    return cfg.render_section(
        "task_scope.md", "body",
        SRC_LABEL=src_label, SRC=src, SYSCALL=syscall, DST_LABEL=dst_label, DST=dst,
        COUNT=len(poi_rows), T0=t0,
    )


def _parent_of(item: dict[str, Any]) -> dict[str, Any] | None:
    parent = item.get("parent")
    if parent and parent["size"] >= max(4, 2 * item["size"]):
        return parent
    return None


def _batch_tables(items: list[dict[str, Any]], scale_index: dict[str, dict[str, Any]],
                  ) -> tuple[list[str], dict[str, str], dict[str, str], dict[str, dict]]:
    class_ids: dict[str, str] = {}
    parent_ids: dict[str, str] = {}
    parents: dict[str, dict[str, Any]] = {}
    for item in items:
        classes = item.get("all_dirs") or []
        cls = classes[0] if classes else ""
        if cls and cls not in class_ids and scale_stats(scale_index, cls, item["size"]):
            class_ids[cls] = f"C{len(class_ids) + 1}"
        parent = _parent_of(item)
        if parent:
            bid = str(parent.get("bid") or "?")
            if bid not in parent_ids:
                parent_ids[bid] = f"P{len(parent_ids) + 1}"
                parents[bid] = parent
    lines: list[str] = []
    if class_ids:
        lines.append(cfg.render_section("listing_bundles.md", "class_header"))
        for cls, cid in sorted(class_ids.items(), key=lambda kv: kv[1]):
            info = scale_index.get(cls) or {}
            lines.append(cfg.render_section(
                "listing_bundles.md", "class_row", CID=cid, CLASS=short(cls, 46),
                COUNT=info.get("n", 0), MEDIAN=info.get("median", 0)))
        lines.append("")
    if parent_ids:
        lines.append(cfg.render_section("listing_bundles.md", "parent_header"))
        for bid, pid in sorted(parent_ids.items(), key=lambda kv: kv[1]):
            parent = parents.get(bid) or {}
            lines.append(cfg.render_section(
                "listing_bundles.md", "parent_row",
                PID=pid,
                PROGRAMS=short(" / ".join(parent.get("programs") or [])
                               or cfg.render_section("listing_bundles.md", "no_owner"), 40),
                SYSCALL=parent.get("syscall", ""), SIZE=parent.get("size", 0),
                BYTES=observation_bytes(parent), OBJECTS=parent.get("objects_n", 0),
                VERDICT=VERDICT_TEXT.get(parent.get("verdict"), parent.get("verdict")),
                REASON=short(parent.get("reason", ""), 50)
                or cfg.render_section("listing_bundles.md", "no_reason")))
        lines.append("")
    return lines, class_ids, parent_ids, parents


def _extra_lines(item: dict[str, Any], class_ids: dict[str, str], parent_ids: dict[str, str],
                 scale_index: dict[str, dict[str, Any]]) -> list[str]:
    classes = item.get("all_dirs") or []
    cls = classes[0] if classes else ""
    stats = scale_stats(scale_index, cls, item["size"]) if cls else None
    tail = ""
    if stats and cls in class_ids:
        tail = cfg.render_section("listing_bundles.md", "scale_class_tail",
                                  CLASS=class_ids[cls], RANK=stats['rank'], PCT=stats['pct'])
    lines = [cfg.render_section(
        "listing_bundles.md", "scale", SIZE=item["size"], BYTES=observation_bytes(item),
        OBJECTS=item["objects_n"], CLASS_TAIL=tail)]
    parent = _parent_of(item)
    if parent:
        pid = parent_ids.get(str(parent.get("bid") or "?"))
        if pid:
            lines.append(cfg.render_section("listing_bundles.md", "parent", PARENT_ID=pid))
    return lines


def render(items: list[dict[str, Any]], records: dict[Any, Any], ref_t: int, *,
           level_name: str = "", header: str = "", scale_index: dict[str, dict[str, Any]] | None = None,
           aggregate: bool = False, annotate: bool = False, state: Any = None) -> str:
    """渲染待投递给模型的完整提示词文本。"""
    scale_index = scale_index or {}
    parts: list[str] = []
    if header:
        parts.extend([header, ""])
    parts.append(cfg.render_section("listing_bundles.md", "head",
                                    COUNT=len(items), LEVEL=level_name))
    parts.append("")
    class_ids: dict[str, str] = {}
    parent_ids: dict[str, str] = {}
    if aggregate:
        tables, class_ids, parent_ids, _parents = _batch_tables(items, scale_index)
        parts.extend(tables)
    lines = parts
    for item in items:
        lines.append(cfg.render_section(
            "listing_bundles.md", "bundle", ID=item["id"],
            PROGRAMS=short(" / ".join(item["programs"])
                           or cfg.render_section("listing_bundles.md", "no_owner")),
            RELS="+".join(item["rels"]), SYSCALL=item["syscall"],
            DIRS=short(" / ".join(item["dirs"])
                       or cfg.render_section("listing_bundles.md", "no_dir")), SIZE=item["size"]))
        if aggregate:
            lines.extend(_extra_lines(item, class_ids, parent_ids, scale_index))
        if observations := item.get("observations"):
            lines.append(cfg.render_section(
                "listing_bundles.md", "observations", SUCCESS=observations.get("success", 0),
                FAILURE=observations.get("failure", 0), UNKNOWN=observations.get("unknown", 0),
                POINTS=observations.get("point_times", 0)))
        if annotate and state is not None:
            hot_dirs = [d for d in item.get("all_dirs", []) if state.mark_dirs.get(d)]
            hot_programs = [p for p in item["programs"] if state.mark_programs.get(p)]
            if hot_dirs or hot_programs:
                bits = []
                if hot_dirs:
                    bits.append("、".join(
                        cfg.render_section("listing_bundles.md", "clue_dir",
                                           DIR=d, COUNT=state.mark_dirs[d]) for d in hot_dirs[:3]))
                if hot_programs:
                    bits.append("、".join(
                        cfg.render_section("listing_bundles.md", "clue_program",
                                           PROGRAM=p, COUNT=state.mark_programs[p]) for p in hot_programs[:2]))
                lines.append(cfg.render_section("listing_bundles.md", "clue",
                                                BITS="；".join(bits)))
        for cmdline in item["cmdlines"]:
            lines.append(cfg.render_section("listing_bundles.md", "cmdline",
                                            CMDLINE=short(cmdline, 140)))
        for index, triple in enumerate(item["sample"]):
            lines.append(edge_line(f"M{index + 1}", records[triple], ref_t))
        if item["size"] > len(item["sample"]):
            lines.append(cfg.render_section("listing_bundles.md", "unlisted",
                                            COUNT=item["size"] - len(item["sample"])))
        lines.append("")
    lines.append(cfg.render_section("listing_bundles.md", "tail"))
    return chr(10).join(lines)


def judge_bundles(model: Any, items: list[dict[str, Any]], listing: str, *, budget: Any,
                  ) -> dict[str, Any]:
    """单批模型判定：发出 JSON 结构化请求并解析结论字典。"""
    if isinstance(model, TraceReplay):
        fingerprint = request_sha256(cfg.llm_model(), BUNDLE_SYSTEM, listing)
        if not isinstance(model, TraceResume) or model.has_batch(items, fingerprint):
            return model.judge_batch(items, fingerprint)
        model = model.live_model
    config = {"callbacks": [BudgetCallback(budget, node="bundle")]}
    result = call_json(model, BUNDLE_SYSTEM, listing, config=config, role="bundle", request_budget=budget)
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
                aggregate: bool, state: Any) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """将当级的批次切片并发投递模型，处理重发重试并汇聚统计。"""
    verdicts: dict[str, dict[str, Any]] = {}
    out = {"calls": 0, "chars_max": 0, "invalid": 0, "missing": 0, "failed_batches": 0}
    if not batches:
        return verdicts, out
    header = build_task_header(inv.poi_rows)
    annotate = cfg.annotate_marks_enabled()
    stopped = threading.Event()

    def run_single_batch(batch: list[dict[str, Any]]) -> dict[str, Any]:
        listing = render(batch, inv.edges, ref_t, level_name=level_name, header=header,
                         scale_index=scale_index, aggregate=aggregate, annotate=annotate,
                         state=state)
        result: dict[str, Any] = {}
        calls = 0
        is_replay = isinstance(deps.model, TraceReplay) and not isinstance(deps.model, TraceResume)
        attempts = 1 if is_replay else cfg.batch_attempts()
        for attempt in range(attempts):
            if stopped.is_set():
                raise RuntimeError("本场景已有模型批次失败，取消后续请求")
            try:
                result = judge_bundles(deps.model, batch, listing, budget=deps.budget)
            except Exception:
                stopped.set()
                raise
            calls += 1
            if result.get("ok"):
                break
            deps.log(f"    [judge] 一批调用失败（第 {attempt + 1}/{attempts} 次，"
                     f"{len(batch)} 个束 / {len(listing)} 字符）：{short(result.get('error'))}")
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
        })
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
        results = list(pool.map(run_single_batch, batches))
    for result in results:
        out["calls"] += int(result.get("calls") or 0)
        out["chars_max"] = max(out["chars_max"], int(result.get("chars") or 0))
        out["invalid"] += int(result.get("invalid") or 0)
        out["missing"] += int(result.get("missing") or 0)
        if not result.get("ok"):
            out["failed_batches"] += 1
        verdicts.update(result.get("verdicts") or {})
    return verdicts, out


# ==== 4. 单轮推进 ====
def _judge_pass(deps: "Deps", triples: set[Any], *, keyer: Any, state: Any,
                inv: Any, stats: dict[str, Any], detail: list[dict[str, Any]], pass_no: int,
                cap_calls: int) -> dict[str, Any]:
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

    def remove_confirmed_from_future_levels(confirmed_set: set[Any], from_lvl: int) -> None:
        for lvl in range(from_lvl, len(levels)):
            for m in confirmed_set:
                ckey = key_of[lvl].get(m)
                if ckey and ckey in levels[lvl]:
                    if m in levels[lvl][ckey]:
                        levels[lvl][ckey].remove(m)

    def next_id() -> str:
        nonlocal seq
        seq += 1
        return f"B{seq:04d}"

    for level in range(len(levels)):
        if not frontier:
            break
        confirmed_before_level = sum(1 for v in inv.origin.values() if v == "confirmed")
        items = build_items(frontier, level, levels, inv.edges, inv.process_context,
                               samples=cfg.bundle_samples(), next_id=next_id,
                               parents=parent_map)
        level_text = level_name(level)

        # 结构前置闸门：空拆检测与单条边扇出跳过
        vacuous = vacuous_ids(items) if cfg.vacuous_guard_enabled() else set()
        if vacuous:
            stats["guards"]["vacuous"] += len(vacuous)
            deps.log(f"    [vacuous] 空拆闸门：{len(vacuous)}/{len(items)} 个子束与上一级成员相同，直接归「未排除」")

        skipped: set[str] = set()
        ask_items = items
        if cfg.fanout_guard_enabled():
            ask_items, skipped, fanout_edges = fanout_split(items, vacuous, cfg.bundle_fanout_min(),
                                                            records=inv.edges)
            if skipped:
                stats["guards"]["fanout"]["bundles"] += len(skipped)
                stats["guards"]["fanout"]["edges"] += fanout_edges
                deps.log(f"    [fanout] 扇出闸门：跳过 {len(skipped)}/{len(items)} 个拆分产生的单条边子束")

        # 切批与预算配额控制
        batches = [ask_items[i:i + cfg.bundle_batch()]
                   for i in range(0, len(ask_items), cfg.bundle_batch())]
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
            scale_index=scale_index, aggregate=cfg.aggregate_enabled(), state=state
        )
        stats["calls"] += batch_stats["calls"]
        stats["missing_bundles"] += batch_stats["missing"]

        # 结构后置闸门：类一致性约束与误杀凭证校验
        if cfg.none_guard() == "hot":
            stats["guards"]["hot"] += hot_guard(items, verdicts)
        warrant_facts: dict[str, dict[str, Any]] = {}
        if cfg.warrant_guard_enabled():
            downgraded, warrant_facts = warrant_guard(
                items, verdicts, lambda item: state.facts(item, inv.edges),
                set(cfg.warrant_rules())
            )
            stats["guards"]["warrant"] += downgraded

        # 处理条目判定结论与来路沉淀
        counts: dict[str, int] = {}
        children: list[Any] = []
        cap_ids = {item["id"] for item in kept_by_cap}

        # 阶段一：先解析并记录所有条目判定，标记确认边并统计各分支确认增量
        item_verdicts: list[tuple[dict[str, Any], str, str, set[Any], Any]] = []
        branch_confirmed_edges: dict[str, int] = {}

        for item in items:
            v_info = _resolve_item_verdict(item, verdicts.get(item["id"]), vacuous, skipped, cap_ids,
                                           last == level, cfg.bundle_fanout_min())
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
                raw_w = str(witnesses["witness_relevant"])
                import re
                w_matches = re.findall(r"M(\d+)", raw_w)
                for w_idx_str in w_matches:
                    try:
                        w_idx = int(w_idx_str) - 1
                        if 0 <= w_idx < len(item["sample"]):
                            w_member = item["sample"][w_idx]
                            confirmed_witnesses.add(w_member)
                    except (ValueError, IndexError):
                        pass

            item_confirmed_n = len(confirmed_witnesses)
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
                    "t0": min(int(inv.edges[m].get("t0") or inv.edges[m].get("starttime") or item["t0"]) for m in confirmed_witnesses),
                    "t1": max(int(inv.edges[m].get("t1") or inv.edges[m].get("endtime") or item["t1"]) for m in confirmed_witnesses),
                }
                state.note_confirmed(w_item, inv.edges)
                remove_confirmed_from_future_levels(confirmed_witnesses, level + 1)

            if verdict == "all":
                inv.mark(item["members"], "confirmed")
                for member in item["members"]:
                    inv.edges[member].setdefault("decision_source", "llm_all")
                state.note_confirmed(item, inv.edges)
                remove_confirmed_from_future_levels(set(item["members"]), level + 1)
                item_confirmed_n += len(item["members"])

            p_bid = (item.get("parent") or {}).get("bid")
            if p_bid:
                branch_confirmed_edges[p_bid] = branch_confirmed_edges.get(p_bid, 0) + item_confirmed_n

            item_verdicts.append((item, verdict, reason, confirmed_witnesses, p_bid))

        # 阶段二：处理未确认成员细拆
        for item, verdict, reason, confirmed_witnesses, p_bid in item_verdicts:
            if verdict in ("mixed", "unknown", "missing", "vacuous_kept"):
                unconfirmed_members = [m for m in item["members"]
                                       if m not in confirmed_witnesses and inv.origin.get(m) != "confirmed"]
                if last == level:
                    if unconfirmed_members:
                        inv.mark(unconfirmed_members, "kept")
                else:
                    for member in unconfirmed_members:
                        child_key = key_of[level + 1][member]
                        children.append(child_key)
                        parent_map.setdefault(child_key, (item, verdict, reason))
            elif verdict != "all":
                unconfirmed_members = [m for m in item["members"] if inv.origin.get(m) != "confirmed"]
                if unconfirmed_members:
                    inv.mark(unconfirmed_members, "kept")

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
        frontier = _frontier_order(active_children, inv.edges, ref_t,
                                   risk=False) if active_children else []

    return {
        "pass": pass_no, "candidates": len(triples), "calls": stats["calls"] - calls_before,
        "levels": len(level_stats), "level_stats": level_stats,
        "seconds": round(time.time() - started, 1),
    }


def _resolve_item_verdict(item: dict[str, Any], row: dict[str, Any] | None,
                          vacuous: set[str], skipped: set[str], cap_ids: set[str],
                          last_level: bool, fanout_min: int) -> dict[str, Any]:
    """解析单束的有效结论、原因及闸门修饰。"""
    witnesses: dict[str, Any] = {}
    if item["id"] in vacuous:
        verdict, reason = "vacuous_kept", "（空拆闸门：与上一级成员相同、没有新信息，不重判）"
    elif item["id"] in skipped:
        verdict, reason = "skipped", "（扇出闸门：拆分产生的单条边子束，不判）"
    elif item["id"] in cap_ids:
        verdict, reason = "cap_kept", "（达到调用上限，按保留处理）"
    elif row is None:
        verdict, reason = "missing", "（模型没给这个束结论）"
    else:
        verdict = str(row.get("verdict") or "").lower()
        reason = str(row.get("reason") or "")
        witnesses = {k: row.get(k) for k in ("witness_relevant", "witness_irrelevant")}
        if verdict == "none" and len(item["sample"]) < item["size"]:
            verdict = "unknown"
            reason = "（抽样未覆盖全部成员，继续核查）" + reason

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




# ==== 5. LLM 通道 ====
class LlmJudge:
    """大语言模型候选边语义仲裁客户端。"""
    def __init__(self, deps=None, max_calls=None, replay_trace: str | None = None, resume_trace: str | None = None):
        self.deps = deps
        self.replay_trace = replay_trace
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

    def judge(self, ambiguous_candidates: List[Dict[str, Any]], topology_facts=None) -> Dict[str, Any]:
        if self.deps is None or not ambiguous_candidates:
            return {"confirmed": [], "excluded": [], "kept": ambiguous_candidates, "calls": 0,
                    "seconds": 0.0, "detail": [], "stats": {}}

        inv = self.deps.record
        t0 = time.time()

        # 1. 提取歧义候选边的三元组集合（不在候选清单里的边原样保留，绝不静默丢弃）
        triples_to_judge = set()
        missing_edges = []
        for e in ambiguous_candidates:
            key = edge_key(e)
            if key in inv.edges:
                triples_to_judge.add(key)
            else:
                missing_edges.append(e)

        if not triples_to_judge:
            return {"confirmed": [], "excluded": [], "kept": list(ambiguous_candidates), "calls": 0,
                    "seconds": 0.0, "detail": [], "stats": {}}

        # 2. 装配与 Agent 完全一致的判定上下文与状态
        program_of = program_table(inv.process_context)
        keyer = LevelKey(program_of)
        state = BundleState(anchor=anchor_facts(inv.poi_rows), program_of=program_of)

        stats: Dict[str, Any] = {
            "candidates": len(triples_to_judge), "calls": 0, "seconds": 0.0, "levels": [],
            "guards": {"vacuous": 0, "fanout": {"bundles": 0, "edges": 0}, "hot": 0, "warrant": 0},
            "cap_kept_edges": 0, "missing_bundles": 0,
        }
        detail: List[Dict[str, Any]] = []

        # 3. 运行束级推进判定（严格受限于配置的调用上限硬约束）
        pass_res = _judge_pass(
            self.deps, triples_to_judge, keyer=keyer, state=state, inv=inv,
            stats=stats, detail=detail, pass_no=1, cap_calls=self.max_calls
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


# 提供别名
LlmJudgeClient = LlmJudge


# ==== 6. 统一促进通道接口 ====

class LlmChannel(LlmJudge):
    """与符号通道同形的 LLM 通道：只返回新增/排除/保留。"""

    def promote(self, pool: list[dict[str, Any]], confirmed: dict[Any, Any] | None = None,
                facts: Any = None) -> dict[str, Any]:
        return self.judge(list(pool), facts)


LlmChannel.__name__ = "LlmChannel"
