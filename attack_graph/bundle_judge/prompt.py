"""统一束提示词渲染器（单次遍历成型，零二次拆行插文本、零全局状态）。"""
from __future__ import annotations

from typing import Any

import config_loader as cfg
from models import content_triple_of, labels_of, rel_time, short
from bundle_judge.clustering import LEVEL_NAMES, scale_stats

VERDICT_TEXT = {
    "all": "整束相关",
    "none": "整束无关",
    "mixed": "混杂（继续拆）",
    "unknown": "信息不足（继续拆）",
    "missing": "没给结论（继续拆）",
    "vacuous_kept": "空拆（与父束相同，按未排除留）",
    "skipped": "扇出（拆分产生的单条边，按未排除留）",
    "fanout_kept": "扇出（拆分产生的单条边，按未排除留）",
    "leaf_kept": "单条边无可拆（按未排除留）",
    "cap_kept": "未判（达到调用上限）",
}


def tier_of(verdict: str) -> str:
    """相关结论归为确认，其余结论保留为待复核。"""
    return "confirmed" if verdict == "all" else "kept"


def level_name(level: int) -> str:
    """获取当前层级的规范显示名称。"""
    return LEVEL_NAMES[level] if 0 <= level < len(LEVEL_NAMES) else f"第 {level + 1} 级"


def fmt_bytes(value: Any) -> str:
    """字节数格式化为人类可读字符串。"""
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


def _extract_bracket_pid(raw_parent: str) -> str:
    lbr = raw_parent.rfind("[")
    rbr = raw_parent.rfind("]")
    if lbr >= 0 and rbr > lbr:
        return raw_parent[lbr + 1:rbr]
    return ""


def _build_pid_aliases(
    items: list[dict[str, Any]],
    records: dict[Any, Any],
    parent_map: dict[str, str] | None,
) -> dict[str, str]:
    """剥离进程标识中的场景名前缀与 19 位启动纳秒时间戳，同 PID 多实例自动追加 #1/#2 区分。"""
    raw_pids: set[str] = set()
    pmap = parent_map or {}
    for item in items:
        for triple in item.get("sample") or ():
            for pid in records.get(triple, {}).get("member_processes") or ():
                raw_pids.add(str(pid))
        for triple in item.get("members") or ():
            for pid in records.get(triple, {}).get("member_processes") or ():
                spid = str(pid)
                if spid in pmap:
                    inner = _extract_bracket_pid(pmap[spid])
                    if inner:
                        raw_pids.add(inner)

    groups: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for raw in sorted(raw_pids):
        parts = raw.split("|")
        if len(parts) >= 4:
            groups.setdefault((parts[1], parts[2]), []).append((parts[3], raw))

    aliases: dict[str, str] = {}
    for (container, pid_num), entries in groups.items():
        base = f"{container}|{pid_num}"
        if len(entries) == 1:
            aliases[entries[0][1]] = base
        else:
            for idx, (_ts, raw) in enumerate(sorted(entries), 1):
                aliases[raw] = f"{base}#{idx}"
    return aliases


def _compact_pid(raw_pid: str, aliases: dict[str, str] | None = None) -> str:
    """将完整进程键映射为无时间戳短标识（保留容器|pid 及必要的实例序号）。"""
    if aliases and raw_pid in aliases:
        return aliases[raw_pid]
    parts = raw_pid.split("|")
    if len(parts) >= 4:
        return f"{parts[1]}|{parts[2]}"
    return raw_pid


def _compact_parent_text(raw_parent: str, aliases: dict[str, str] | None = None) -> str:
    """缩短父进程展示串中方括号内的进程标识（去掉场景名与 19 位纳秒时间戳）。"""
    lbr = raw_parent.rfind("[")
    rbr = raw_parent.rfind("]")
    if lbr >= 0 and rbr > lbr:
        inner = raw_parent[lbr + 1:rbr]
        short_inner = _compact_pid(inner, aliases)
        if short_inner != inner:
            return raw_parent[:lbr + 1] + short_inner + raw_parent[rbr:]
    return raw_parent


def edge_line(
    mid: str,
    record: dict[str, Any],
    ref_t: int,
    *,
    pid_aliases: dict[str, str] | None = None,
) -> str:
    """将一条样本边格式化为紧凑行。"""
    members = sorted(record.get("member_processes") or [])
    observations = record.get("observations") or {}
    t_text = rel_time(record.get("t0"), ref_t)
    return cfg.render_prompt(
        "listing_sample_edge.md",
        MID=mid, PROCESS=_compact_pid(members[0], pid_aliases) if members else "?",
        SRC_LABEL=record.get("src_label"), SRC=short(record.get("src"), 70),
        SYSCALL=record.get("syscall"),
        DST_LABEL=record.get("dst_label"), DST=short(record.get("dst"), 70),
        INSTANCES=record.get("instances"),
        BYTES=observation_bytes(record) if observations else record.get("bytes"),
        TIME=f"首个观测点 {t_text}" if observations.get("point_times") else t_text,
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
            other = other + cfg.render_section("task_scope.md", "network_suffix", PROTOCOL=protocol)
    syscall = str(row.get("syscall") or "")
    src, _syscall, dst, _src_label = content_triple_of(rel, syscall, owner, other)
    t0 = min(int(r.get("starttime") or 0) for r in poi_rows)
    return cfg.render_section(
        "task_scope.md", "body",
        SRC_LABEL=src_label, SRC=src, SYSCALL=syscall, DST_LABEL=dst_label, DST=dst,
        COUNT=len(poi_rows), T0=t0,
    )


def context_lines(
    item: dict[str, Any],
    records: dict[Any, Any],
    parent_map: dict[str, str] | None = None,
    *,
    pid_aliases: dict[str, str] | None = None,
) -> list[str]:
    """为单个束生成进程血缘父进程与上一级束判定上下文行。"""
    pmap = parent_map or {}
    parents = sorted({
        pmap[pid]
        for member in item.get("members", ())
        for pid in records.get(member, {}).get("member_processes", ())
        if pid in pmap
    })
    lines: list[str] = []
    if parents:
        compact_parents = [_compact_parent_text(p, pid_aliases) for p in parents[:4]]
        lines.append(cfg.render_section(
            "listing_context.md", "process", PARENTS=", ".join(compact_parents),
        ))
    parent = item.get("parent") or {}
    if parent.get("verdict"):
        lines.append(cfg.render_section(
            "listing_context.md", "parent",
            BID=parent.get("bid"),
            VERDICT=parent.get("verdict"),
            REASON=str(parent.get("reason") or "")[:60],
        ))
    return lines


def _parent_of(item: dict[str, Any]) -> dict[str, Any] | None:
    parent = item.get("parent")
    if parent and parent["size"] >= max(4, 2 * item["size"]):
        return parent
    return None


def _batch_tables(
    items: list[dict[str, Any]],
    scale_index: dict[str, dict[str, Any]],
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


def _extra_lines(
    item: dict[str, Any],
    class_ids: dict[str, str],
    parent_ids: dict[str, str],
    scale_index: dict[str, dict[str, Any]],
) -> list[str]:
    classes = item.get("all_dirs") or []
    cls = classes[0] if classes else ""
    stats = scale_stats(scale_index, cls, item["size"]) if cls else None
    tail = ""
    if stats and cls in class_ids:
        tail = cfg.render_section(
            "listing_bundles.md", "scale_class_tail",
            CLASS=class_ids[cls], RANK=stats["rank"], PCT=stats["pct"],
        )
    lines = [cfg.render_section(
        "listing_bundles.md", "scale", SIZE=item["size"], BYTES=observation_bytes(item),
        OBJECTS=item["objects_n"], CLASS_TAIL=tail)]
    parent = _parent_of(item)
    if parent:
        pid = parent_ids.get(str(parent.get("bid") or "?"))
        if pid:
            lines.append(cfg.render_section("listing_bundles.md", "parent", PARENT_ID=pid))
    return lines


def render(
    items: list[dict[str, Any]],
    records: dict[Any, Any],
    ref_t: int,
    *,
    level_name: str = "",
    header: str = "",
    scale_index: dict[str, dict[str, Any]] | None = None,
    aggregate: bool = False,
    annotate: bool = False,
    state: Any = None,
    parent_map: dict[str, str] | None = None,
    rule_controller: Any = None,
    rules_enabled: bool = True,
    decorate: bool = False,
) -> str:
    """单次遍历渲染待投递给模型的完整提示词文本（含可选血缘上下文与对比式规则证据卡）。"""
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

    active_controller = (
        rule_controller
        if (decorate and rules_enabled and rule_controller is not None and getattr(rule_controller, "enabled", False))
        else None
    )
    pid_aliases = _build_pid_aliases(items, records, parent_map)
    lines = parts
    for item in items:
        lines.append(cfg.render_section(
            "listing_bundles.md", "bundle", ID=item["id"],
            PROGRAMS=short(" / ".join(item["programs"])
                           or cfg.render_section("listing_bundles.md", "no_owner")),
            RELS="+".join(item["rels"]), SYSCALL=item["syscall"],
            DIRS=short(" / ".join(item["dirs"])
                       or cfg.render_section("listing_bundles.md", "no_dir")), SIZE=item["size"]))
        if decorate:
            lines.extend(context_lines(item, records, parent_map, pid_aliases=pid_aliases))
            if active_controller is not None:
                lines.extend(active_controller.render_bundle_evidence(item, records))
            else:
                item["_rag_rules"] = []
                item["_rule_profile"] = None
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
                lines.append(cfg.render_section("listing_bundles.md", "clue", BITS="；".join(bits)))
        for cmdline in item["cmdlines"]:
            lines.append(cfg.render_section("listing_bundles.md", "cmdline",
                                                  CMDLINE=short(cmdline, 140)))
        for index, triple in enumerate(item["sample"]):
            lines.append(edge_line(f"M{index + 1}", records[triple], ref_t, pid_aliases=pid_aliases))
        if item["size"] > len(item["sample"]):
            lines.append(cfg.render_section("listing_bundles.md", "unlisted",
                                                  COUNT=item["size"] - len(item["sample"])))
        lines.append("")
    lines.append(cfg.render_section("listing_bundles.md", "tail"))
    return chr(10).join(lines)
