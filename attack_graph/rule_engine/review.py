"""把逐事件关系展示给判定端，按全组证据检查结论与样本引用。"""
from __future__ import annotations

from collections import Counter
import re
from typing import Any, TYPE_CHECKING

from models import ObservedRelations

if TYPE_CHECKING:
    from rule_engine.controller import NeuroSymbolicRuleController

Row = dict[str, Any]


def render_relations(relations: ObservedRelations, members: list[tuple]) -> list[str]:
    counts = Counter()
    flows = set()
    for key in members:
        counts.update(sorted(relations.notes.get(key, ())))
        flows.update(relations.partners.get(key, ()))
    lines = []
    if flows:
        lines.append(f"    【实测】组中 {len(flows)} 个连接已核实接入后的父子进程交接和收发，相关性仍需判断。")
    if counts:
        lines.append("    【关系】" + "；".join(f"{s[:98]}（{n} 条）" for s, n in counts.most_common(3)))
    return lines


def _references(value: Any, limit: int) -> set[str]:
    if not isinstance(value, str) or not re.fullmatch(r"M[1-9][0-9]*(?:[\s,，、]+M[1-9][0-9]*)*", value.strip()):
        return set()
    ids = re.findall(r"M[0-9]+", value)
    valid = {f"M{i}" for i in range(1, limit + 1)}
    return set(ids) if len(set(ids)) == len(ids) and valid.issuperset(ids) else set()


def _check_witnesses(row: Row, limit: int) -> bool:
    pos = _references(row.get("witness_relevant"), limit)
    neg = _references(row.get("witness_irrelevant"), limit)
    # 仅正向引用会直接确认边。冲突时撤销该引用，保留有效的反向编号供审计。
    if pos & neg or (row.get("witness_irrelevant") and not neg):
        pos.clear()
    invalid = False
    for field, ids in (("witness_relevant", pos), ("witness_irrelevant", neg)):
        if row.get(field) and (not ids or row.get("_rule_guard")):
            row.pop(field)
            invalid = True
    return invalid


def _check_all(item: Row, row: Row, limit: int) -> str:
    if not str(row.get("reason") or "").strip():
        return "缺少判定依据"
    if row.get("witness_relevant") and not _references(row["witness_relevant"], limit):
        return "相关成员引用越界"
    ref = str(row.get("rule_ref") or "").strip()
    if ref:
        rules = dict(zip(item.get("_rule_ids", ()), item.get("_rag_rules", ())))
        if ref not in rules:
            return "引用了本组未展示的规则"
        if rules[ref]["matched_members"] < len(item["members"]):
            return "引用规则只能解释部分成员"
    return ""


def review(controller: NeuroSymbolicRuleController, items: list[Row], verdicts: dict[str, Row]) -> dict[str, int]:
    """只将冲突结论转为混杂，不能依据上下文直接确认任何成员。"""
    counts = Counter()
    links = controller.relations
    for item in items:
        row = verdicts.get(item["id"])
        if not row:
            continue
        verdict = str(row.get("verdict") or "").strip().lower()
        keys = item["members"]
        limit = len(item.get("sample", ()))
        if verdict == "mixed":
            if _check_witnesses(row, limit):
                counts["bad_witness"] += 1
            continue
        if verdict not in {"all", "none"}:
            continue

        info = [controller.assessment_of(key) for key in keys]
        strong = [bool(a and a.has_high_conf_attack) for a in info]
        hidden = len(keys) > limit
        reason = ""
        if verdict == "none":
            if any(strong) or not links.connected.isdisjoint(keys):
                reason = "存在独立关联或强规则，转交复核"
            elif hidden and any(links.partners.get(k) for k in keys):
                reason = "抽样未覆盖经核实的连接活动"
        else:
            if any(a and a.has_high_benign_prior and not a.has_attack_evidence for a in info):
                reason = "存在高背景先验，复核成员"
            if hidden and (len(set(strong)) > 1 or len({bool(links.partners.get(k)) for k in keys}) > 1):
                reason = "未展示成员的证据不一致"
            reason = _check_all(item, row, limit) or reason
        # 后续结构检查也可能把 none 改为 mixed。只有原判 mixed 的样本可直接确认。
        if verdict == "none" or reason:
            row.pop("witness_relevant", None)
            row.pop("witness_irrelevant", None)
        if reason:
            row["_rule_guard"] = reason
            row["verdict"] = "mixed"
            counts["recheck_" + verdict] += 1
    return dict(counts)
