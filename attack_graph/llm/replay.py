"""大模型逐批判定日志（.trace.jsonl）离线重放。

恢复首层的束与成员顺序，再按请求指纹及束成员定位已记录的模型判定。
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, Iterable, Optional

INPUT_PROTOCOL = "triplet-v1"


def request_sha256(model: str, system: str, listing: str) -> str:
    request = json.dumps([model, system, listing], ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(request).hexdigest()


def bundle_key(level: int, members: Iterable[Any]) -> tuple[int, tuple[tuple[Any, ...], ...]]:
    """生成与并发/批号无关的束唯一键：(层级, 排序后的成员三元组集合)。"""
    triples = sorted(tuple(member) for member in members)
    if any(len(triple) not in (3, 5) for triple in triples):
        raise ValueError("判定成员必须是三元组或附有两端实例标识的三元组")
    return int(level), tuple(triples)


@dataclass(frozen=True)
class _RecordedBundle:
    ok: bool
    row: Optional[dict[str, Any]]
    error: str = ""


def _extract_batch_verdicts(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """恢复经过引用校验的正式判定。"""
    raw_verdicts = result.get("verdicts")
    if isinstance(raw_verdicts, dict):
        return {str(k): dict(v) for k, v in raw_verdicts.items() if isinstance(v, dict)}
    return {}


class TraceReplay:
    """从 `.trace.jsonl` 加载束级大模型判定缓存并执行零调用重放。"""

    def __init__(
        self,
        trace_path: str | Path,
        entries: dict[tuple, _RecordedBundle],
        *,
        first_bundles: dict[tuple, int],
        member_positions: dict[tuple, int],
        scenario: str = "",
        batches: int = 0,
        strict: bool = False,
        by_group: Optional[dict[tuple, _RecordedBundle]] = None,
        by_member: Optional[dict[tuple, str]] = None,
    ) -> None:
        self.trace_path = str(Path(trace_path).resolve())
        self._entries = entries
        self._first_bundles = first_bundles
        self._member_positions = member_positions
        self.scenario = scenario
        self.recorded_batches = batches
        self.strict = strict
        self._by_group = by_group if by_group is not None else self._build_group_index(entries)
        self._by_member = by_member if by_member is not None else self._build_member_index(self._by_group)
        self._lock = threading.Lock()
        self.replayed_batches = 0
        self.replayed_items = 0
        self.exact_batches = 0
        self.relaxed_batches = 0
        self.relaxed_items = 0
        self.unmatched_items = 0
        self.extra_members = 0
        self.unmatched_members = 0

    @staticmethod
    def _build_group_index(entries: dict[tuple, _RecordedBundle]) -> dict[tuple, _RecordedBundle]:
        by_group: dict[tuple, _RecordedBundle] = {}
        for (_fp, group), rec in entries.items():
            prev = by_group.get(group)
            if prev is None or (not prev.ok and rec.ok) or (prev.ok == rec.ok):
                by_group[group] = rec
        return by_group

    @staticmethod
    def _build_member_index(by_group: dict[tuple, _RecordedBundle]) -> dict[tuple, str]:
        by_member: dict[tuple, str] = {}
        for (level, members), rec in sorted(by_group.items(), key=lambda pair: pair[0][0]):
            if not rec.ok or not rec.row:
                continue
            verdict = str(rec.row.get("verdict") or "").strip().lower()
            if verdict not in ("all", "none", "mixed"):
                continue
            for member in members:
                if verdict in ("all", "none") or member not in by_member:
                    by_member[member] = verdict
        return by_member

    @classmethod
    def from_file(cls, trace_path: str | Path, *, expected_scenario: str,
                  expected_model: str, successful_only: bool = False,
                  strict: Optional[bool] = None) -> "TraceReplay":
        """解析 `.trace.jsonl` 文件并构建束键索引；场景不匹配或文件缺失时立即报错。"""
        path = Path(trace_path)
        if not path.is_file():
            raise FileNotFoundError(f"trace 重放文件不存在：{path}")

        entries = {}
        first_items = {}
        trace_scenario = ""
        batches = 0
        seen_batches: set[tuple[str, tuple[tuple[int, tuple[tuple[Any, ...], ...]], ...]]] = set()

        with path.open("r", encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, 1):
                line = raw_line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("input_protocol") != INPUT_PROTOCOL:
                    raise ValueError(f"判定轨迹协议不兼容：{path}:{line_no}")
                if rec.get("model") != expected_model:
                    raise ValueError(f"判定轨迹模型不匹配：{path}:{line_no}")
                rec_scenario = str(rec.get("scenario") or "")
                if rec_scenario:
                    if not trace_scenario:
                        trace_scenario = rec_scenario
                    elif rec_scenario != trace_scenario:
                        raise ValueError(f"trace 文件第 {line_no} 行场景名不一致：{rec_scenario} != {trace_scenario}")
                if rec_scenario != expected_scenario:
                    raise ValueError(f"trace 场景不匹配：{rec_scenario} != {expected_scenario}")

                if rec.get("kind") == "detail":
                    continue

                items = rec.get("items") or []
                fingerprint = rec.get("request_sha256")
                if not isinstance(fingerprint, str) or len(fingerprint) != 64:
                    raise ValueError(f"判定轨迹缺少请求指纹：{path}:{line_no}")
                result = rec.get("result") or {}
                ok = bool(result.get("ok", True))
                include_result = ok or not successful_only
                batch_groups = tuple(
                    bundle_key(int(item["level"]), tuple(tuple(member) for member in item.get("members") or ()))
                    for item in items
                )
                batch_sig = (fingerprint, batch_groups)
                if include_result and (not successful_only or batch_sig not in seen_batches):
                    batches += 1
                    seen_batches.add(batch_sig)
                error = str(result.get("error") or "")
                verdicts = _extract_batch_verdicts(result) if ok else {}

                for item, group in zip(items, batch_groups):
                    bid = str(item.get("id") or "")
                    level = int(item["level"])
                    members = tuple(tuple(member) for member in item.get("members") or ())
                    key = (fingerprint, group)
                    if level == 0:
                        if not bid.startswith("B") or not bid[1:].isdigit():
                            raise ValueError(f"首层束编号无效或重复：{path}:{line_no} {bid}")
                        existing = first_items.get(bid)
                        if existing is not None:
                            if not successful_only or existing != (group, members):
                                raise ValueError(f"首层束编号无效或重复：{path}:{line_no} {bid}")
                        else:
                            first_items[bid] = (group, members)
                    if not include_result:
                        continue
                    row = verdicts.get(bid)
                    entries[key] = _RecordedBundle(
                        ok=ok,
                        row=(dict(row) if isinstance(row, dict) else None),
                        error=error,
                    )

        if not entries:
            raise ValueError(f"trace 文件中未包含任何束级判定记录：{path}")
        first_bundles = {}
        member_positions = {}
        for bid in sorted(first_items, key=lambda bid: int(bid[1:])):
            group, members = first_items[bid]
            if group in first_bundles or not members:
                raise ValueError(f"首层束为空或重复：{path} {bid}")
            first_bundles[group] = len(first_bundles)
            for member in members:
                if member in member_positions:
                    raise ValueError(f"首层束成员重复：{path} {bid}")
                member_positions[member] = len(member_positions)
        use_strict = issubclass(cls, TraceResume) if strict is None else bool(strict)
        return cls(path, entries, first_bundles=first_bundles, member_positions=member_positions,
                   scenario=trace_scenario, batches=batches, strict=use_strict)

    def order_members(self, triples: set[tuple]) -> list[tuple]:
        """恢复束内部成员顺序；放宽模式下容许规则变动带来的成员增删。"""
        if triples != self._member_positions.keys():
            if self.strict:
                raise RuntimeError("重放首层候选集合与轨迹不一致")
            self.extra_members = len(triples - self._member_positions.keys())
            self.unmatched_members = len(self._member_positions.keys() - triples)
            return sorted(
                triples,
                key=lambda t: (0, self._member_positions[t]) if t in self._member_positions else (1, t),
            )
        return sorted(triples, key=self._member_positions.__getitem__)

    def order_first_bundles(self, bundles: dict) -> list:
        """首层编号表示原始调度顺序；放宽模式下对新增或成员变化的束按确定性顺序追加。"""
        groups = {bundle_key(0, members): key for key, members in bundles.items()}
        if groups.keys() != self._first_bundles.keys():
            if self.strict:
                raise RuntimeError("重放首层候选分组与轨迹不一致")
            known = [groups[group] for group in self._first_bundles if group in groups]
            known_set = set(known)
            extras = [key for key in sorted(bundles.keys(), key=repr) if key not in known_set]
            return known + extras
        return [groups[group] for group in self._first_bundles]

    def _synthesize_from_members(self, item: dict[str, Any]) -> Optional[dict[str, Any]]:
        members = [tuple(m) for m in (item.get("members") or ())]
        if not members:
            return None
        seen = [self._by_member[m] for m in members if m in self._by_member]
        if not seen:
            return None
        if len(seen) < len(members):
            if len(members) > 1:
                return {"id": item["id"], "verdict": "mixed",
                        "reason": "按成员复用历史判定（含新增边，继续细化）"}
            return None
        uniq = set(seen)
        if uniq == {"all"}:
            return {"id": item["id"], "verdict": "all",
                    "reason": "按成员复用历史判定（全部确认）"}
        if uniq == {"none"}:
            return {"id": item["id"], "verdict": "none",
                    "reason": "按成员复用历史判定（全部排除）"}
        return {"id": item["id"], "verdict": "mixed",
                "reason": "按成员复用历史判定（结论混杂，继续细化）"}

    def judge_batch(self, items: list[dict[str, Any]], fingerprint: str) -> dict[str, Any]:
        """按当前批内每个束的 `(level, members)` 从缓存恢复结论，并将编号重映射为当前 `item['id']`。"""
        verdicts: dict[str, dict[str, Any]] = {}
        batch_relaxed = False
        relaxed_here = 0
        unmatched_here = 0
        for item in items:
            group = bundle_key(int(item["level"]), item.get("members") or ())
            cached = self._entries.get((fingerprint, group))
            if cached is None:
                if self.strict:
                    raise RuntimeError(
                        f"trace 重放未命中束：level={item['level']}, size={item.get('size')}, "
                        f"sample={list(item.get('members') or ())[:2]}"
                    )
                cached = self._by_group.get(group)
                if cached is not None:
                    batch_relaxed = True
                    relaxed_here += 1
                else:
                    synth = self._synthesize_from_members(item)
                    batch_relaxed = True
                    if synth is not None:
                        relaxed_here += 1
                        verdicts[item["id"]] = synth
                    else:
                        unmatched_here += 1
                    continue
            if not cached.ok:
                with self._lock:
                    self.replayed_batches += 1
                    if batch_relaxed:
                        self.relaxed_batches += 1
                        self.relaxed_items += relaxed_here
                    else:
                        self.exact_batches += 1
                return {"ok": False, "error": cached.error or "trace recorded failure", "calls": 1, "_replayed": True}
            if cached.row is not None:
                row = dict(cached.row)
                row["id"] = item["id"]
                verdicts[item["id"]] = row

        with self._lock:
            self.replayed_batches += 1
            self.replayed_items += len(items)
            if batch_relaxed:
                self.relaxed_batches += 1
                self.relaxed_items += relaxed_here
                self.unmatched_items += unmatched_here
            else:
                self.exact_batches += 1
        return {
            "ok": True,
            "verdicts": verdicts,
            "invalid": 0,
            "calls": 1,
            "_replayed": True,
            "_replay_relaxed": batch_relaxed,
        }


class TraceResume(TraceReplay):
    """Continue an interrupted run, retaining only successful exact-request results."""

    live_model: Any

    @cached_property
    def _recorded_groups(self) -> set[tuple]:
        return {group for _, group in self._entries}

    def has_batch(self, items: list[dict[str, Any]], fingerprint: str) -> bool:
        groups = {bundle_key(int(item["level"]), item.get("members") or ()) for item in items}
        if all((fingerprint, group) in self._entries for group in groups):
            return True
        if groups & self._recorded_groups:
            raise RuntimeError("续跑批次包含已判定的束，但请求指纹不一致，停止以避免重复调用")
        return False
