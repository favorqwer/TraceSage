"""研究点二路径级标准答案（Path GT）数据结构与 JSON 读写。

独立于研究点一子图标准答案（groundtruth/sysdig/subgraph/*.groundtruth.json），不记录版本号与 state_carry 边，
仅记录操作系统真实审计事件序列与同质批量平行边规则。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any, Optional

SUPPORTED_PATH_GT_VERSION = 1
VALID_PATH_ROLES = frozenset({"primary", "auxiliary"})
VALID_MATCH_MODES = frozenset({"exact", "possible"})
VALID_GRANULARITIES = frozenset({"instance", "program"})


@dataclass(frozen=True)
class PoiSpec:
    """场景最终破坏告警终点定义。"""

    event_id: int
    rel_full: str
    action: str
    src_key: str
    dst_key: str
    why: str = ""
    syscall: str = ""


@dataclass(frozen=True)
class PhysicalBreak:
    """单机系统调用流中的真实物理断链记录（无断链时为空）。"""

    break_id: str
    before_phase: str
    after_phase: str
    cause: str  # cross_container_boundary | missing_upstream_closure | disconnected_session | other
    reachable_segment_start_event_id: Optional[int] = None
    note: str = ""


@dataclass(frozen=True)
class PossibleRule:
    """同质批量平行边匹配规则（问题 12，如批量加密、批量擦除日志）。"""

    rel_full: str
    actions: tuple[str, ...]
    src_key_prefixes: tuple[str, ...] = field(default_factory=tuple)
    src_exepaths: tuple[str, ...] = field(default_factory=tuple)
    dst_key_prefixes: tuple[str, ...] = field(default_factory=tuple)
    dst_key_suffixes: tuple[str, ...] = field(default_factory=tuple)
    start_ns_min: Optional[int] = None
    start_ns_max: Optional[int] = None
    matched_event_ids: tuple[int, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class PathStep:
    """真实攻击路径中的单个有序因果步骤。"""

    step_id: str
    phase: str
    description: str
    match_mode: str  # "exact" | "possible"
    event_ids: tuple[int, ...] = field(default_factory=tuple)
    rel_full: str = ""
    actions: tuple[str, ...] = field(default_factory=tuple)
    src_key: str = ""
    dst_key: str = ""
    possible_rule: Optional[PossibleRule] = None
    entity_granularity: str = "instance"  # "instance" | "program"
    allow_state_carry: bool = True
    is_bridge: bool = False  # True 表示原研究点一子图 GT 未列出但因果衔接必需的桥接系统调用


@dataclass(frozen=True)
class TruePath:
    """场景中的一条真实攻击路径。"""

    path_id: str
    role: str  # "primary" | "auxiliary"
    name: str
    description: str
    reachable_in_phase1_dag: bool
    entry_event_id: int
    entry_category: str
    steps: tuple[PathStep, ...]


@dataclass(frozen=True)
class PathGroundTruth:
    """单个场景的路径级标准答案顶层对象。"""

    format_version: int
    scenario: str
    poi: PoiSpec
    physical_breaks: tuple[PhysicalBreak, ...]
    true_paths: tuple[TruePath, ...]
    reviewed_by_human: bool = False
    notes: str = ""


def _parse_possible_rule(raw: Optional[dict[str, Any]]) -> Optional[PossibleRule]:
    if raw is None:
        return None
    return PossibleRule(
        rel_full=str(raw["rel_full"]),
        actions=tuple(str(x) for x in (raw.get("actions") or ())),
        src_key_prefixes=tuple(str(x) for x in (raw.get("src_key_prefixes") or ())),
        src_exepaths=tuple(str(x) for x in (raw.get("src_exepaths") or ())),
        dst_key_prefixes=tuple(str(x) for x in (raw.get("dst_key_prefixes") or ())),
        dst_key_suffixes=tuple(str(x) for x in (raw.get("dst_key_suffixes") or ())),
        start_ns_min=int(raw["start_ns_min"]) if raw.get("start_ns_min") is not None else None,
        start_ns_max=int(raw["start_ns_max"]) if raw.get("start_ns_max") is not None else None,
        matched_event_ids=tuple(int(x) for x in (raw.get("matched_event_ids") or ())),
    )


def load_path_gt(path: str | Path) -> PathGroundTruth:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    poi_raw = data["poi"]
    poi = PoiSpec(
        event_id=int(poi_raw["event_id"]),
        rel_full=str(poi_raw["rel_full"]),
        action=str(poi_raw["action"]),
        src_key=str(poi_raw["src_key"]),
        dst_key=str(poi_raw["dst_key"]),
        why=str(poi_raw.get("why") or ""),
        syscall=str(poi_raw.get("syscall") or ""),
    )
    breaks = tuple(
        PhysicalBreak(
            break_id=str(b["break_id"]),
            before_phase=str(b["before_phase"]),
            after_phase=str(b["after_phase"]),
            cause=str(b["cause"]),
            reachable_segment_start_event_id=(
                int(b["reachable_segment_start_event_id"])
                if b.get("reachable_segment_start_event_id") is not None
                else None
            ),
            note=str(b.get("note") or ""),
        )
        for b in (data.get("physical_breaks") or ())
    )
    paths: list[TruePath] = []
    for p in data.get("true_paths") or ():
        steps = tuple(
            PathStep(
                step_id=str(s["step_id"]),
                phase=str(s["phase"]),
                description=str(s["description"]),
                match_mode=str(s["match_mode"]),
                event_ids=tuple(int(x) for x in (s.get("event_ids") or ())),
                rel_full=str(s.get("rel_full") or ""),
                actions=tuple(str(x) for x in (s.get("actions") or ())),
                src_key=str(s.get("src_key") or ""),
                dst_key=str(s.get("dst_key") or ""),
                possible_rule=_parse_possible_rule(s.get("possible_rule")),
                entity_granularity=str(s.get("entity_granularity") or "instance"),
                allow_state_carry=bool(s.get("allow_state_carry", True)),
                is_bridge=bool(s.get("is_bridge", False)),
            )
            for s in (p.get("steps") or ())
        )
        paths.append(
            TruePath(
                path_id=str(p["path_id"]),
                role=str(p["role"]),
                name=str(p["name"]),
                description=str(p["description"]),
                reachable_in_phase1_dag=bool(p["reachable_in_phase1_dag"]),
                entry_event_id=int(p["entry_event_id"]),
                entry_category=str(p["entry_category"]),
                steps=steps,
            )
        )
    return PathGroundTruth(
        format_version=int(data["format_version"]),
        scenario=str(data["scenario"]),
        poi=poi,
        physical_breaks=breaks,
        true_paths=tuple(paths),
        reviewed_by_human=bool(data.get("reviewed_by_human", False)),
        notes=str(data.get("notes") or ""),
    )


def save_path_gt(gt: PathGroundTruth, path: str | Path) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(asdict(gt), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
