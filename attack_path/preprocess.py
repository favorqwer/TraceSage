"""优化版第一阶段前置处理：修复文件删除/截断边界传递、chroot 继承、IPv6 回环与无状态查询枢纽。"""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
import importlib
import posixpath
from typing import Any, Callable, Optional

from attack_path._bridge import ensure_attack_graph_on_path
from attack_path.loader import EntityAttr, RawEvent, ScenarioEvents

_READ_ACTIONS = frozenset({"read", "recv"})
_TERMINATION_ACTIONS = frozenset({"exit", "wait"})
_NON_PRODUCER_FILE_ACTIONS = frozenset({"unlink", "chroot", "umount"})
_FILE_RESET_ACTIONS = frozenset({"unlink", "truncate"})
_RECREATE_FILE_ACTIONS = frozenset({"create", "write", "mmap_write", "rename", "link"})
_SPECIAL_FILE_PREFIXES = ("pipe:", "unix:", "memfd:", "socket:")
_STATELESS_HUB_PREFIXES: tuple[str, ...] = ()
_EXTRA_STATELESS_HUBS: frozenset[str] = frozenset()
_NONBLOCK_CONNECT_INPROGRESS = -115


def _load_attack_graph_helpers() -> tuple[frozenset[str], Callable[[Any], bool], Callable[[Any], tuple[str, str]]]:
    ensure_attack_graph_on_path()
    tp = importlib.import_module("core.stages.temporal_pruning")
    net = importlib.import_module("domain.network")
    stateless_hubs = frozenset(getattr(tp, "_STATELESS_HUBS", ()))
    is_dns = getattr(net, "is_loopback_dns_resolver")
    parse_ep = getattr(net, "parse_endpoint")
    return stateless_hubs, is_dns, parse_ep


STATELESS_HUBS, is_loopback_dns_resolver, parse_endpoint = _load_attack_graph_helpers()


@dataclass(frozen=True)
class PreprocessConfig:
    """第一阶段清洗与反向裁剪配置项。"""

    drop_failed_calls: bool = True
    drop_zero_byte_reads: bool = True
    drop_termination_actions: bool = True
    keep_tainted_child_exit: bool = True
    drop_missing_timestamps: bool = True
    normalize_file_paths: bool = True
    resolve_chroot_aliases: bool = True
    split_external_network: bool = True
    block_stateless_hubs: bool = True
    truncate_recreated_unlinked_files: bool = True
    prune_backward_from_poi: bool = True


@dataclass(frozen=True)
class PreprocessStats:
    """清洗与反向裁剪全流程可审计统计项。"""

    input_events: int
    cleaned_events: int
    pruned_events: int
    poi_events_count: int
    dropped_failed: int = 0
    dropped_zero_read: int = 0
    dropped_termination: int = 0
    dropped_missing_ts: int = 0
    normalized_file_refs: int = 0
    chroot_aliases_resolved: int = 0
    external_net_in_events: int = 0
    external_net_out_events: int = 0
    loopback_net_events: int = 0
    stateless_hub_blocked_entities: int = 0
    unlink_truncations: int = 0
    file_reset_markers_kept: int = 0
    dropped_unreachable_from_poi: int = 0
    input_confirmed_events: int = 0
    pruned_confirmed_events: int = 0
    input_unexcluded_events: int = 0
    pruned_unexcluded_events: int = 0

    @property
    def overall_reduction_ratio(self) -> float:
        if self.input_events <= 0:
            return 0.0
        return 1.0 - (self.pruned_events / self.input_events)


@dataclass(frozen=True)
class PreprocessedScenario:
    """经过清洗、路径规约、外网拆向与 poi 反向裁剪后的场景事件集。"""

    scenario: str
    database: str
    poi_events: tuple[str, ...]
    cleaned_events: tuple[RawEvent, ...]
    events: tuple[RawEvent, ...]
    entities: dict[str, EntityAttr]
    blocked_hub_entity_ids: frozenset[str]
    stats: PreprocessStats
    file_reset_events: tuple[RawEvent, ...] = field(default_factory=tuple)
    alias_rewrites: tuple[tuple[str, str, str], ...] = field(default_factory=tuple)


def _split_container_path(file_key: str) -> tuple[str, str]:
    if "|" in file_key:
        prefix, _, rest = file_key.partition("|")
        if rest.startswith("/") or rest.startswith(".") or "/" in rest:
            return prefix, rest
    return "", file_key


def _join_container_path(container_prefix: str, path: str) -> str:
    return f"{container_prefix}|{path}" if container_prefix else path


def canonicalize_file_key(file_key: str) -> str:
    if not file_key:
        return file_key
    container_prefix, path = _split_container_path(file_key)
    if path.startswith(_SPECIAL_FILE_PREFIXES):
        return file_key
    if "/" not in path and path not in (".", ".."):
        return file_key
    norm = posixpath.normpath(path)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return _join_container_path(container_prefix, norm)


def _extract_ip(endpoint_part: str) -> str:
    part = endpoint_part.strip()
    if not part:
        return ""
    if part.startswith("["):
        end = part.find("]")
        return part[1:end] if end != -1 else part
    if part.count(":") == 1:
        return part.split(":", 1)[0]
    if part.startswith("::ffff:") and part.count(":") == 4:
        # 形如 ::ffff:127.0.0.1:8080
        last_colon = part.rfind(":")
        return part[:last_colon]
    return part


def is_loopback_network_key(net_key: str) -> bool:
    """判定网络连接端点两端是否均位于本机回环地址（127.0.0.0/8、::1、::ffff:127.0.0.0/8、localhost）。"""
    left, right = parse_endpoint(net_key)
    if not left or not right:
        return False
    ips = (_extract_ip(left).lower(), _extract_ip(right).lower())
    if not all(ips):
        return False
    return all(
        ip == "localhost" or ip == "::1" or ip.startswith("127.") or ip.startswith("::ffff:127.")
        for ip in ips
    )


def _is_stateless_hub_entity(kind: str, key: str) -> bool:
    if kind == "File":
        _, path = _split_container_path(key)
        if path in STATELESS_HUBS or path in _EXTRA_STATELESS_HUBS:
            return True
        return any(path.startswith(pfx) for pfx in _STATELESS_HUB_PREFIXES)
    if kind in ("Network", "NetworkIn", "NetworkOut"):
        return bool(is_loopback_dns_resolver(key))
    return False


def _collect_chroot_roots(events: list[RawEvent]) -> dict[str, list[tuple[int, str]]]:
    """收集每个进程实例的 chroot 记录（支持多次 chroot 拼接与父子进程继承）。"""
    # 按时间排序扫描 chroot 与进程创建（p2p）边
    timeline: list[tuple[int, int, RawEvent]] = []
    for ev in events:
        if ev.start_ns is None:
            continue
        if ev.rel == "p2f" and ev.action == "chroot":
            if ev.result is not None and ev.result < 0:
                continue
            timeline.append((ev.start_ns, ev.event_id, ev))
        elif ev.rel == "p2p":
            timeline.append((ev.start_ns, ev.event_id, ev))

    timeline.sort(key=lambda x: (x[0], x[1]))
    roots: dict[str, list[tuple[int, str]]] = defaultdict(list)
    current_root: dict[str, str] = {}

    for ts, _, ev in timeline:
        if ev.rel == "p2p":
            parent_root = current_root.get(ev.src_key)
            if parent_root and ev.dst_key not in current_root:
                current_root[ev.dst_key] = parent_root
                roots[ev.dst_key].append((ts, parent_root))
        else:
            _, root_path = _split_container_path(ev.dst_key)
            prev_root = current_root.get(ev.src_key)
            if prev_root and not root_path.startswith("/"):
                joined = posixpath.normpath(posixpath.join(prev_root, root_path))
            elif prev_root and root_path.startswith("/") and root_path != "/":
                # 若已在 chroot 内再次 chroot 到绝对路径，在已有根下拼接
                joined = posixpath.normpath(prev_root + root_path)
            else:
                joined = posixpath.normpath(root_path)
            if not joined.startswith("/") or joined == "/":
                continue
            current_root[ev.src_key] = joined
            roots[ev.src_key].append((ts, joined))

    return roots


def _active_chroot_root(proc_roots: list[tuple[int, str]], ts: int) -> Optional[str]:
    active: Optional[str] = None
    for chroot_ts, root in proc_roots:
        if chroot_ts <= ts:
            active = root
        else:
            break
    return active


def _maybe_resolve_chroot_key(
    file_key: str,
    host_id: str,
    chroot_root: str,
    known_host_file_keys: set[tuple[str, str]],
) -> Optional[str]:
    container_prefix, path = _split_container_path(file_key)
    if path.startswith(_SPECIAL_FILE_PREFIXES):
        return None
    if path == chroot_root or path.startswith(chroot_root + "/"):
        return None

    if not path.startswith("/"):
        joined = posixpath.normpath(posixpath.join(chroot_root, path))
        return _join_container_path(container_prefix, joined)

    candidate_path = posixpath.normpath(chroot_root + path)
    candidate_key = _join_container_path(container_prefix, candidate_path)
    if (host_id, candidate_key) in known_host_file_keys:
        return candidate_key
    return None


def _ensure_entity(
    entities: dict[str, EntityAttr],
    kind: str,
    key: str,
    *,
    template: Optional[EntityAttr] = None,
    host_id: str = "",
    file_type: Optional[str] = None,
) -> None:
    eid = f"{kind}:{key}"
    if eid in entities:
        return
    if template is not None:
        entities[eid] = replace(template, entity_id=eid, kind=kind, key=key, content=key)
    else:
        entities[eid] = EntityAttr(
            entity_id=eid,
            kind=kind,
            key=key,
            content=key,
            host_id=host_id,
            file_type=file_type,
        )


def _compute_file_epoch_starts(candidates: list[RawEvent]) -> list[int]:
    """单遍前向计算文件入边每个位置所属的“删除/截断-重建”有效分代起点索引。"""
    epoch_starts: list[int] = [0] * len(candidates)
    cur_epoch_start = 0
    last_unlink_idx = -1
    for i, ev in enumerate(candidates):
        if ev.action == "truncate":
            # truncate 直接清空现有文件内容，之后的操作属于新分代
            cur_epoch_start = i + 1
            last_unlink_idx = -1
        elif ev.action == "unlink":
            last_unlink_idx = i
        elif ev.action in _RECREATE_FILE_ACTIONS and last_unlink_idx >= cur_epoch_start:
            cur_epoch_start = last_unlink_idx + 1
        epoch_starts[i] = cur_epoch_start
    return epoch_starts


def _backward_prune_from_poi(
    events: list[RawEvent],
    poi_ids: set[str],
    blocked_hubs: set[str],
    *,
    truncate_recreated_unlinked: bool,
) -> tuple[list[RawEvent], list[RawEvent], int]:
    """从告警终点 poi 沿实体时间线做单遍线性反向时序可达裁剪，并保留可达文件上的重置边界事件。"""
    by_id = {ev.id: ev for ev in events}
    missing = [pid for pid in sorted(poi_ids) if pid not in by_id]
    if missing:
        raise ValueError(f"反向裁剪前缺失告警终点事件：{missing}")

    incoming: dict[tuple[str, str], list[RawEvent]] = defaultdict(list)
    for ev in events:
        if ev.start_ns is None:
            continue
        if ev.src_entity_id in blocked_hubs or ev.dst_entity_id in blocked_hubs:
            continue
        incoming[ev.dst_entity_id, ev.dst_host].append(ev)

    def time_key(ev: RawEvent) -> tuple[int, int]:
        assert ev.start_ns is not None
        return ev.start_ns, ev.event_id

    file_epoch_starts: dict[tuple[str, str], list[int]] = {}
    for key, ev_list in incoming.items():
        ev_list.sort(key=time_key)
        if truncate_recreated_unlinked and key[0].startswith("File:"):
            file_epoch_starts[key] = _compute_file_epoch_starts(ev_list)

    visited: set[str] = set(poi_ids)
    pending: deque[RawEvent] = deque(by_id[pid] for pid in sorted(poi_ids))
    cursors: dict[tuple[tuple[str, str], int], int] = {}
    truncated_epochs_seen: set[tuple[tuple[str, str], int]] = set()
    unlink_truncations = 0

    while pending:
        current = pending.popleft()
        src_eid = current.src_entity_id
        if src_eid in blocked_hubs or not current.src_host:
            continue
        cur_end = current.end_ns if current.end_ns is not None else current.start_ns
        if cur_end is None:
            continue

        key = (src_eid, current.src_host)
        candidates = incoming.get(key)
        if not candidates:
            continue

        cutoff = current.event_id if current.start_ns == cur_end else float("inf")
        stop = bisect_right(candidates, (cur_end, cutoff), key=time_key)
        if stop == 0:
            continue
        epochs = file_epoch_starts.get(key)
        epoch_start = epochs[stop - 1] if epochs is not None else 0
        cursor_key = (key, epoch_start)
        if epoch_start > 0 and cursor_key not in truncated_epochs_seen:
            truncated_epochs_seen.add(cursor_key)
            unlink_truncations += 1
        start = cursors.get(cursor_key, epoch_start)
        if start >= stop:
            continue
        for index in range(start, stop):
            prev = candidates[index]
            if prev.action not in _NON_PRODUCER_FILE_ACTIONS and prev.id not in visited:
                visited.add(prev.id)
                pending.append(prev)
        cursors[cursor_key] = stop

    kept = [ev for ev in events if ev.id in visited]
    # 收集保留图中涉及的文件实体上的 unlink/truncate 重置边界事件（不作为生产边，仅传递分代边界给 dag.py）
    kept_file_eids: set[str] = set()
    for ev in kept:
        if ev.src_kind == "File":
            kept_file_eids.add(ev.src_entity_id)
        if ev.dst_kind == "File":
            kept_file_eids.add(ev.dst_entity_id)

    reset_events = [
        ev for ev in events
        if ev.id not in visited
        and ev.start_ns is not None
        and ev.dst_kind == "File"
        and ev.dst_entity_id in kept_file_eids
        and ev.action in _FILE_RESET_ACTIONS
        and ev.src_entity_id not in blocked_hubs
        and ev.dst_entity_id not in blocked_hubs
    ]
    return kept, reset_events, unlink_truncations


def preprocess_scenario(
    scenario_events: ScenarioEvents,
    *,
    config: Optional[PreprocessConfig] = None,
) -> PreprocessedScenario:
    cfg = config or PreprocessConfig()
    poi_set = set(scenario_events.poi_events)
    if not poi_set:
        raise ValueError(f"场景 {scenario_events.scenario} 缺少 poi_events 告警终点")

    input_events = list(scenario_events.events)
    input_confirmed = sum(1 for e in input_events if e.report_status == "confirmed")
    input_unexcluded = len(input_events) - input_confirmed

    dropped_failed = 0
    dropped_zero_read = 0
    dropped_termination = 0
    dropped_missing_ts = 0
    tainted_exit_procs: set[str] = set()
    if cfg.keep_tainted_child_exit:
        written_files = {
            e.dst_entity_id
            for e in input_events
            if e.dst_kind == "File" and e.action in {"write", "create", "rename", "chmod", "link"}
        }
        if written_files:
            tainted_exit_procs = {
                e.dst_entity_id
                for e in input_events
                if e.src_kind == "File" and e.action in _READ_ACTIONS and e.src_entity_id in written_files
            }
    filtered: list[RawEvent] = []

    for ev in input_events:
        is_poi = ev.id in poi_set
        if ev.start_ns is None:
            if is_poi:
                raise ValueError(f"场景 {scenario_events.scenario} 的告警终点事件 {ev.id} 缺失 start_ns")
            if cfg.drop_missing_timestamps:
                dropped_missing_ts += 1
                continue
        if not is_poi:
            if cfg.drop_failed_calls and ev.result is not None and ev.result < 0:
                if not (ev.action == "connect" and ev.result == _NONBLOCK_CONNECT_INPROGRESS):
                    dropped_failed += 1
                    continue
            if cfg.drop_zero_byte_reads and ev.action in _READ_ACTIONS and ev.result == 0:
                dropped_zero_read += 1
                continue
            if cfg.drop_termination_actions and ev.action in _TERMINATION_ACTIONS:
                if not (cfg.keep_tainted_child_exit and ev.action == "exit" and ev.src_entity_id in tainted_exit_procs):
                    dropped_termination += 1
                    continue
        filtered.append(ev)

    entities: dict[str, EntityAttr] = dict(scenario_events.entities)

    normalized_file_refs = 0
    if cfg.normalize_file_paths:
        norm_events: list[RawEvent] = []
        for ev in filtered:
            new_src_key = ev.src_key
            new_dst_key = ev.dst_key
            changed = False
            if ev.src_kind == "File":
                cand = canonicalize_file_key(ev.src_key)
                if cand != ev.src_key:
                    old_ent = entities.get(ev.src_entity_id)
                    new_src_key = cand
                    _ensure_entity(entities, "File", cand, template=old_ent, host_id=ev.src_host, file_type=ev.src_file_type)
                    normalized_file_refs += 1
                    changed = True
            if ev.dst_kind == "File":
                cand = canonicalize_file_key(ev.dst_key)
                if cand != ev.dst_key:
                    old_ent = entities.get(ev.dst_entity_id)
                    new_dst_key = cand
                    _ensure_entity(entities, "File", cand, template=old_ent, host_id=ev.dst_host, file_type=ev.dst_file_type)
                    normalized_file_refs += 1
                    changed = True
            norm_events.append(replace(ev, src_key=new_src_key, dst_key=new_dst_key) if changed else ev)
        filtered = norm_events

    chroot_aliases_resolved = 0
    alias_rewrites: list[tuple[str, str, str]] = []
    if cfg.resolve_chroot_aliases:
        chroot_roots = _collect_chroot_roots(filtered)
        if chroot_roots:
            known_host_file_keys: set[tuple[str, str]] = set()
            for ev in filtered:
                if ev.src_kind == "File":
                    known_host_file_keys.add((ev.src_host, ev.src_key))
                if ev.dst_kind == "File":
                    known_host_file_keys.add((ev.dst_host, ev.dst_key))

            resolved_events: list[RawEvent] = []
            for ev in filtered:
                if ev.start_ns is None or ev.action == "chroot":
                    resolved_events.append(ev)
                    continue
                if ev.rel == "p2f" and ev.src_key in chroot_roots:
                    root = _active_chroot_root(chroot_roots[ev.src_key], ev.start_ns)
                    if root:
                        new_key = _maybe_resolve_chroot_key(ev.dst_key, ev.dst_host, root, known_host_file_keys)
                        if new_key and new_key != ev.dst_key:
                            old_ent = entities.get(ev.dst_entity_id)
                            _ensure_entity(entities, "File", new_key, template=old_ent, host_id=ev.dst_host, file_type=ev.dst_file_type)
                            alias_rewrites.append((ev.id, ev.dst_key, new_key))
                            chroot_aliases_resolved += 1
                            resolved_events.append(replace(ev, dst_key=new_key))
                            continue
                elif ev.rel == "f2p" and ev.dst_key in chroot_roots:
                    root = _active_chroot_root(chroot_roots[ev.dst_key], ev.start_ns)
                    if root:
                        new_key = _maybe_resolve_chroot_key(ev.src_key, ev.src_host, root, known_host_file_keys)
                        if new_key and new_key != ev.src_key:
                            old_ent = entities.get(ev.src_entity_id)
                            _ensure_entity(entities, "File", new_key, template=old_ent, host_id=ev.src_host, file_type=ev.src_file_type)
                            alias_rewrites.append((ev.id, ev.src_key, new_key))
                            chroot_aliases_resolved += 1
                            resolved_events.append(replace(ev, src_key=new_key))
                            continue
                resolved_events.append(ev)
            filtered = resolved_events

    external_net_in = 0
    external_net_out = 0
    loopback_net = 0
    if cfg.split_external_network:
        split_events: list[RawEvent] = []
        for ev in filtered:
            if ev.src_kind == "Network":
                if is_loopback_network_key(ev.src_key):
                    loopback_net += 1
                    split_events.append(ev)
                else:
                    old_ent = entities.get(ev.src_entity_id)
                    _ensure_entity(entities, "NetworkIn", ev.src_key, template=old_ent, host_id=ev.src_host)
                    external_net_in += 1
                    split_events.append(replace(ev, src_kind="NetworkIn"))
            elif ev.dst_kind == "Network":
                if is_loopback_network_key(ev.dst_key):
                    loopback_net += 1
                    split_events.append(ev)
                else:
                    old_ent = entities.get(ev.dst_entity_id)
                    _ensure_entity(entities, "NetworkOut", ev.dst_key, template=old_ent, host_id=ev.dst_host)
                    external_net_out += 1
                    split_events.append(replace(ev, dst_kind="NetworkOut"))
            else:
                split_events.append(ev)
        filtered = split_events

    blocked_hubs: set[str] = set()
    if cfg.block_stateless_hubs:
        for ev in filtered:
            if _is_stateless_hub_entity(ev.src_kind, ev.src_key):
                blocked_hubs.add(ev.src_entity_id)
            if _is_stateless_hub_entity(ev.dst_kind, ev.dst_key):
                blocked_hubs.add(ev.dst_entity_id)

    cleaned_events = tuple(filtered)

    unlink_truncations = 0
    file_reset_list: list[RawEvent] = []
    if cfg.prune_backward_from_poi:
        pruned_list, file_reset_list, unlink_truncations = _backward_prune_from_poi(
            filtered,
            poi_set,
            blocked_hubs,
            truncate_recreated_unlinked=cfg.truncate_recreated_unlinked_files,
        )
    else:
        pruned_list = list(filtered)

    used_eids = {ev.src_entity_id for ev in cleaned_events} | {ev.dst_entity_id for ev in cleaned_events}
    pruned_entities = {eid: ent for eid, ent in entities.items() if eid in used_eids}

    pruned_confirmed = sum(1 for e in pruned_list if e.report_status == "confirmed")
    pruned_unexcluded = len(pruned_list) - pruned_confirmed

    stats = PreprocessStats(
        input_events=len(input_events),
        cleaned_events=len(cleaned_events),
        pruned_events=len(pruned_list),
        poi_events_count=len(poi_set),
        dropped_failed=dropped_failed,
        dropped_zero_read=dropped_zero_read,
        dropped_termination=dropped_termination,
        dropped_missing_ts=dropped_missing_ts,
        normalized_file_refs=normalized_file_refs,
        chroot_aliases_resolved=chroot_aliases_resolved,
        external_net_in_events=external_net_in,
        external_net_out_events=external_net_out,
        loopback_net_events=loopback_net,
        stateless_hub_blocked_entities=len(blocked_hubs),
        unlink_truncations=unlink_truncations,
        file_reset_markers_kept=len(file_reset_list),
        dropped_unreachable_from_poi=len(cleaned_events) - len(pruned_list),
        input_confirmed_events=input_confirmed,
        pruned_confirmed_events=pruned_confirmed,
        input_unexcluded_events=input_unexcluded,
        pruned_unexcluded_events=pruned_unexcluded,
    )

    return PreprocessedScenario(
        scenario=scenario_events.scenario,
        database=scenario_events.database,
        poi_events=scenario_events.poi_events,
        cleaned_events=cleaned_events,
        events=tuple(pruned_list),
        entities=pruned_entities,
        blocked_hub_entity_ids=frozenset(blocked_hubs),
        stats=stats,
        file_reset_events=tuple(file_reset_list),
        alias_rewrites=tuple(alias_rewrites),
    )
