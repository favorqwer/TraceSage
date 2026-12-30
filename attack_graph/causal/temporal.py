"""双向因果连通分量时序剪枝、同进程前后事件保护与同连接接入保护（纯内存零数据库查询）。"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from time import perf_counter
from typing import Any, Iterable

from models import REL_NORM, edge_key, network_state, labels_of, normalize_rel, owner_is_source
from os_ontology import (
    AUTH_OR_CONFIG,
    BG_PKG_DAEMON_TOKENS,
    PERSISTENCE_PREFIXES,
    PKG_MANAGER_PATH_TOKENS,
    SHELL_EXEC_PATHS,
    STATELESS_HUBS,
    is_infra_daemon,
    normalize_mount_view_path,
)


def protect(confirmed: Iterable[dict], dropped: list[dict],
            members: dict[tuple[int, str], list[dict]], cutoff: int) -> tuple[list[dict], list[dict]]:
    """返回应恢复的候选及仍可删除的候选，按原始事件记录保留依据。"""
    def _matching(edge: dict[str, Any]) -> Iterable[dict[str, Any]]:
        edge_sc = str(edge.get("syscall") or "")
        return (event for eid in edge.get("event_ids", ()) for rel in edge.get("rels", ())
                for event in members.get((eid, REL_NORM.get(rel)), ())
                if not edge_sc or not event.get("syscall") or event.get("syscall") == edge_sc)

    inputs, outputs, launches = defaultdict(list), defaultdict(list), defaultdict(list)
    for edge in confirmed:
        for event in _matching(edge):
            start, end = event["start"], event["finish"]
            if start is None or end is None or start > cutoff:
                continue
            rel, action, result = REL_NORM[event["rel"]], event["action"], event["result"]
            # 成功收发可证明进程输入输出。未知对端已按事件隔离，不用于跨进程关联。
            if rel == "p2p" and action in ("clone", "exec") and result is not None and result >= 0:
                inputs[event["dst"]].append((start, event["eid"]))
                launches[event["dst"]].append((start, event["eid"]))
            elif rel == "n2p" and action == "recv" and result is not None and result > 0:
                inputs[event["dst"]].append((start, event["eid"]))
            elif rel == "p2p" and action == "exit":
                outputs[event["src"]].append((end, event["eid"]))
            elif rel in ("p2f", "p2n") and action in ("write", "send") and result is not None and result > 0:
                outputs[event["src"]].append((end, event["eid"]))
    for index in (inputs, outputs, launches):
        for entries in index.values():
            entries.sort()

    kept, removed = [], []
    for edge in dropped:
        evidence = {}
        for event in _matching(edge):
            start, end = event["start"], event["finish"]
            if start is None or end is None or end > cutoff:
                continue
            rel, action = REL_NORM[event["rel"]], event["action"]
            if (rel == "f2p" and action == "read" and event["src_kind"] == "pipe"
                    and event["result"] is not None and event["result"] > 0):
                ingress, egress = inputs[event["dst"]], outputs[event["dst"]]
                a = bisect_right(ingress, (start, float("inf"))) - 1
                b = bisect_left(egress, (end, -1))
                if a >= 0 and b < len(egress):
                    evidence[event["eid"]] = ["pipe_input_between_confirmed_actions", ingress[a][1], egress[b][1]]
            elif rel == "p2p" and action == "exit":
                execution = launches[event["src"]]
                ingress, egress = inputs[event["dst"]], outputs[event["dst"]]
                a = bisect_right(execution, (start, float("inf"))) - 1
                b = bisect_right(ingress, (start, float("inf"))) - 1
                c = bisect_left(egress, (end, -1))
                if min(a, b) >= 0 and c < len(egress):
                    evidence[event["eid"]] = ["exit_between_confirmed_parent_actions", execution[a][1],
                                              ingress[b][1], egress[c][1]]
        if evidence:
            kept.append({**edge, "origin": "kept", "reason": "同一进程实例的前后确认事件支持保留",
                         "process_guard_evidence": evidence})
        else:
            removed.append(edge)
    return kept, removed


_ACCOUNT_MUT_SYSCALLS = frozenset({"write", "open", "openat", "rename", "creat", "chmod", "chown", "mkdir", "symlink"})
_MUTATING_FILE_SYSCALLS = frozenset({
    "write", "creat", "create", "truncate", "rename", "unlink", "chmod", "chown", "symlink", "mkdir",
    "open", "openat", "openat2",
})
_SYSTEM_RUNTIME_READ_PREFIXES = (
    "/etc/", "/usr/lib/", "/lib/", "/usr/share/", "/proc/", "/sys/", "/var/log/", "/var/cache/", "/run/",
)


def reachable(events: list[dict], alerts: set[str], *, blocked_nodes: set[str] | None = None) -> set[str]:
    """从告警原始事件出发沿时序单调反向遍历，返回不穿越阻塞节点的可达事件编号集合。"""
    by_id = {event["id"]: event for event in events}
    if not alerts or not alerts <= by_id.keys():
        raise RuntimeError("时序剪枝无法回查全部告警原始关系")
    if any(not event["src_host"] or event["src_host"] != event["dst_host"] for event in events):
        raise RuntimeError("时序剪枝需要主机标识完整且两端同属一台主机")

    incoming = defaultdict(list)
    for event in events:
        incoming[event["dst"]].append(event)
    for candidates in incoming.values():
        candidates.sort(key=lambda event: float("-inf") if event["start"] is None else event["start"])

    visited = set(alerts)
    pending = deque(by_id[key] for key in sorted(alerts))
    cursors: dict[str, int] = {}
    blocked = blocked_nodes or set()
    while pending:
        current = pending.popleft()
        node = current["src"]
        if node in blocked:
            continue
        end = current["finish"] if current["finish"] is not None else float("inf")
        candidates = incoming.get(node, ())
        cursor = cursors.get(node, 0)
        # 入边按开始时间排序，同一实体只检查上次尚未覆盖的区间。
        while cursor < len(candidates):
            previous = candidates[cursor]
            if previous["start"] is not None and previous["start"] > end:
                break
            if previous["id"] not in visited:
                visited.add(previous["id"])
                pending.append(previous)
            cursor += 1
        cursors[node] = cursor
    return visited


def _load_events_from_memory(
    deps: Any, id_set: set[int]
) -> tuple[list[dict], set[str]] | None:
    """优先直接复用因果图抽取阶段保留在内存里的轻量 Event 列表或原始事件字典（零数据库查询）。"""
    poi_rows = getattr(deps.record, "poi_rows", None) or []
    if not poi_rows:
        return None
    closure_events = getattr(deps.record, "closure_events", None)
    raw_events = getattr(deps.record, "raw_events", None)
    if not closure_events and not raw_events:
        return None

    events: list[dict] = []
    event_ids_seen: set[str] = set()
    if closure_events:
        for ev in closure_events:
            eid = ev.event_id
            if eid not in id_set:
                continue
            src_host = ev.src_host
            dst_host = ev.dst_host
            if not src_host or not dst_host:
                return None
            rel_short = normalize_rel(ev.rel)
            src_label, dst_label = labels_of(rel_short)
            rel_full = f"{src_label}To{dst_label}"
            action = ev.action or ""
            ev_id = f"{rel_full}:{eid}:{action}"
            other_label = ev.other_label
            other_key = ev.other_process_id if other_label == "Process" else ev.other
            if owner_is_source(rel_short):
                src_node = f"Process:{ev.pid}"
                dst_node = f"{other_label or dst_label}:{other_key}"
            else:
                src_node = f"{other_label or src_label}:{other_key}"
                dst_node = f"Process:{ev.pid}"
            event_ids_seen.add(ev_id)
            events.append({
                "rel": rel_full,
                "eid": eid,
                "id": ev_id,
                "src": src_node,
                "dst": dst_node,
                "src_host": src_host,
                "dst_host": dst_host,
                "start": ev.start if ev.has_start else None,
                "finish": ev.end if ev.has_end else None,
                "action": action,
                "syscall": ev.syscall or "",
                "result": ev.result,
                "src_kind": ev.src_kind,
            })
    else:
        for ev in raw_events:
            eid = int(ev["event_id"])
            if eid not in id_set:
                continue
            src_host = str(ev.get("src_host") or "")
            dst_host = str(ev.get("dst_host") or "")
            if not src_host or not dst_host:
                return None
            ev_id = str(ev["id"])
            event_ids_seen.add(ev_id)
            events.append({
                "rel": str(ev["rel_full"]),
                "eid": eid,
                "id": ev_id,
                "src": f"{ev['src_kind']}:{ev['src_key']}",
                "dst": f"{ev['dst_kind']}:{ev['dst_key']}",
                "src_host": src_host,
                "dst_host": dst_host,
                "start": ev.get("start_ns"),
                "finish": ev.get("end_ns"),
                "action": str(ev.get("action") or ""),
                "syscall": str(ev.get("syscall") or ""),
                "result": ev.get("result"),
                "src_kind": ev.get("src_file_type"),
            })
    for event in events:
        for side in ("src", "dst"):
            node = event[side]
            if node.startswith("Network:") and network_state(node[8:]) == "unknown":
                event[side] = f"UnresolvedNetwork:{event['id']}:{side}"
    anchors: set[str] = set()
    for row in poi_rows:
        rel_short = normalize_rel(str(row.get("rel") or ""))
        src_label, dst_label = labels_of(rel_short)
        rel_full = f"{src_label}To{dst_label}"
        anchor_id = f"{rel_full}:{int(row['event_id'])}:{str(row.get('action') or '')}"
        if anchor_id not in event_ids_seen:
            return None
        anchors.add(anchor_id)
    print(f"[时序剪枝] 复用因果图抽取阶段内存原始事件 {len(events)} 条（零数据库查询）", flush=True)
    return events, anchors


def _load_events_and_anchors(
    deps: Any, confirmed: Iterable[dict], pending: list[dict]
) -> tuple[list[dict], set[str]]:
    poi_rows = deps.record.poi_rows
    if not poi_rows:
        raise RuntimeError("时序剪枝缺少告警关系标识")
    ids = {int(row["event_id"]) for row in poi_rows}
    ids.update(int(eid) for edges in (confirmed, pending) for edge in edges for eid in edge.get("event_ids", ()))
    memory_loaded = _load_events_from_memory(deps, ids)
    if memory_loaded is not None:
        return memory_loaded
    raise RuntimeError(
        "时序剪枝要求因果图抽取阶段保留的内存原始事件（deps.record.closure_events 或 deps.record.raw_events）齐全；"
        "主线已彻底移除 Neo4j 数据库回退路径"
    )


def _match_edge_events(
    edge: dict,
    members: dict[tuple[int, str], list[dict]],
) -> tuple[list[dict], bool]:
    ids = set(edge.get("event_ids", ()))
    relations = {REL_NORM.get(rel) for rel in edge.get("rels", ())}
    edge_sc = str(edge.get("syscall") or "")
    matched = [
        event for eid in ids for rel in relations for event in members.get((eid, rel), ())
        if not edge_sc or not event.get("syscall") or event.get("syscall") == edge_sc
    ]
    complete = bool(ids) and None not in relations and {event["eid"] for event in matched} == ids
    return matched, complete


def _collect_edge_signals(edges: Iterable[dict]) -> dict[str, set]:
    """从边摘要中抽取基础设施节点、无状态枢纽、包管理器、持久化与变更信号对应的事件 ID。"""
    edge_list = list(edges)
    signals: dict[str, set] = {
        "conf_ids": set(),
        "sup_src_eids": set(),
        "sup_dst_eids": set(),
        "hub_eids": set(),
        "postinst_eids": set(),
        "pkg_eids": set(),
        "bg_pkg_eids": set(),
        "unconf_pkg_file_bridge_eids": set(),
        "persist_eids": set(),
        "ext_net_conf_eids": set(),
        "mut_conf_eids": set(),
        "shell_spawn_conf_eids": set(),
    }
    written_persist_paths: set[str] = {
        str(edge.get("dst") or "")
        for edge in edge_list
        if str(edge.get("syscall") or "") in _ACCOUNT_MUT_SYSCALLS
        and any(str(edge.get("dst") or "").startswith(px) for px in PERSISTENCE_PREFIXES)
    }
    for edge in edge_list:
        s, d = str(edge.get("src") or ""), str(edge.get("dst") or "")
        sysc = str(edge.get("syscall") or "")
        rels_set = set(edge.get("rels") or ())
        is_conf = edge.get("origin") == "confirmed"
        is_postinst = "postinst" in s.lower() or "postinst" in d.lower()
        is_per_write = sysc in _ACCOUNT_MUT_SYSCALLS and any(d.startswith(px) for px in PERSISTENCE_PREFIXES)
        is_per_read = s in written_persist_paths or d in written_persist_paths
        is_acct_write = is_conf and sysc in _ACCOUNT_MUT_SYSCALLS and (d in AUTH_OR_CONFIG or d.startswith("/home/"))
        is_per = is_per_write or is_per_read or is_acct_write
        is_ext_net = (
            is_conf
            and bool(rels_set & {"p2n", "n2p"})
            and network_state(d if "p2n" in rels_set else s) == "external"
        )
        is_mut = is_conf and (
            sysc in ("accept", "accept4", "clone", "fork", "unlink", "rename", "chmod", "mkdir")
            or (sysc == "execve" and s != d and "p2p" in rels_set)
        )
        is_shell_spawn = is_conf and s in SHELL_EXEC_PATHS and sysc == "execve" and "p2p" in rels_set
        is_pkg = any(tok in s for tok in PKG_MANAGER_PATH_TOKENS) and not is_postinst
        is_bg_pkg = any(tok in s for tok in BG_PKG_DAEMON_TOKENS) and not is_postinst
        is_unconf_pkg_bridge = (not is_conf) and is_pkg and bool(rels_set & {"p2f"}) and not is_per
        for eid in edge.get("event_ids", ()):
            if is_conf:
                signals["conf_ids"].add(eid)
            if is_infra_daemon(s):
                signals["sup_src_eids"].add(eid)
            if is_infra_daemon(d):
                signals["sup_dst_eids"].add(eid)
            if s in STATELESS_HUBS:
                signals["hub_eids"].add(("src", eid))
            if d in STATELESS_HUBS:
                signals["hub_eids"].add(("dst", eid))
            if is_postinst:
                signals["postinst_eids"].add(eid)
            if is_pkg:
                signals["pkg_eids"].add(eid)
            if is_bg_pkg:
                signals["bg_pkg_eids"].add(eid)
            if is_unconf_pkg_bridge:
                signals["unconf_pkg_file_bridge_eids"].add(eid)
            if is_per:
                signals["persist_eids"].add(eid)
            if is_ext_net:
                signals["ext_net_conf_eids"].add(eid)
            if is_mut:
                signals["mut_conf_eids"].add(eid)
            if is_shell_spawn:
                signals["shell_spawn_conf_eids"].add(eid)
    return signals


def _classify_special_nodes(
    events: list[dict[str, Any]], signals: dict[str, set]
) -> tuple[set[str], set[str], set[str], set[str], set[str]]:
    """按事件信号划分基础设施节点、无状态枢纽、postinst 脚本与包管理节点集合。"""
    sup_nodes: set[str] = set()
    hub_nodes: set[str] = set()
    postinst_nodes: set[str] = set()
    pkg_nodes: set[str] = set()
    bg_nodes: set[str] = set()
    for ev in events:
        eid, rel = ev["eid"], ev["rel"]
        if eid in signals["sup_src_eids"] and rel in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess"):
            sup_nodes.add(ev["src"])
        if eid in signals["sup_dst_eids"] and rel in ("FileToProcess", "NetworkToProcess", "ProcessToProcess"):
            sup_nodes.add(ev["dst"])
        if ("src", eid) in signals["hub_eids"]:
            hub_nodes.add(ev["src"])
        if ("dst", eid) in signals["hub_eids"]:
            hub_nodes.add(ev["dst"])
        if eid in signals["postinst_eids"]:
            if rel in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess"):
                postinst_nodes.add(ev["src"])
            if rel in ("FileToProcess", "NetworkToProcess", "ProcessToProcess"):
                postinst_nodes.add(ev["dst"])
        if eid in signals["pkg_eids"] and rel in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess"):
            pkg_nodes.add(ev["src"])
        if eid in signals["bg_pkg_eids"] and rel in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess"):
            bg_nodes.add(ev["src"])
    pkg_nodes -= postinst_nodes
    bg_nodes -= postinst_nodes
    return sup_nodes, hub_nodes, postinst_nodes, pkg_nodes, bg_nodes


def _build_event_adjacency(
    events: list[dict[str, Any]], conf_ids: set[int]
) -> tuple[
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
]:
    """构建派生出边、退出子进程与已确认文件读写邻接表。"""
    outgoing_spawn: dict[str, list[dict[str, Any]]] = defaultdict(list)
    exit_children: dict[str, list[dict[str, Any]]] = defaultdict(list)
    file_writers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    file_readers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        rel, act = ev["rel"], ev["action"]
        if rel == "ProcessToProcess" and act in ("exec", "clone", "fork", "vfork"):
            outgoing_spawn[ev["src"]].append(ev)
        elif rel == "ProcessToProcess" and act == "exit" and ev["src"] != ev["dst"]:
            exit_children[ev["dst"]].append(ev)
        elif (
            ev["eid"] in conf_ids
            and rel == "ProcessToFile"
            and act in ("write", "creat", "create", "rename", "symlink")
        ):
            file_writers[ev["src"]].append(ev)
        elif ev["eid"] in conf_ids and rel == "FileToProcess" and act in ("read", "open", "exec"):
            file_readers[ev["src"]].append(ev)
    return outgoing_spawn, exit_children, file_writers, file_readers


def _propagate_compromised_procs(
    seeds: set[str],
    sup_nodes: set[str],
    hub_nodes: set[str],
    outgoing_spawn: dict[str, list[dict[str, Any]]],
    exit_children: dict[str, list[dict[str, Any]]],
    file_writers: dict[str, list[dict[str, Any]]],
    file_readers: dict[str, list[dict[str, Any]]],
) -> set[str]:
    """沿已确认派生树与时序连续写后读（RAW）前向扩展失陷进程分量。"""
    comp_procs = set(seeds)
    fq = deque(comp_procs)
    # 首次遍历到的写入未必最早。时间未知时沿用保守策略，所有读取都已检查。
    earliest_write: dict[str, int | None] = {}
    while fq:
        proc = fq.popleft()
        for ev in outgoing_spawn.get(proc, ()):
            if ev["dst"] not in comp_procs and ev["dst"] not in sup_nodes:
                comp_procs.add(ev["dst"])
                fq.append(ev["dst"])
        for ev in exit_children.get(proc, ()):
            if ev["src"] not in comp_procs and ev["src"] not in sup_nodes:
                comp_procs.add(ev["src"])
                fq.append(ev["src"])
        for ev in file_writers.get(proc, ()):
            target = ev["dst"]
            if target in hub_nodes:
                continue
            start = ev["start"]
            if target in earliest_write:
                previous = earliest_write[target]
                if previous is None or (start is not None and previous <= start):
                    continue
            earliest_write[target] = start
            for rev in file_readers.get(target, ()):
                if start is None or rev["finish"] is None or start <= rev["finish"]:
                    if rev["dst"] not in comp_procs and rev["dst"] not in sup_nodes:
                        comp_procs.add(rev["dst"])
                        fq.append(rev["dst"])
    return comp_procs


def _service_instance_procs(
    events: list[dict],
    comp_procs: set[str],
    sup_nodes: set[str],
    hub_nodes: set[str],
    bg_nodes: set[str],
) -> set[str]:
    """同主机同监听端点的服务实例组：组内任一进程进入失陷分量时整组纳入（仅用于待复核网络边）。"""
    groups: dict[tuple[str, str], set[str]] = defaultdict(set)
    for ev in events:
        if ev["rel"] != "NetworkToProcess":
            continue
        if ev.get("action") != "accept" and ev.get("syscall") not in ("accept", "accept4"):
            continue
        net = str(ev["src"])
        if not net.startswith("Network:"):
            continue
        _, sep, local = net[len("Network:"):].partition("->")
        if not sep or not local:
            continue
        groups[(ev["src_host"], local)].add(ev["dst"])
    if not comp_procs:
        return set()
    blocked = sup_nodes | hub_nodes | bg_nodes
    out: set[str] = set()
    changed = True
    while changed:
        changed = False
        for procs in groups.values():
            if procs & (comp_procs | out):
                add = procs - out - blocked
                if add:
                    out |= add
                    changed = True
    return out


def _compute_causal_component(
    events: list[dict], anchors: set[str], signals: dict[str, set]
) -> tuple[set[str], set[str], set[str], set[str], set[str], set[str]]:
    """计算阻塞枢纽后的反向可达集与双向因果失陷进程分量。"""
    sup_nodes, hub_nodes, postinst_nodes, pkg_nodes, bg_nodes = _classify_special_nodes(events, signals)
    conf_ids = signals["conf_ids"]
    outgoing_spawn, exit_children, file_writers, file_readers = _build_event_adjacency(events, conf_ids)

    pkg_queue = deque(pkg_nodes)
    while pkg_queue:
        pn = pkg_queue.popleft()
        for ev in outgoing_spawn.get(pn, ()):
            dst = ev["dst"]
            if dst not in pkg_nodes and dst not in postinst_nodes and ev["eid"] not in signals["persist_eids"]:
                pkg_nodes.add(dst)
                pkg_queue.append(dst)
        for ev in exit_children.get(pn, ()):
            src = ev["src"]
            if src not in pkg_nodes and src not in postinst_nodes and ev["eid"] not in signals["persist_eids"]:
                pkg_nodes.add(src)
                pkg_queue.append(src)

    bfs_events = [ev for ev in events if ev["eid"] not in signals["unconf_pkg_file_bridge_eids"]]
    visited = reachable(bfs_events, anchors, blocked_nodes=sup_nodes | hub_nodes | bg_nodes)
    by_id = {ev["id"]: ev for ev in events}

    mut_procs: set[str] = set()
    for ev in events:
        if ev["eid"] in signals["mut_conf_eids"]:
            pnode = ev["src"] if ev["rel"] in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess") else ev["dst"]
            mut_procs.add(pnode)
            if ev["rel"] == "ProcessToProcess":
                mut_procs.add(ev["dst"])

    seed_procs: set[str] = set()
    for vid in visited:
        ev = by_id[vid]
        if ev["rel"] in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess") and ev["src"] not in sup_nodes:
            seed_procs.add(ev["src"])
        if ev["rel"] in ("FileToProcess", "NetworkToProcess", "ProcessToProcess") and ev["dst"] not in sup_nodes:
            seed_procs.add(ev["dst"])
    for ev in events:
        if ev["eid"] in signals["persist_eids"]:
            if ev["rel"] in ("ProcessToFile", "ProcessToProcess") and ev["src"] not in sup_nodes:
                seed_procs.add(ev["src"])
            if ev["rel"] == "ProcessToProcess" and ev["dst"] not in sup_nodes:
                seed_procs.add(ev["dst"])
        if ev["eid"] in signals["ext_net_conf_eids"]:
            pnode = ev["src"] if ev["rel"] == "ProcessToNetwork" else ev["dst"]
            if pnode not in sup_nodes and pnode not in pkg_nodes and pnode in mut_procs:
                seed_procs.add(pnode)
        if ev["eid"] in signals["shell_spawn_conf_eids"] and ev["rel"] == "ProcessToProcess":
            if ev["src"] not in sup_nodes and ev["src"] not in pkg_nodes:
                seed_procs.add(ev["src"])

    comp_procs = _propagate_compromised_procs(
        seed_procs, sup_nodes, hub_nodes, outgoing_spawn, exit_children, file_writers, file_readers
    )
    service_procs = _service_instance_procs(events, comp_procs, sup_nodes, hub_nodes, bg_nodes)
    if service_procs:
        print(f"[时序剪枝] 服务实例组扩展 {len(service_procs)} 个进程（同主机同监听端点）", flush=True)

    keep_ev = set(visited)
    comp_pipes: set[str] = set()
    for ev in events:
        if ev["eid"] in conf_ids and (
            (ev["rel"] in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess") and ev["src"] in comp_procs)
            or (ev["rel"] in ("FileToProcess", "NetworkToProcess", "ProcessToProcess") and ev["dst"] in comp_procs)
        ):
            keep_ev.add(ev["id"])
            if ev["rel"] == "ProcessToFile" and ev["src"] in comp_procs:
                comp_pipes.add(ev["dst"])
    return visited, comp_procs, pkg_nodes, keep_ev, comp_pipes, service_procs


def _is_unexcluded_causal(
    edge: dict,
    ev: dict,
    visited: set[str],
    comp_procs: set[str],
    pkg_nodes: set[str],
    comp_pipes: set[str],
    service_procs: set[str] | None = None,
) -> bool:
    if ev["start"] is None or ev["finish"] is None:
        return True
    pnode = ev["src"] if ev["rel"] in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess") else ev["dst"]
    other = ev["dst"] if ev["rel"] in ("ProcessToFile", "ProcessToNetwork", "ProcessToProcess") else ev["src"]
    if ev["id"] in visited:
        return (pnode in comp_procs) or (ev["dst"] in comp_procs) or (other in comp_pipes)
    sysc = str(edge.get("syscall") or "")
    if (
        ev["rel"] == "ProcessToProcess"
        and ev["dst"] in comp_procs
        and (
            ev.get("action") in ("exec", "clone", "fork", "vfork")
            or sysc in ("execve", "execveat", "clone", "fork", "vfork")
        )
    ):
        return True
    if pnode in comp_procs and pnode not in pkg_nodes:
        if ev["rel"] == "ProcessToProcess" and (
            ev.get("action") in ("exec", "clone", "fork", "vfork")
            or sysc in ("execve", "execveat", "clone", "fork", "vfork")
        ):
            return True
        if ev["rel"] in ("ProcessToNetwork", "NetworkToProcess"):
            return True
        if ev["rel"] in ("ProcessToFile", "FileToProcess"):
            src_s, dst_s = str(edge.get("src", "")), str(edge.get("dst", ""))
            if ev["rel"] == "ProcessToFile" and sysc in _MUTATING_FILE_SYSCALLS:
                return True
            if src_s in AUTH_OR_CONFIG or dst_s in AUTH_OR_CONFIG:
                return True
            file_path = normalize_mount_view_path(src_s if ev["rel"] == "FileToProcess" else dst_s)
            return not file_path.startswith(_SYSTEM_RUNTIME_READ_PREFIXES)
    if (
        service_procs
        and pnode in service_procs
        and pnode not in pkg_nodes
        and ev["rel"] in ("ProcessToNetwork", "NetworkToProcess")
    ):
        return True
    return False


def _restore_session_accepts(
    confirmed: Iterable[dict],
    kept_pending: list[dict],
    removed: list[dict],
) -> tuple[list[dict], list[dict]]:
    """同连接已有保留收发边时，保留其待复核 accept 边（接入是该连接全部收发的前置事件）。"""
    active_endpoints = {
        str(side)
        for edge in list(confirmed) + kept_pending
        for side in (edge.get("src"), edge.get("dst"))
        if "->" in str(side or "")
    }
    restored, remaining = [], []
    for edge in removed:
        endpoint = next(
            (str(side) for side in (edge.get("src"), edge.get("dst")) if "->" in str(side or "")),
            "",
        )
        if str(edge.get("syscall") or "") in ("accept", "accept4") and endpoint in active_endpoints:
            kept = {
                **edge,
                "origin": "kept",
                "reason": "时序剪枝：同一连接已有保留的收发边，保留接入事件",
            }
            kept.pop("prune_stage", None)
            kept.pop("previous_reason", None)
            restored.append(kept)
        else:
            remaining.append(edge)
    return restored, remaining


def run_bidirectional(
    deps: Any,
    confirmed_map: dict[tuple[Any, Any, Any], dict[str, Any]],
    pending: list[dict],
) -> tuple[dict[tuple[Any, Any, Any], dict[str, Any]], list[dict], list[dict], dict[str, Any]]:
    """联合对已确认集与待复核集执行双向因果连通分量与时序保护剪枝。"""
    started = perf_counter()
    all_edges = list(confirmed_map.values()) + list(pending)
    events, anchors = _load_events_and_anchors(deps, confirmed_map.values(), pending)
    signals = _collect_edge_signals(all_edges)
    visited, comp_procs, pkg_nodes, keep_ev, comp_pipes, service_procs = _compute_causal_component(
        events, anchors, signals
    )

    members = defaultdict(list)
    for event in events:
        members[event["eid"], REL_NORM[event["rel"]]].append(event)

    kept_conf_map: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
    rem_conf: list[dict] = []
    kept_unex: list[dict] = []
    rem_unex: list[dict] = []
    incomplete = 0

    for key, edge in confirmed_map.items():
        if edge.get("class") == "anchor":
            kept_conf_map[key] = edge
            continue
        matched, complete = _match_edge_events(edge, members)
        if not complete or any(
            ev["id"] in keep_ev or ev["eid"] in signals["persist_eids"] or ev["start"] is None or ev["finish"] is None
            for ev in matched
        ):
            kept_conf_map[key] = edge
            incomplete += not complete
        else:
            rem_conf.append({
                **edge,
                "origin": "excluded",
                "prune_stage": "s6_5_temporal",
                "previous_reason": edge.get("reason") or edge.get("verdict_reason"),
                "reason": "因果连通剪枝：已确认边缘孤立组件，既不在告警可达链上也无持久化或受损派生关联",
            })

    for edge in pending:
        matched, complete = _match_edge_events(edge, members)
        if not complete or any(
            ev["eid"] in signals["persist_eids"]
            or _is_unexcluded_causal(edge, ev, visited, comp_procs, pkg_nodes, comp_pipes, service_procs)
            for ev in matched
        ):
            kept_unex.append(edge)
            incomplete += not complete
        else:
            rem_unex.append({
                **edge,
                "origin": "excluded",
                "prune_stage": "s6_5_temporal",
                "previous_reason": edge.get("reason") or edge.get("verdict_reason"),
                "reason": "时序剪枝：全部已核查原始事件均未落在双向因果可达分量内",
            })

    protected_conf: list[dict] = []
    protected_unex: list[dict] = []
    if rem_conf or rem_unex:
        finishes = [event["finish"] for event in events if event["id"] in anchors]
        if any(finish is None for finish in finishes):
            raise RuntimeError("进程保护缺少告警结束时间")
        max_finish = max(finishes)
        kept_conf_seed = list(kept_conf_map.values())
        if rem_conf:
            protected_conf, rem_conf = protect(kept_conf_seed, rem_conf, members, max_finish)
            for edge in protected_conf:
                restored = {**edge, "origin": "confirmed"}
                restored.pop("prune_stage", None)
                kept_conf_map[edge_key(edge)] = restored
        if rem_unex:
            protected_unex, rem_unex = protect(list(kept_conf_map.values()), rem_unex, members, max_finish)
            for edge in protected_unex:
                restored = dict(edge)
                restored.pop("prune_stage", None)
                kept_unex.append(restored)

    restored_accepts, rem_unex = _restore_session_accepts(
        kept_conf_map.values(), kept_unex, rem_unex
    )
    kept_unex.extend(restored_accepts)

    removed = rem_conf + rem_unex
    protected_total = len(protected_conf) + len(protected_unex)
    stats = {
        "seconds": round(perf_counter() - started, 3),
        "removed_edges": len(removed),
        "removed_confirmed_edges": len(rem_conf),
        "removed_pending_edges": len(rem_unex),
        "protected_edges": protected_total,
        "restored_session_accepts": len(restored_accepts),
        "matched_events": len(events),
        "reachable_events": len(visited),
        "alert_events": len(anchors),
        "kept_incomplete_edges": incomplete,
        "service_group_procs": len(service_procs),
    }
    print(
        f"[时序剪枝] 移除 {len(rem_conf)} 条孤立已确认边与 {len(rem_unex)} 条待复核边，"
        f"保护 {protected_total} 条，耗时 {stats['seconds']:.1f} 秒",
        flush=True,
    )
    return kept_conf_map, kept_unex, removed, stats
