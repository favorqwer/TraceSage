"""单文件 .tsg 全属性溯源图索引读取器（零 Neo4j、mmap 零拷贝）。

运行期通过 `TSGSource` 直接解包二进制块构造轻量 `Event`，同时提供面向前向种子探测的零拷贝逆序扫描。
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import config_loader as cfg
if str(cfg.REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(cfg.REPO_ROOT))
from parser.tsg_format import (
    EFFECT_NAMES as TSG_EFFECT_NAMES,
    FLAG_EFFECT_MASK as TSG_FLAG_EFFECT_MASK,
    FLAG_EFFECT_SHIFT as TSG_FLAG_EFFECT_SHIFT,
    FLAG_END_OVERFLOW as TSG_FLAG_END_OVERFLOW,
    FLAG_HAS_END as TSG_FLAG_HAS_END,
    FLAG_HAS_RESULT as TSG_FLAG_HAS_RESULT,
    FLAG_HAS_START as TSG_FLAG_HAS_START,
    FLAG_IS_OUT as TSG_FLAG_IS_OUT,
    FLAG_LEGACY_BYTES as TSG_FLAG_LEGACY_BYTES,
    KIND_BY_CODE as TSG_KIND_BY_CODE,
    PRODUCER_REL_CODES,
    REL_BY_CODE as TSG_REL_BY_CODE,
    REL_CODES as TSG_REL_CODES,
    TSGReader,
)
from causal.ruling import event_ruling, object_ruling
from causal.traversal import Event
from models import is_derivation, split_process_key

_SENSITIVE_REL_CODES = PRODUCER_REL_CODES | frozenset((TSG_REL_CODES["p2p"],))


class TSGSource:
    """基于单文件 .tsg 的零拷贝 GraphSource 实现（零数据库连接，热路径直接解包构造 Event）。"""

    def __init__(self, path: str | Path, *, database: str = "") -> None:
        self.path = Path(path)
        self._reader = TSGReader(self.path)
        self.meta = self._reader.meta
        self.database = database or str(self.meta.get("database") or "")
        self.scenario = str(self.meta.get("scenario") or self.path.stem)
        self._process_info: dict[str, dict[str, Any]] = {}
        # 热路径顶点轻量缓存：vid -> (kind, key, content, host_id, file_type)
        self._vfast: dict[int, tuple[str, str, str, str, str | None]] = {}
        self._syscalls = self._reader._syscalls
        self._actions = self._reader._actions
        self._hosts = self._reader._hosts
        self._file_types = self._reader._file_types
        self._time_kind = str(self.meta.get("event_time_kind") or "")
        self.queries = 0
        self.rows = 0
        self.skipped = 0
        self.nondelivery_not_expanded: dict[str, int] = {}

    def _vinfo(self, vid: int) -> tuple[str, str, str, str, str | None]:
        cached = self._vfast.get(vid)
        if cached is not None:
            return cached
        reader = self._reader
        vp = reader.vertex_props(vid)
        _, _, _, _, kc, ftc, hc, _, _ = reader._vdir_entry(vid)
        kind = TSG_KIND_BY_CODE[kc]
        key = str(vp["key"])
        content = str(vp.get("content") or key)
        host_id = self._hosts[hc] if hc < len(self._hosts) else ""
        ft = (self._file_types[ftc] or None) if ftc < len(self._file_types) else None
        val = (kind, key, content, host_id, ft)
        self._vfast[vid] = val
        return val

    def _event_from_rec(self, block_vid: int, rec: tuple) -> Event:
        peer_vid, event_id, start_ns, res_val, dur_ns, extra_off, sid, aid, rel_code, flags = rec
        if flags & TSG_FLAG_IS_OUT:
            src_vid, dst_vid = block_vid, peer_vid
        else:
            src_vid, dst_vid = peer_vid, block_vid
        vfast = self._vfast
        s_info = vfast.get(src_vid)
        if s_info is None:
            s_info = self._vinfo(src_vid)
        d_info = vfast.get(dst_vid)
        if d_info is None:
            d_info = self._vinfo(dst_vid)
        src_kind, src_key, src_content, src_host, src_ft = s_info
        dst_kind, dst_key, dst_content, dst_host, dst_ft = d_info
        rel = TSG_REL_BY_CODE[rel_code]
        if rel_code in PRODUCER_REL_CODES:
            pid = src_key
            owner = src_content
            other_label = dst_kind
            other = dst_key
            other_process_id = ""
        else:
            pid = dst_key
            owner = dst_content
            other_label = src_kind
            if src_kind == "Process":
                other = src_content
                other_process_id = src_key
            else:
                other = src_key
                other_process_id = ""
        has_start = bool(flags & TSG_FLAG_HAS_START)
        has_end = bool(flags & TSG_FLAG_HAS_END)
        has_result = bool(flags & TSG_FLAG_HAS_RESULT)
        bytes_known = has_result or bool(flags & TSG_FLAG_LEGACY_BYTES)
        if has_end:
            if flags & TSG_FLAG_END_OVERFLOW:
                end_val = int(self._reader.read_edge_extras(extra_off)["end_ns"])
            else:
                end_val = start_ns + dur_ns
        else:
            end_val = start_ns if has_start else 0
        if has_result:
            result = res_val
            nbytes = res_val if res_val > 0 else 0
        else:
            result = None
            nbytes = res_val if (flags & TSG_FLAG_LEGACY_BYTES) else 0
        eff_code = (flags & TSG_FLAG_EFFECT_MASK) >> TSG_FLAG_EFFECT_SHIFT
        effect = TSG_EFFECT_NAMES[eff_code] if eff_code < 3 else ""
        syscalls = self._syscalls
        actions = self._actions
        return Event(
            event_id=event_id,
            rel=rel,
            syscall=syscalls[sid] if sid < len(syscalls) else "",
            bytes=nbytes,
            bytes_known=bytes_known,
            time_kind=self._time_kind if has_start else "",
            start=start_ns if has_start else 0,
            end=end_val,
            effect=effect,
            pid=pid,
            owner=owner,
            other=other,
            other_label=other_label,
            other_process_id=other_process_id,
            action=actions[aid] if aid < len(actions) else "",
            result=result,
            has_start=has_start,
            has_end=has_end,
            src_host=src_host,
            dst_host=dst_host,
            src_kind=src_ft,
            dst_kind=dst_ft,
        )

    def find_poi(self, *, kind: str, rel: str, syscall: str, key: str,
                 event_id: int | None = None) -> list[dict[str, Any]]:
        rows = self._reader.find_poi(kind=kind, rel=rel, syscall=syscall, key=key, event_id=event_id)
        for row in rows:
            if is_derivation(row["rel"]):
                # 与展开的进程派生边保持一致：子进程为归属端，父进程为对端。
                parent_key, parent_content = row["process_id"], row["process_content"]
                row.update(process_id=row["other_key"], process_content=row["other"],
                           other=parent_content, other_key=parent_key, other_process_id=parent_key)
        return rows

    def parent_of_process(self, key: str) -> str | None:
        return self._reader.parent_of_process(key)

    def birth_of_process(self, key: str) -> int:
        parsed = split_process_key(key)
        return parsed[3] if parsed else 0

    def last_process_sensitive_start(self, key: str, hi: int) -> int | None:
        """返回该进程在 (-inf, hi] 内最晚一条写/发/派生（p2f/p2n/p2p）记录的 start_ns，无则返回 None。"""
        vid = self._reader.find_vertex_id("Process", key)
        if vid is None:
            return None
        return self._reader.last_rel_start_at_most(vid, hi, _SENSITIVE_REL_CODES, outgoing=False)

    def expand_process(self, items: list[tuple[str, int, int]],
                       seen: Any | None = None) -> list[Event]:
        out: list[Event] = []
        reader = self._reader
        rel_by_code = TSG_REL_BY_CODE
        syscalls = self._syscalls
        n_sc = len(syscalls)
        make_event = self._event_from_rec
        out_append = out.append
        rows_cnt = 0
        skipped_cnt = 0
        for key, lo, hi in items:
            vid = reader.find_vertex_id("Process", key)
            if vid is None:
                continue
            # v2 Process 单块有序存储：一次 C 层 iter_unpack 遍历全部入/出边，零双指针归并、零排序
            for rec in reader.iter_block_raw(vid, lo, hi, outgoing=False):
                rows_cnt += 1
                if seen is not None:
                    sid = rec[6]
                    if (rec[1], rel_by_code[rec[8]], syscalls[sid] if sid < n_sc else "") in seen:
                        skipped_cnt += 1
                        continue
                out_append(make_event(vid, rec))
        self.rows += rows_cnt
        self.skipped += skipped_cnt
        return out

    def expand_object(self, items: list[tuple[str, int, int]], kind: str,
                      seen: Any | None = None) -> list[Event]:
        out: list[Event] = []
        reader = self._reader
        rel_by_code = TSG_REL_BY_CODE
        syscalls = self._syscalls
        n_sc = len(syscalls)
        make_event = self._event_from_rec
        out_append = out.append
        is_point = (self._time_kind == "point")
        mask_bk = TSG_FLAG_HAS_RESULT | TSG_FLAG_LEGACY_BYTES
        rows_cnt = 0
        skipped_cnt = 0
        for key, lo, hi in items:
            vid = reader.find_vertex_id(kind, key)
            if vid is None:
                continue
            if kind == "File":
                ruling = object_ruling(key)
                if "no_expand" in ruling.effects:
                    label = ruling.label or "未命名条目"
                    self.nondelivery_not_expanded[label] = \
                        self.nondelivery_not_expanded.get(label, 0) + 1
                    continue
            # 对象顶点保持读写双块：in 块只含写/发侧（p2f / p2n），零无效读边扫描
            for rec in reader.iter_block_raw(vid, lo, hi, outgoing=False):
                rc = rec[8]
                if rc not in PRODUCER_REL_CODES:
                    continue
                rel = rel_by_code[rc]
                sid = rec[6]
                sc = syscalls[sid] if sid < n_sc else ""
                flags = rec[9]
                res_val = rec[3]
                nbytes = (res_val if res_val > 0 else 0) if (flags & mask_bk) else (None if is_point else 0)
                if "not_delivery" in event_ruling(rel, sc, nbytes).effects:
                    continue
                rows_cnt += 1
                if seen is not None and (rec[1], rel, sc) in seen:
                    skipped_cnt += 1
                    continue
                out_append(make_event(vid, rec))
        self.rows += rows_cnt
        self.skipped += skipped_cnt
        return out

    def reads_after(self, key: str, kind: str, lo: int, hi: int) -> list[Event]:
        """对象顶点的 out 块只含读取/接收侧（f2p / n2p），零无效写边扫描。"""
        out: list[Event] = []
        vid = self._reader.find_vertex_id(kind, key)
        if vid is None:
            return out
        make_event = self._event_from_rec
        for rec in self._reader.iter_block_raw(vid, lo, hi, outgoing=True):
            self.rows += 1
            out.append(make_event(vid, rec))
        return out

    def process_info(self, process_id: str) -> dict[str, Any]:
        cached = self._process_info.get(process_id)
        if cached is not None:
            return cached
        vid = self._reader.find_vertex_id("Process", str(process_id))
        if vid is None:
            info: dict[str, Any] = {}
        else:
            vp = self._reader.vertex_props(vid)
            info = {
                "process_id": process_id,
                "pid": vp.get("pid"),
                "name": vp.get("name"),
                "exepath": vp.get("exepath"),
                "args": vp.get("args"),
            }
        self._process_info[process_id] = info
        return info

    def vertex_attr(self, kind: str, key: str) -> dict[str, Any]:
        vid = self._reader.find_vertex_id(str(kind), str(key))
        if vid is None:
            return {"kind": str(kind), "key": str(key)}
        return dict(self._reader.vertex_props(vid))

    def network_protocols(self) -> dict[str, str]:
        return self._reader.network_protocols()

    def close(self) -> None:
        self._reader.close()

    def stats(self) -> dict[str, Any]:
        return {
            "source": "tsg",
            "queries": 0,
            "rows": self.rows,
            "skipped_already_included": self.skipped,
            "nondelivery_not_expanded": dict(sorted(self.nondelivery_not_expanded.items())),
            "tsg_file": str(self.path),
            "index_edges": self._reader.edge_count,
        }


def open_tsg_source(scenario_or_path: str | Path, *, database: str = "") -> TSGSource:
    """按场景名或显式路径打开单文件 .tsg 索引（完全离线，不连接 Neo4j）。"""
    p = Path(scenario_or_path)
    if p.suffix != ".tsg" and not p.is_file():
        p = cfg.graph_path(str(scenario_or_path))
    return TSGSource(p, database=database)


def open_source(graph: Any, *, scenario: str = "", log: Any = print) -> TSGSource:
    """打开正式单文件 .tsg 索引（主线零 Neo4j，不再支持数据库快照回退）。"""
    if scenario:
        tsg_file = cfg.graph_path(scenario)
        if tsg_file.is_file():
            return TSGSource(tsg_file, database=getattr(graph, "database", ""))
    raise FileNotFoundError(f"未找到场景 {scenario!r} 的 .tsg 单文件索引：{cfg.graph_path(scenario)}")
