"""图候选边多级聚类与束划分算法。

按程序、关系、系统调用和对象用途聚合，再按对象类别和具体边逐级细分。
"""
from __future__ import annotations

import json
import math
import posixpath
import re
from collections import Counter, defaultdict
from typing import Any, Callable, Iterable

from models import CHANNEL_BITS, build_pipe_peers, is_loopback_host, network_state, pipe_peer_class  # noqa: F401
from models import semantic_object_family
from os_ontology import EXEC_SPAWN_SYSCALLS, HIGH_PRIORITY_DIR_PREFIXES, normalize_mount_view_path

LEVEL_NAMES = (
    "第 1 级 程序+关系+系统调用+对象用途",
    "第 2 级 +对象所在目录/主机对/管道对端",
    "第 3 级 单条边（具体对象/实例）",
)

_LOW_PRIORITY_DIR_PREFIXES = (
    "/usr/", "/lib/", "/lib64/", "/proc", "/sys", "/dev",
    "/var/cache", "/var/lib/dpkg", "/var/lib/apt", "/run/systemd",
)
_HIGH_SIGNAL_PATH_MARKERS = (
    "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers",
    "/etc/hosts", "/etc/ld.so.preload", "authorized_keys",
    "/.ssh/", "/etc/cron", "/var/spool/cron", "/etc/systemd/system",
    "/lib/systemd/system", "/etc/init.d/", "/tmp/", "/var/tmp/", "/dev/shm/",
    "/srv/", "/var/www/", "/home/", "/root/", "/opt/",
)
_HIGH_SIGNAL_SYSCALLS = frozenset({
    "execve", "execveat", "write", "writev", "rename", "renameat", "renameat2",
    "chmod", "fchmod", "fchmodat", "chown", "unlink", "unlinkat",
    "connect", "sendto", "sendmsg",
})


def _path_has_prefix(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _dir_priority(d_cls: str) -> int:
    """目录/对象类别抽样优先级：0=外网主机对/跨程序管道/用户业务/临时/持久化目录，1=一般目录，2=系统静态/自管道/回环。"""
    s = str(d_cls or "")
    low = s.lower()
    if s.startswith("主机对 "):
        return 2 if is_loopback_host(s) else 0
    if s.startswith("管道对端 "):
        return 0
    if s.startswith("自管道 "):
        return 2
    if any(_path_has_prefix(low, px) for px in HIGH_PRIORITY_DIR_PREFIXES):
        return 0
    if low in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/dev", "/proc", "/sys") or any(
        low.startswith(px) for px in _LOW_PRIORITY_DIR_PREFIXES
    ):
        return 2
    return 1


def channel_class(bits: Any) -> str:
    """通道位掩码 -> 可读类别（同一批边可能从多条通道进入闭包）。"""
    value = int(bits or 0)
    names = [name for name, bit in CHANNEL_BITS.items() if value & bit]
    return "+".join(names) if names else "(无)"


def object_side(src: str, syscall: str, dst: str, src_label: str, dst_label: str) -> tuple[str, str]:
    """提取边的对象端点（内容 + 标签）；当两端均为进程时默认以目标端为对象。"""
    if src_label != "Process":
        return src, src_label
    if dst_label != "Process":
        return dst, dst_label
    return dst, "Process"


_PROC_PID_DIR_RE = re.compile(r"^/proc/\d+(?:/.*)?$")
_REL_PROC_TASK_RE = re.compile(r"^/\d+/task/\d+(?:/.*)?$")
_REL_PROC_PID_RE = re.compile(r"^/\d+$")
_SYS_DEV_DIR_RE = re.compile(r"^(/sys/devices/[^/]+)(?:/.*)?$")


def _normalize_kernel_pseudo_dir(dir_path: str) -> str:
    """规范化 Linux 内核按进程/线程/设备动态编号的伪目录（通用 POSIX 语义，不含软件名）。"""
    path = normalize_mount_view_path(dir_path)
    if _PROC_PID_DIR_RE.match(path):
        return "/proc/<PID>"
    if _REL_PROC_TASK_RE.match(path):
        return "/<PID>/task/<TID>"
    if _REL_PROC_PID_RE.match(path):
        return "/<PID>"
    m_sys = _SYS_DEV_DIR_RE.match(path)
    if m_sys:
        return m_sys.group(1)
    return path


def dir_class(obj: str, label: str) -> str:
    """对象分类：文件按规范化目录；网络按两端主机对（不含端口）；进程归为(进程)。"""
    if label == "Process":
        return "(进程)"
    if label == "Network":
        if network_state(str(obj)) == "unknown":
            return "(网络四元组)"
        left, _, right = str(obj).partition("->")
        if left and right and ":" in left and ":" in right:
            a = left.rsplit(":", 1)[0]
            b = right.rsplit(":", 1)[0]
            return "主机对 " + "|".join(sorted([a, b]))
        return "(网络四元组)"
    if str(obj).startswith("/"):
        raw_dir = posixpath.dirname(str(obj)) or "/"
        return _normalize_kernel_pseudo_dir(raw_dir)
    return "(非路径)"


def record_object_class(
    record: dict[str, Any],
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> str:
    """提取边的统一第 2 级对象类别：匿名管道按 IPC 对端程序，文件按目录，网络按主机对。"""
    p_cls = pipe_peer_class(record, pipe_peers)
    if p_cls is not None:
        return p_cls
    obj, label = object_side(
        str(record.get("src") or ""), str(record.get("syscall") or ""),
        str(record.get("dst") or ""), str(record.get("src_label") or ""),
        str(record.get("dst_label") or ""),
    )
    return dir_class(obj, label)


def sort_text(key: Any) -> str:
    """束键的确定性排序序列化字符串。"""
    return json.dumps(key, ensure_ascii=False, default=str)


def program_of(metas: dict[str, dict[str, Any]], process_id: Any) -> str:
    """从进程身份元数据中提取进程可执行路径。"""
    meta = metas.get(str(process_id)) or {}
    return str(meta.get("owner") or process_id)


def program_table(metas: dict[str, dict[str, Any]]) -> dict[str, str]:
    """生成进程标识 -> 可执行路径的快速映射表。"""
    return {pid: str(meta.get("owner") or pid) for pid, meta in metas.items()}


def activity_type(record: dict[str, Any]) -> str:
    """仅细分聚束用途，规则匹配仍使用原有对象分类。"""
    family = semantic_object_family(record)
    if family.startswith("F:"):
        side = "src" if record.get("src_label") == "File" else "dst"
        obj = str(record.get(side) or "")
        if obj.endswith((".sock", ".socket")) or obj.startswith("unix:"):
            return "本地套接字"
        if obj.startswith("/var/log/") or obj.endswith(".log"):
            return "日志"
    return family


class LevelKey:
    """把一条候选边映射为三个有效层级的束键（键相同表示落在同一个束中，逐级单调细化）。"""

    def __init__(
        self,
        program_of: dict[str, str],
        pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
    ) -> None:
        self.program_of = program_of
        self.pipe_peers = pipe_peers

    def programs(self, record: dict[str, Any]) -> tuple[str, ...]:
        return tuple(sorted({self.program_of.get(str(m), str(m))
                             for m in record.get("member_processes") or ()}))

    def object_class(self, record: dict[str, Any]) -> str:
        return record_object_class(record, self.pipe_peers)

    def keys(self, triple: tuple[str, ...], record: dict[str, Any]) -> list[tuple]:
        base = (self.programs(record), tuple(sorted(record.get("rels") or ())), str(record["syscall"]))
        base += (activity_type(record),)
        k1 = base + (self.object_class(record),)
        k2 = k1 + (triple,)
        return [base, k1, k2]


def build_levels(triples: Iterable[tuple[str, str, str]], records: dict[Any, Any],
                 keyer: LevelKey) -> list[dict[tuple, list[tuple]]]:
    """构建候选边的三级细分映射：返回每级的 {束键: 成员三元组列表}。"""
    levels: list[dict[tuple, list[tuple]]] = [defaultdict(list) for _ in LEVEL_NAMES]
    for triple in triples:
        keys = keyer.keys(triple, records[triple])
        for level, key in enumerate(keys):
            levels[level][key].append(triple)
    return [dict(level) for level in levels]


def level_members(levels: list[dict[tuple, list[tuple]]]) -> list[dict[tuple, tuple]]:
    """生成每级的「成员三元组 -> 束键」反查字典。"""
    out: list[dict[tuple, tuple]] = []
    for level in levels:
        mapping: dict[tuple, tuple] = {}
        for key, members in level.items():
            for triple in members:
                mapping[triple] = key
        out.append(mapping)
    return out


def check_partition(levels: list[dict[tuple, list[tuple]]]) -> dict[str, Any]:
    """校验划分不变式：每级覆盖相同集合，且下一级是上一级的单调细化。"""
    base = {t for members in levels[0].values() for t in members}
    last = len(levels) - 1
    out: dict[str, Any] = {"level0_covers_all": True}
    for level, bundles in enumerate(levels):
        flat = [t for members in bundles.values() for t in members]
        out[f"L{level}_members"] = len(flat)
        out[f"L{level}_distinct_members"] = len(set(flat))
        out[f"L{level}_covers_same_set"] = set(flat) == base
    monotone = True
    for level in range(last):
        child_parent: dict[tuple, tuple] = {}
        for child, members in levels[level + 1].items():
            sample = members[0]
            for pkey, pmembers in levels[level].items():
                if sample in pmembers:
                    child_parent[child] = pkey
                    break
        for child, members in levels[level + 1].items():
            pkey = child_parent.get(child)
            if pkey is None or not set(members) <= set(levels[level][pkey]):
                monotone = False
                break
        if not monotone:
            break
    out["monotone_refinement"] = monotone
    return out


def _edge_signal_tier(
    triple: tuple[str, ...],
    rec: dict[str, Any],
    d_cls: str,
    priority_fn: Callable[[tuple[str, ...], dict[str, Any]], bool] | None = None,
) -> int:
    """评估单条成员边的抽样显著度层级：0=命中攻击规则证据，1=高风险路径/外联/写执行，2=常规。"""
    if priority_fn is not None:
        try:
            if priority_fn(triple, rec):
                return 0
        except Exception:
            pass
    if _dir_priority(d_cls) == 0:
        return 1
    src_low = str(rec.get("src") or "").lower()
    dst_low = str(rec.get("dst") or "").lower()
    if any(m in src_low or m in dst_low for m in _HIGH_SIGNAL_PATH_MARKERS):
        return 1
    rels = set(rec.get("rels") or ())
    sc = str(rec.get("syscall") or "").lower()
    if (rels & {"p2f", "p2n"}) or (sc in _HIGH_SIGNAL_SYSCALLS) or (sc in EXEC_SPAWN_SYSCALLS):
        return 1
    return 2


_TEMPLATE_NUM_RE = re.compile(r"[0-9a-f]{8,}|\d+")


def _normalize_object_template(obj_text: str) -> str:
    """归并路径数字编号与网络本地临时端口，使同类克隆对象映射到同一结构模板。"""
    if "->" in obj_text:
        lhs, rhs = obj_text.split("->", 1)
        if ":" in lhs:
            return f"{lhs.rsplit(':', 1)[0]}:*->{rhs}"
        return obj_text
    return _TEMPLATE_NUM_RE.sub("<N>", obj_text)


def _extract_sample_features(
    ordered: list[tuple[str, str, str]],
    records: dict[Any, Any],
    priority_fn: Callable[[tuple[str, ...], dict[str, Any]], bool] | None,
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> dict[tuple[str, str, str], tuple[Any, ...]]:
    """为束内每条边提取 5 维无量纲通用行为特征（目录/对端、模板、后缀/端口、归一化字节量级、归一化时间）。"""
    raw_rows: list[tuple[tuple[str, str, str], int, int, int, int, int, str, str, str, float, int, str]] = []
    t_min: int | None = None
    t_max: int | None = None
    max_lb = 1.0
    for triple in ordered:
        rec = records.get(triple) or {}
        obj, label = object_side(
            str(rec.get("src") or triple[0]), str(rec.get("syscall") or triple[1]),
            str(rec.get("dst") or triple[2]), str(rec.get("src_label") or ""),
            str(rec.get("dst_label") or ""),
        )
        o_str = str(obj)
        d_cls = record_object_class(rec, pipe_peers) if rec else dir_class(obj, label)
        tier = _edge_signal_tier(triple, rec, d_cls, priority_fn)
        dist_val = rec.get("dist")
        dist_key = int(dist_val) if dist_val is not None else 999999
        n_bytes = max(0, int(rec.get("bytes") or 0))
        n_inst = max(1, int(rec.get("instances") or 1))
        t0 = int(rec.get("t0") or 0)
        if t_min is None or t0 < t_min:
            t_min = t0
        if t_max is None or t0 > t_max:
            t_max = t0
        lb = math.log10(n_bytes + 1)
        if lb > max_lb:
            max_lb = lb
        ext = posixpath.splitext(o_str)[1].lower() if "/" in o_str else o_str.rsplit(":", 1)[-1]
        tpl = _normalize_object_template(o_str)
        raw_rows.append((
            triple, tier, _dir_priority(d_cls), dist_key, -n_bytes, -n_inst,
            d_cls, tpl, ext, lb, t0, o_str,
        ))
    t_base = t_min or 0
    t_span = max(1, (t_max or 0) - t_base)
    return {
        row[0]: (
            row[1], row[2], row[3], row[4], row[5],
            row[6], row[7], row[8], row[9] / max_lb,
            (row[10] - t_base) / t_span, row[11],
        )
        for row in raw_rows
    }


def _behavior_distance(fa: tuple[Any, ...], fb: tuple[Any, ...]) -> tuple[int, float]:
    """零手写权重的双层等权差异度：(离散结构新颖度 0..3, 归一化连续量级与时间差异 0..2)。"""
    discrete = int(fa[5] != fb[5]) + int(fa[6] != fb[6]) + int(fa[7] != fb[7])
    continuous = abs(fa[8] - fb[8]) + abs(fa[9] - fb[9])
    return (discrete, continuous)


def sample_members(
    members: list[tuple[str, str, str]],
    limit: int,
    records: dict[Any, Any] | None = None,
    priority_fn: Callable[[tuple[str, ...], dict[str, Any]], bool] | None = None,
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> list[tuple[str, str, str]]:
    """零权重字典序最远点代表抽样（无手写小数权重、顺序无关）。

    第 1 条选取最高显著度、最近告警跳数与最大体量代表；后续每步按字典序贪心选取：
    1) 离散结构新颖度最大（目录/模板/后缀端口等权 1）；
    2) 显著度与高危目录优先级更高；
    3) 归一化字节量级与时间跨度差异最大（等权 1）。
    """
    if limit <= 0 or not members:
        return []
    ordered_all = sorted(
        members,
        key=lambda x: (str(x[2]), str(x[0]), str(x[1]), tuple(str(p) for p in x)),
    )
    if len(ordered_all) <= limit:
        return ordered_all

    if not records:
        picked: list[tuple[str, str, str]] = []
        picked_set: set[tuple[str, ...]] = set()
        seen_obj: set[str] = set()
        for triple in ordered_all:
            obj_k = str(triple[2])
            if obj_k in seen_obj:
                continue
            seen_obj.add(obj_k)
            picked.append(triple)
            picked_set.add(triple)
            if len(picked) >= limit:
                return picked
        for triple in ordered_all:
            if triple in picked_set:
                continue
            picked.append(triple)
            picked_set.add(triple)
            if len(picked) >= limit:
                break
        return picked

    unique_ordered = list(dict.fromkeys(ordered_all))
    if len(unique_ordered) <= limit:
        return unique_ordered

    feats = _extract_sample_features(unique_ordered, records, priority_fn, pipe_peers=pipe_peers)
    first = min(
        unique_ordered,
        key=lambda t: (
            feats[t][0], feats[t][1], feats[t][2], feats[t][3], feats[t][4],
            feats[t][10], tuple(str(p) for p in t),
        ),
    )
    picked_out = [first]
    first_feat = feats[first]
    min_dist = {t: _behavior_distance(feats[t], first_feat) for t in unique_ordered if t != first}

    while len(picked_out) < limit and min_dist:
        best = max(
            min_dist,
            key=lambda t: (
                min_dist[t][0], -feats[t][0], -feats[t][1],
                round(min_dist[t][1], 4), -feats[t][2], -feats[t][3], -feats[t][4],
                tuple(str(p) for p in t),
            ),
        )
        picked_out.append(best)
        best_feat = feats[best]
        del min_dist[best]
        for triple in list(min_dist):
            d_new = _behavior_distance(feats[triple], best_feat)
            if d_new < min_dist[triple]:
                min_dist[triple] = d_new

    return picked_out


def build_items(
    keys: list[Any],
    level: int,
    levels: list[dict[Any, list[tuple]]],
    records: dict[Any, Any],
    metas: dict[str, dict[str, Any]],
    *,
    samples: int,
    next_id: Callable[[], str],
    parents: dict[Any, tuple] | None = None,
    priority_fn: Callable[[tuple[str, ...], dict[str, Any]], bool] | None = None,
    pipe_peers: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
) -> list[dict[str, Any]]:
    """把指定层级的束键列表格式化为待评审的条目字典列表。"""
    parents = parents or {}
    items: list[dict[str, Any]] = []
    for key in keys:
        members = levels[level][key]
        rep = records[members[0]]
        sample = sample_members(
            members, samples, records=records, priority_fn=priority_fn, pipe_peers=pipe_peers,
        )
        dirs, objects = set(), set()
        for triple in sample:
            rec = records[triple]
            obj, _label = object_side(rec["src"], rec["syscall"], rec["dst"],
                                      str(rec.get("src_label") or ""),
                                      str(rec.get("dst_label") or ""))
            dirs.add(record_object_class(rec, pipe_peers))
            objects.add(str(obj))
        cmdlines = sorted({str((metas.get(str(m)) or {}).get("owner_args") or "")
                           for triple in sample
                           for m in (records[triple].get("member_processes") or ())
                           if (metas.get(str(m)) or {}).get("owner_args")})[:5]

        all_dirs = {record_object_class(records[t], pipe_peers) for t in members}
        objects_n = len({str(object_side(records[t]["src"], records[t]["syscall"], records[t]["dst"],
                                         str(records[t].get("src_label") or ""),
                                         str(records[t].get("dst_label") or ""))[0])
                         for t in members})

        entry: dict[str, Any] = {
            "id": next_id(), "key": key, "level": level, "members": list(members),
            "size": len(members),
            "programs": sorted({program_of(metas, m)
                                for m in (rep.get("member_processes") or ())}),
            "rels": sorted(rep.get("rels") or []), "syscall": str(rep.get("syscall") or ""),
            "dirs": sorted(dirs), "all_dirs": sorted(all_dirs),
            "objects": sorted(objects),
            "objects_n": objects_n,
            "t0": min(int(records[t].get("t0") or 0) for t in members),
            "t1": max(int(records[t].get("t1") or 0) for t in members),
            "bytes": sum(int(records[t].get("bytes") or 0) for t in members),
            "sample": sample, "cmdlines": cmdlines,
        }
        observations: Counter[str] = Counter()
        for member in members:
            observations.update(records[member].get("observations") or {})
        if observations:
            entry["observations"] = dict(observations)
        parent = parents.get(key)
        if parent:
            parent_item, parent_verdict, parent_reason = parent
            if int(parent_item["size"]) == len(members):
                entry["vacuous"] = True
            entry["parent"] = {
                "bid": parent_item["id"], "programs": parent_item["programs"],
                "rels": parent_item["rels"], "syscall": parent_item["syscall"],
                "size": parent_item["size"], "bytes": parent_item["bytes"],
                "objects_n": parent_item["objects_n"], "t0": parent_item["t0"],
                "t1": parent_item["t1"], "verdict": parent_verdict, "reason": parent_reason,
            }
            if parent_item.get("observations"):
                entry["parent"]["observations"] = parent_item["observations"]
        items.append(entry)
    return items


def build_scale_index(triples: Iterable[tuple[str, str, str]], records: dict[Any, Any],
                      keyer: LevelKey) -> dict[str, dict[str, Any]]:
    """按对象类别统计第 1 级束的规模分布（用于在渲染时向模型提示同类中的体量百分位）。"""
    per_bundle: dict[tuple, dict[str, Any]] = {}
    for triple in triples:
        record = records[triple]
        l0 = (keyer.programs(record), tuple(sorted(record.get("rels") or ())), str(record["syscall"]))
        rec = per_bundle.get(l0)
        if rec is None:
            rec = per_bundle[l0] = {"size": 0, "classes": set()}
        rec["size"] += 1
        rec["classes"].add(keyer.object_class(record))
    index: dict[str, list[int]] = {}
    for rec in per_bundle.values():
        for cls in rec["classes"]:
            index.setdefault(cls, []).append(int(rec["size"]))
    out: dict[str, dict[str, Any]] = {}
    for cls, sizes in index.items():
        sizes.sort()
        out[cls] = {"n": len(sizes), "median": sizes[len(sizes) // 2], "sizes": sizes}
    return out


def scale_stats(index: dict[str, dict[str, Any]], cls: str, size: int) -> dict[str, Any] | None:
    """计算当前束在同类对象中的体量排名与百分位；同类少于 3 个束时不提供统计。"""
    info = index.get(cls or "") or {}
    sizes = info.get("sizes") or []
    if len(sizes) < 3:
        return None
    rank = sum(1 for s in sizes if s > size) + 1
    return {"n": len(sizes), "median": info["median"], "rank": rank,
            "pct": max(1, int(round(rank / len(sizes) * 100)))}
