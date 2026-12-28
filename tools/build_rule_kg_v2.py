#!/usr/bin/env python3
"""构建统一单文件双向规则知识库（output/rule-kg/v2/knowledge_base.json）。

特点：
1. 零留一折：直接从指定源数据集的全部训练场景一次性构建单一便携知识库，供未知数据集零样本复用。
2. 零 Neo4j、零旧报告依赖：直接读取各场景 .tsg 全属性图索引（因果图抽取的原始闭包）与官方 GT 标注。
3. 离线建库与在线匹配严格共用 `attack_graph/rule_engine/semantics.py` 同一套 11 类动作归一化、
   语义角色编码、时序连续性及高扇出进程枢纽防爆炸约束。
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import math
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
ATTACK_GRAPH_DIR = REPO_ROOT / "attack_graph"
# 严格控制 sys.path 顺序：无论主进程还是 Windows spawn 子进程，始终将 attack_graph 置顶到 sys.path[0]
_ag_str = str(ATTACK_GRAPH_DIR)
sys.path[:] = [_ag_str] + [p for p in sys.path if p != _ag_str]
for p in (str(TOOLS_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.append(p)

import config_loader as cfg  # noqa: E402
from os_ontology import edge_process_ids  # noqa: E402
from causal.builder import extract_raw_closure  # noqa: E402
from rule_engine.knowledge_base import (  # noqa: E402
    HIGH_FANOUT_NET_HUB_THRESHOLD,
    SCHEMA_VERSION,
    Sig1,
    Sig2,
    build_2hop_node_indices,
)
from rule_engine.semantics import (  # noqa: E402
    CANONICAL_ACTIONS,
    SAFE_EMPIRICAL_BENIGN_ROLES,
    edge_signature_1hop,
    extract_graph_semantics,
)
import rules_match as rm  # noqa: E402
import score_graph_product as eg  # noqa: E402
import score_report_product as srp  # noqa: E402

_NET_ONLY_ACTIONS = frozenset({"NET_IN", "NET_OUT"})
DEFAULT_OUT_DIR = REPO_ROOT / "output" / "rule-kg" / "v2"


def _stable_id(prefix: str, payload: Any) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return f"{prefix}_{hashlib.sha256(raw).hexdigest()[:10]}"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_scenario_observations(
    scenario: str,
    gt_dir: Path,
) -> Dict[str, Any]:
    """从单个场景的 .tsg 原始闭包与 GT 提取 1 跳 / 2 跳攻击与背景频次。"""
    gt_path = gt_dir / f"{scenario}.groundtruth.json"
    if not gt_path.is_file():
        raise FileNotFoundError(f"训练场景标注文件缺失：{gt_path}")

    tsg_path = cfg.graph_path(scenario)
    if not tsg_path.is_file():
        raise FileNotFoundError(f"训练场景图索引文件缺失：{tsg_path}")

    raw_edges, _stats, _deps = extract_raw_closure(scenario, return_deps=True, log=lambda _s: None)
    by_triple: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for e in raw_edges:
        s = eg.strip_endpoint_key(e.get("src"))
        d = eg.strip_endpoint_key(e.get("dst"))
        sc = srp.report_syscall(e)
        if not s or not d or not sc or sc == "<NA>":
            continue
        k3 = (s, sc, d)
        if k3 not in by_triple:
            rec = dict(e)
            rec["src"] = s
            rec["syscall"] = sc
            rec["dst"] = d
            rec["event_ids"] = list(e.get("event_ids") or ())
            rec["src_identities"] = list(e.get("src_identities") or ())
            rec["dst_identities"] = list(e.get("dst_identities") or ())
            rec["member_processes"] = list(e.get("member_processes") or ())
            by_triple[k3] = rec
        else:
            # 合并同一三元组跨多进程实例的 event_ids、identities 与时间范围
            cur = by_triple[k3]
            cur["event_ids"] = list(set(cur["event_ids"]) | set(e.get("event_ids") or ()))
            cur["member_processes"] = list(set(cur["member_processes"]) | set(e.get("member_processes") or ()))
            seen_s = {tuple(x) for x in cur["src_identities"] if isinstance(x, (list, tuple))}
            for x in e.get("src_identities") or ():
                if isinstance(x, (list, tuple)) and tuple(x) not in seen_s:
                    cur["src_identities"].append(list(x))
                    seen_s.add(tuple(x))
            seen_d = {tuple(x) for x in cur["dst_identities"] if isinstance(x, (list, tuple))}
            for x in e.get("dst_identities") or ():
                if isinstance(x, (list, tuple)) and tuple(x) not in seen_d:
                    cur["dst_identities"].append(list(x))
                    seen_d.add(tuple(x))
            t0_new = int(e.get("t0") or 0)
            t1_new = int(e.get("t1") or 0)
            t0_cur = int(cur.get("t0") or 0)
            t1_cur = int(cur.get("t1") or 0)
            if t0_new > 0 and (t0_cur == 0 or t0_new < t0_cur):
                cur["t0"] = t0_new
            if t1_new > t1_cur:
                cur["t1"] = t1_new

    gt_data, gt_triples = eg.load_gt(str(gt_path), include_event_requirements=True)
    rules_spec = rm.load_rules(gt_data)
    kinds = rm.VertexKinds.for_tsg(str(tsg_path))

    report_triples = [
        (k3[0], k3[1], k3[2], srp.record_attributes(e)) for k3, e in by_triple.items()
    ]
    eids_map = {k3: set(e.get("event_ids") or ()) for k3, e in by_triple.items()}
    ev = rm.evaluate_report(gt_triples, rules_spec, report_triples, kinds=kinds, event_ids_by_triplet=eids_map)
    gt_hit_set = set(by_triple.keys()) - set(ev["extras"])

    sem = extract_graph_semantics(by_triple.values())
    sig1_map: Dict[Tuple[str, str, str], Sig1] = {
        k3: edge_signature_1hop(e, sem) for k3, e in by_triple.items()
    }

    # 直接复用在线 knowledge.py 的线性压缩 2 跳索引，保证离线建库与在线匹配严格同构且最坏复杂度为 O(N)
    out_index, in_index = build_2hop_node_indices(by_triple, sig1_map)

    # 对每条边提取带物理连续性与高扇出枢纽守卫的唯一 2 跳签名集
    c1_gt: Counter[Sig1] = Counter()
    c1_bg: Counter[Sig1] = Counter()
    c2_gt: Counter[Sig2] = Counter()
    c2_bg: Counter[Sig2] = Counter()

    for k3, e in by_triple.items():
        s1 = sig1_map[k3]
        is_gt = k3 in gt_hit_set
        if is_gt:
            c1_gt[s1] += 1
        else:
            c1_bg[s1] += 1

        u, _, v = k3
        sl = str(e.get("src_label") or "")
        dl = str(e.get("dst_label") or "")
        t0 = int(e.get("t0") or 0)
        t1 = int(e.get("t1") or 0)
        my_dst_pids = edge_process_ids(e, "dst") or edge_process_ids(e, "any")
        my_src_pids = edge_process_ids(e, "src") or edge_process_ids(e, "any")

        edge_s2: Set[Sig2] = set()

        # F2: k3 -> next
        is_proc_bridge_f = (dl == "Process") and (s1[1] not in ("EXEC", "SPAWN"))
        skip_f_hub = (
            is_proc_bridge_f
            and s1[1] in _NET_ONLY_ACTIONS
            and sem.proc_ext_net_degree.get(v, 0) >= HIGH_FANOUT_NET_HUB_THRESHOLD
        )
        if not skip_f_hub and (dl, v) in out_index:
            for ns1, sig_idx in out_index[(dl, v)].items():
                if s1[1] in _NET_ONLY_ACTIONS and ns1[1] in _NET_ONLY_ACTIONS:
                    continue
                if sig_idx.find_partner(k3, t0, is_proc_bridge_f, my_dst_pids) is not None:
                    edge_s2.add(("F2", s1, ns1))

        # B2: prev -> k3
        is_proc_bridge_b = (sl == "Process")
        skip_b_hub = (
            is_proc_bridge_b
            and s1[1] in _NET_ONLY_ACTIONS
            and sem.proc_ext_net_degree.get(u, 0) >= HIGH_FANOUT_NET_HUB_THRESHOLD
        )
        if not skip_b_hub and (sl, u) in in_index:
            for ps1, sig_idx in in_index[(sl, u)].items():
                if ps1[1] in _NET_ONLY_ACTIONS and s1[1] in _NET_ONLY_ACTIONS:
                    continue
                need_pid = is_proc_bridge_b and (ps1[1] not in ("EXEC", "SPAWN"))
                if sig_idx.find_partner(k3, t1, need_pid, my_src_pids) is not None:
                    edge_s2.add(("B2", ps1, s1))

        if is_gt:
            for s2 in edge_s2:
                c2_gt[s2] += 1
        else:
            for s2 in edge_s2:
                c2_bg[s2] += 1

    return {
        "scenario": scenario,
        "gt_sha256": _sha256_file(gt_path),
        "edges_total": len(by_triple),
        "gt_edges": len(gt_hit_set),
        "bg_edges": len(by_triple) - len(gt_hit_set),
        "c1_gt": c1_gt,
        "c1_bg": c1_bg,
        "c2_gt": c2_gt,
        "c2_bg": c2_bg,
    }


def _extract_worker(args: Tuple[str, str]) -> Dict[str, Any]:
    sc, gt_dir_str = args
    return _extract_scenario_observations(sc, Path(gt_dir_str))


def build_unified_kb(
    scenarios: List[str],
    *,
    gt_dir: Path,
    out_dir: Path,
    min_attack_support: int = 2,
    min_attack_precision: float = 0.70,
    min_benign_bg_hits: int = 50,
    min_benign_support: int = 4,
    workers: int = 1,
) -> Dict[str, Any]:
    """从指定源场景列表一次性蒸馏统一单文件知识库（零留一折）。"""
    if not scenarios:
        raise ValueError("构建知识库至少需要 1 个源场景")

    t0 = time.time()
    ag1: Counter[Sig1] = Counter()
    ab1: Counter[Sig1] = Counter()
    sup1_bg: Counter[Sig1] = Counter()
    ag2: Counter[Sig2] = Counter()
    ab2: Counter[Sig2] = Counter()
    sup2_atk: Counter[Sig2] = Counter()
    sup2_scenarios: Dict[Sig2, List[str]] = defaultdict(list)

    per_scene_meta: Dict[str, Dict[str, Any]] = {}
    tot_gt_edges = 0
    tot_bg_edges = 0

    n_workers = max(1, min(int(workers), len(scenarios)))
    if n_workers > 1:
        print(f"启用 {n_workers} 进程并发扫描 {len(scenarios)} 个源场景 .tsg 闭包...", flush=True)
        with ProcessPoolExecutor(max_workers=n_workers) as pool:
            obs_list = list(pool.map(_extract_worker, [(sc, str(gt_dir)) for sc in scenarios]))
    else:
        obs_list = []
        for idx, sc in enumerate(scenarios, 1):
            print(f"[{idx}/{len(scenarios)}] 扫描源场景 .tsg 闭包并蒸馏语义规则：{sc}", flush=True)
            obs_list.append(_extract_scenario_observations(sc, gt_dir))

    for obs in obs_list:
        sc = obs["scenario"]
        tot_gt_edges += obs["gt_edges"]
        tot_bg_edges += obs["bg_edges"]
        per_scene_meta[sc] = {
            "gt_sha256": obs["gt_sha256"],
            "edges_total": obs["edges_total"],
            "gt_edges": obs["gt_edges"],
            "bg_edges": obs["bg_edges"],
        }
        for s1, c in obs["c1_gt"].items():
            ag1[s1] += c
        for s1, c in obs["c1_bg"].items():
            ab1[s1] += c
            sup1_bg[s1] += 1
        for s2, c in obs["c2_gt"].items():
            ag2[s2] += c
            sup2_atk[s2] += 1
            sup2_scenarios[s2].append(sc)
        for s2, c in obs["c2_bg"].items():
            ab2[s2] += c

    # 1. 筛选规范化 2 跳攻击基模（计算拉普拉斯平滑对数似然比 LLR）
    all_s2 = set(ag2.keys()) | set(ab2.keys())
    tot_s2_atk = sum(ag2.values())
    tot_s2_bg = sum(ab2.values())
    n_s2 = max(1, len(all_s2))
    alpha = 1.0

    attack_motifs_2hop: List[Dict[str, Any]] = []
    for sig2, gc in ag2.items():
        sup = sup2_atk[sig2]
        if sup < min_attack_support:
            continue
        bc = ab2[sig2]
        prec = gc / (gc + bc) if (gc + bc) > 0 else 0.0
        if prec < min_attack_precision:
            continue
        direction, h1, h2 = sig2
        if h1[1] in _NET_ONLY_ACTIONS and h2[1] in _NET_ONLY_ACTIONS:
            continue
        p_atk = (gc + alpha) / (tot_s2_atk + alpha * n_s2)
        p_bg = (bc + alpha) / (tot_s2_bg + alpha * n_s2)
        llr = math.log(p_atk / p_bg) if (p_atk > 0 and p_bg > 0) else 0.0
        mid = _stable_id("M2", [direction, list(h1), list(h2)])
        attack_motifs_2hop.append({
            "motif_id": mid,
            "direction": direction,
            "hop1": list(h1),
            "hop2": list(h2),
            "attack_hits": int(gc),
            "background_hits": int(bc),
            "precision": round(prec, 6),
            "llr": round(llr, 6),
            "support_scenarios": int(sup),
            "support_scenario_list": sorted(sup2_scenarios[sig2]),
        })
    attack_motifs_2hop.sort(key=lambda r: (-r["precision"], -r["llr"], -r["support_scenarios"], r["motif_id"]))

    # 2. 筛选跨主机零攻击规范化 1 跳良性基线（严格物理安全类别）
    benign_patterns_1hop: List[Dict[str, Any]] = []
    for sig1, bc in ab1.items():
        gc = ag1[sig1]
        sup = sup1_bg[sig1]
        if gc != 0 or bc < min_benign_bg_hits or sup < min_benign_support:
            continue
        sr, act, dr = sig1
        if act not in ("READ", "PROBE"):
            continue
        if "N:ext" in sr or "N:ext" in dr or ":W" in sr or ":W" in dr:
            continue
        if sr not in SAFE_EMPIRICAL_BENIGN_ROLES and dr not in SAFE_EMPIRICAL_BENIGN_ROLES:
            continue
        rid = _stable_id("BEN", list(sig1))
        benign_patterns_1hop.append({
            "rule_id": rid,
            "sig1": list(sig1),
            "attack_hits": 0,
            "background_hits": int(bc),
            "support_scenarios": int(sup),
        })
    benign_patterns_1hop.sort(key=lambda r: (-r["background_hits"], -r["support_scenarios"], r["rule_id"]))

    # 3. 导出全量 1 跳历史对比先验统计（仅保留样本量 >= 10 的条目，保持单库紧凑）
    prior_stats_1hop: List[Dict[str, Any]] = []
    for sig1 in sorted(set(ag1.keys()) | set(ab1.keys())):
        gc = int(ag1[sig1])
        bc = int(ab1[sig1])
        if gc + bc < 10:
            continue
        prior_stats_1hop.append({
            "sig1": list(sig1),
            "attack_hits": gc,
            "background_hits": bc,
            "support_bg_scenarios": int(sup1_bg[sig1]),
        })

    elapsed = round(time.time() - t0, 2)
    kb_payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "leave_one_out": False,
        "canonical_actions": list(CANONICAL_ACTIONS),
        "source_scenarios": list(scenarios),
        "params": {
            "min_attack_support": min_attack_support,
            "min_attack_precision": min_attack_precision,
            "min_benign_bg_hits": min_benign_bg_hits,
            "min_benign_support": min_benign_support,
            "high_fanout_net_hub_threshold": HIGH_FANOUT_NET_HUB_THRESHOLD,
        },
        "meta": {
            "source_scenarios_count": len(scenarios),
            "total_gt_edges": tot_gt_edges,
            "total_bg_edges": tot_bg_edges,
            "attack_motifs_2hop_count": len(attack_motifs_2hop),
            "benign_patterns_1hop_count": len(benign_patterns_1hop),
            "prior_stats_1hop_count": len(prior_stats_1hop),
            "build_seconds": elapsed,
            "per_scenario": per_scene_meta,
        },
        "attack_motifs_2hop": attack_motifs_2hop,
        "benign_patterns_1hop": benign_patterns_1hop,
        "prior_stats_1hop": prior_stats_1hop,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    kb_file = out_dir / "knowledge_base.json"
    kb_text = json.dumps(kb_payload, ensure_ascii=False, indent=2) + "\n"
    kb_file.write_text(kb_text, encoding="utf-8")

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": kb_payload["generated_at"],
        "leave_one_out": False,
        "knowledge_base_file": kb_file.name,
        "knowledge_base_sha256": _sha256_file(kb_file),
        "source_scenarios": list(scenarios),
        "attack_motifs_2hop_count": len(attack_motifs_2hop),
        "benign_patterns_1hop_count": len(benign_patterns_1hop),
        "prior_stats_1hop_count": len(prior_stats_1hop),
        "build_seconds": elapsed,
    }
    manifest_file = out_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        f"\n[构建完成] 单文件统一知识库已写入：{kb_file}\n"
        f"  源场景数={len(scenarios)}（无留一折） | 2跳攻击基模={len(attack_motifs_2hop)} | "
        f"零攻击良性基线={len(benign_patterns_1hop)} | 先验统计={len(prior_stats_1hop)} | 耗时={elapsed}s",
        flush=True,
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenario",
        action="append",
        dest="scenarios",
        help="指定纳入建库的源场景名（可多次传入）；默认纳入 scenarios.json 中全部场景",
    )
    parser.add_argument("--gt-dir", type=Path, default=cfg.groundtruth_dir(), help="源场景 GT 目录")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="输出目录（默认 output/rule-kg/v2）")
    parser.add_argument("--min-attack-support", type=int, default=2, help="2 跳攻击基模最小跨场景支持数")
    parser.add_argument("--min-attack-precision", type=float, default=0.70, help="2 跳攻击基模最小训练查准率")
    parser.add_argument("--min-benign-bg-hits", type=int, default=50, help="良性基线最小背景命中边数")
    parser.add_argument("--min-benign-support", type=int, default=4, help="良性基线最小跨场景支持数")
    parser.add_argument("--workers", type=int, default=1, help="并发扫描源场景进程数（默认 1）")
    args = parser.parse_args()

    sc_data = json.loads(cfg.SCENARIOS_FILE.read_text(encoding="utf-8"))
    all_scenarios = list((sc_data.get("scenarios") or {}).keys())
    scenarios = args.scenarios or all_scenarios
    unknown = [s for s in scenarios if s not in all_scenarios]
    if unknown:
        raise SystemExit(f"未知场景名：{unknown}")

    build_unified_kb(
        scenarios,
        gt_dir=args.gt_dir,
        out_dir=args.out_dir,
        min_attack_support=args.min_attack_support,
        min_attack_precision=args.min_attack_precision,
        min_benign_bg_hits=args.min_benign_bg_hits,
        min_benign_support=args.min_benign_support,
        workers=args.workers,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
