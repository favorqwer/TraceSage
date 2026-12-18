"""独立训练入口：读取带人工标注的场景，拟合静态贝叶斯网络参数并保存为模型文件。

示例：
    python -m attack_path.train --scenarios 9_Site_Defacement --output tmp/rp2_runs/demo_9_model.json
    python -m attack_path.train --output output/attack-path-runs/bn_model.json
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

_THREAD_ENV_KEYS = (
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "BLIS_NUM_THREADS",
)


def _apply_thread_env(threads: int) -> dict[str, str]:
    """在导入 NumPy/SciPy 前固定数值计算线程数，保证同设置下训练可重复。"""
    val = str(max(1, int(threads)))
    for key in _THREAD_ENV_KEYS:
        os.environ[key] = val
    return {key: os.environ[key] for key in _THREAD_ENV_KEYS}


def _preparse_threads(argv: list[str]) -> int:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--threads", type=int, default=1)
    known, _ = pre.parse_known_args(argv)
    return int(known.threads)


if __name__ == "__main__":
    _apply_thread_env(_preparse_threads(sys.argv[1:]))

import numpy as np  # noqa: E402
import scipy  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from attack_path._bridge import available_scenarios, baseline_events_path  # noqa: E402
from attack_path.dag import build_versioned_dag  # noqa: E402
from attack_path.loader import load_scenario_events  # noqa: E402
from attack_path.params import fit_bn_parameters, save_bn_params  # noqa: E402
from attack_path.path_gt import load_path_gt  # noqa: E402
from attack_path.preprocess import preprocess_scenario  # noqa: E402
from attack_path.prop_labels import derive_edge_prop_labels  # noqa: E402
from attack_path.run_phase3 import _fingerprint, _load_phase1_inputs  # noqa: E402


def _sha256_file(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _git_version_info() -> dict[str, str | bool]:
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"],
                cwd=REPO_ROOT,
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
        )
        return {"commit": commit, "dirty": dirty}
    except Exception:
        return {"commit": "unknown", "dirty": True}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="训练静态贝叶斯网络攻击路径模型并保存为文件")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=None,
        help="用于训练的场景名称列表（传 all 或不传则使用全部可用场景）",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "output/attack-path-runs/bn_model.json",
        help="模型文件输出路径（支持 .json 或 .json.gz）",
    )
    parser.add_argument("--threads", type=int, default=1, help="数值计算线程数（默认 1）")
    parser.add_argument("--l2-eta", type=float, default=1.0, help="线性传播模型 L2 正则系数（默认 1.0）")
    parser.add_argument("--full-mlp-maxiter", type=int, default=2000, help="节点观测校准神经网络最大步数（默认 2000）")
    parser.add_argument("--prop-mlp-maxiter", type=int, default=2000, help="边传播神经网络最大步数（默认 2000）")
    parser.add_argument("--reuse-cache", action="store_true", help="允许复用经过代码与输入指纹校验的阶段一缓存")
    parser.add_argument("--cache-dir", type=Path, default=REPO_ROOT / "tmp/rp2_runs/phase1_cache", help="阶段一缓存目录")
    parser.add_argument("--events-dir", type=Path, default=None, help="可选：自定义 events_v2 目录")
    parser.add_argument(
        "--path-gt-dir",
        type=Path,
        default=REPO_ROOT / "groundtruth" / "sysdig" / "path",
        help="路径级标注目录（默认 groundtruth/sysdig/path/）",
    )
    parser.add_argument(
        "--subgraph-gt-dir",
        type=Path,
        default=REPO_ROOT / "groundtruth" / "sysdig" / "subgraph",
        help="子图级标注目录（默认 groundtruth/sysdig/subgraph/）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    thread_env = _apply_thread_env(args.threads)

    all_scenarios = available_scenarios()
    if not args.scenarios or (len(args.scenarios) == 1 and args.scenarios[0].lower() == "all"):
        target_scenarios = all_scenarios
    else:
        unknown = [sc for sc in args.scenarios if sc not in all_scenarios]
        if unknown:
            raise SystemExit(f"未知训练场景：{unknown}；可用场景：{all_scenarios}")
        target_scenarios = list(args.scenarios)

    t0 = time.perf_counter()
    print(f"步骤 1/3：加载 {len(target_scenarios)} 个训练场景并构建传播标签...", flush=True)
    training_items = []
    input_records: dict[str, dict[str, str]] = {}
    cache_dir = args.cache_dir if args.reuse_cache else None
    code_id = ""
    if cache_dir is not None:
        sources = [
            *REPO_ROOT.glob("attack_path/*.py"),
            *REPO_ROOT.glob("attack_graph/**/*.py"),
            *REPO_ROOT.glob("attack_graph/config/*.*"),
        ]
        code_id = _fingerprint([p for p in sources if p.is_file()])

    for idx, sc in enumerate(target_scenarios, start=1):
        ts = time.perf_counter()
        events_path = (args.events_dir / f"{sc}.events.json.gz") if args.events_dir else baseline_events_path(sc)
        path_gt = args.path_gt_dir / f"{sc}.path_gt.json"
        subgraph_gt = args.subgraph_gt_dir / f"{sc}.groundtruth.json"
        for req_path in (events_path, path_gt, subgraph_gt):
            if not req_path.is_file():
                raise FileNotFoundError(f"训练所需文件缺失：{req_path}")

        if cache_dir is not None:
            (_, dag, _, labels), reused = _load_phase1_inputs(events_path, path_gt, subgraph_gt, cache_dir, code_id)
            source = "缓存" if reused else "重建"
        else:
            raw = load_scenario_events(events_path)
            dag = build_versioned_dag(preprocess_scenario(raw))
            pgt = load_path_gt(path_gt)
            labels = derive_edge_prop_labels(dag, raw, pgt, subgraph_gt_path=subgraph_gt)
            source = "重建"
        training_items.append((dag, labels))
        input_records[sc] = {
            "events_path": str(events_path),
            "events_sha256": _sha256_file(events_path),
            "path_gt_path": str(path_gt),
            "path_gt_sha256": _sha256_file(path_gt),
            "subgraph_gt_path": str(subgraph_gt),
            "subgraph_gt_sha256": _sha256_file(subgraph_gt),
        }
        print(
            f"  [{idx}/{len(target_scenarios)}] {sc} ({source}) | OpE={dag.stats.op_edges} | "
            f"pos={labels.positive_count} neg={labels.confirmed_negative_count} | {time.perf_counter() - ts:.2f}s",
            flush=True,
        )

    print(
        f"步骤 2/3：拟合静态贝叶斯网络参数（full_mlp_maxiter={args.full_mlp_maxiter}, prop_mlp_maxiter={args.prop_mlp_maxiter}）...",
        flush=True,
    )
    tf = time.perf_counter()
    params = fit_bn_parameters(
        training_items,
        l2_eta=float(args.l2_eta),
        full_mlp_maxiter=int(args.full_mlp_maxiter),
        prop_mlp_maxiter=int(args.prop_mlp_maxiter),
    )
    fit_seconds = time.perf_counter() - tf
    print(f"  拟合完成（耗时 {fit_seconds:.2f}s）：{params.fit_stats}", flush=True)

    metadata = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "training_scenarios": target_scenarios,
        "input_files": input_records,
        "l2_eta": float(args.l2_eta),
        "full_mlp_maxiter": int(args.full_mlp_maxiter),
        "prop_mlp_maxiter": int(args.prop_mlp_maxiter),
        "fit_seconds": round(fit_seconds, 4),
        "git": _git_version_info(),
        "runtime": {
            "python_version": platform.python_version(),
            "numpy_version": np.__version__,
            "scipy_version": scipy.__version__,
            "threads_requested": int(args.threads),
            "thread_env": thread_env,
        },
    }

    print(f"步骤 3/3：保存模型参数到 {args.output} ...", flush=True)
    saved_path = save_bn_params(params, args.output, metadata=metadata)
    print(f"训练完成，模型已保存：{saved_path}（总耗时 {time.perf_counter() - t0:.2f}s）", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
