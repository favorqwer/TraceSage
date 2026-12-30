#!/usr/bin/env python3
"""Run DEPCOMM on the 19 final-v1 scenarios (Sysdig 10 + DARPA E3 5 + DARPA E5 4).

Usage:
    python experiments/DEPCOMM/run_final_baseline.py
    python experiments/DEPCOMM/run_final_baseline.py --out-dir output/runs/depcomm/test
    python experiments/DEPCOMM/run_final_baseline.py --only 1_Web_Exploit_Ransomware

Default output: output/experiment-runs/final-v1/depcomm-baseline/<场景>/
Each scenario directory contains mode_a_poi_connected/, mode_b_infopaths_top3/,
meta/, run.json, score.json (mode A), score_mode_b.json (mode B),
eval_mode_a.txt and eval_mode_b.txt; summary.json is written at the root.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / 'output/experiment-runs/final-v1/depcomm-baseline'
# 与归档口径一致的基线参数（DepcommConfig 默认值，walks_per_process=4）
CFG = dict(walk_length=200, walks_per_process=4, dim=20, window=20, lambda_ratio=0.8,
           max_clusters=30, top_n_infopaths=3, seed=42)


def build_items():
    sysdig = json.load(open(ROOT / 'attack_graph/config/scenarios.json', encoding='utf-8'))['scenarios']
    darpa = json.load(open(ROOT / 'attack_graph/config/scenarios_darpa.json', encoding='utf-8'))['scenarios']
    items = []
    for sc, v in sysdig.items():
        items.append((sc, 'sysdig', v['poi'], ROOT / f'groundtruth/sysdig/subgraph/{sc}.groundtruth.json'))
    for sc, v in darpa.items():
        ds = 'darpa-e3' if sc.startswith('E3_') else 'darpa-e5'
        items.append((sc, ds, v['poi'], ROOT / f'groundtruth/{ds}/{sc}.groundtruth.json'))
    return items


def score(report, gt, json_out, txt_out):
    r = subprocess.run([sys.executable, str(ROOT / 'tools/score_report_product.py'), '--report', str(report),
                        '--gt', str(gt), '--json-out', str(json_out)],
                       capture_output=True, text=True, encoding='utf-8', errors='replace')
    if r.returncode != 0:
        return False, r.stdout[-400:] + r.stderr[-400:]
    Path(txt_out).write_text(r.stdout, encoding='utf-8')
    return True, ''


def run_one(args):
    sc, ds, poi, gt, out_root = args
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from experiments.DEPCOMM.pipeline import run_depcomm_scenario, DepcommConfig
    out = Path(out_root) / sc
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    try:
        if not (out / 'score.json').exists():
            run_depcomm_scenario(sc, out_dir=out, tsg_path=ROOT / f'output/parser-v2/{sc}.tsg',
                                 config=DepcommConfig(**CFG), poi_spec=poi)
            (out / 'run.json').write_text(json.dumps({
                'scenario': sc, 'graph': str(ROOT / f'output/parser-v2/{sc}.tsg'), 'poi': poi,
                'config': CFG, 'seconds': round(time.time() - t0, 3)}, ensure_ascii=False, indent=1), encoding='utf-8')
            ok, msg = score(out / 'mode_a_poi_connected' / f'{sc}.json', gt, out / 'score.json', out / 'eval_mode_a.txt')
            if not ok:
                return sc, False, 'scoreA ' + msg
            ok, msg = score(out / 'mode_b_infopaths_top3' / f'{sc}.json', gt, out / 'score_mode_b.json', out / 'eval_mode_b.txt')
            if not ok:
                return sc, False, 'scoreB ' + msg
    except Exception as e:  # noqa: BLE001
        return sc, False, repr(e)
    return sc, True, ''


def summarize(items, out_root):
    out_root = Path(out_root)
    datasets = ['sysdig', 'darpa-e3', 'darpa-e5']
    res = {'scoring_protocol': 'triplet-v1', 'method': 'DEPCOMM', 'config': CFG,
           'scenarios': {}, 'datasets': {}, 'merged': {}}
    for sc, ds, _, _ in items:
        f = out_root / sc / 'score.json'
        fb = out_root / sc / 'score_mode_b.json'
        if not f.exists():
            continue
        a = json.load(open(f, encoding='utf-8'))
        b = json.load(open(fb, encoding='utf-8')) if fb.exists() else None
        if isinstance(a.get('scenarios'), list):
            a = a['scenarios'][0]
        if isinstance(b, dict) and isinstance(b.get('scenarios'), list):
            b = b['scenarios'][0]
        res['scenarios'][sc] = {
            'dataset': ds,
            'mode_a': {k: a[k] for k in ('steps_hit', 'steps_total', 'correct_edges', 'reported_triples', 'recall_steps', 'precision_edges')},
            'mode_b': ({k: b[k] for k in ('steps_hit', 'steps_total', 'correct_edges', 'reported_triples', 'recall_steps', 'precision_edges')} if b else None),
        }
    for mode in ('mode_a', 'mode_b'):
        for ds in datasets + ['all']:
            keys = [k for k, v in res['scenarios'].items() if ds == 'all' or v['dataset'] == ds]
            h = sum(res['scenarios'][k][mode]['steps_hit'] for k in keys if res['scenarios'][k][mode])
            tt = sum(res['scenarios'][k][mode]['steps_total'] for k in keys if res['scenarios'][k][mode])
            ce = sum(res['scenarios'][k][mode]['correct_edges'] for k in keys if res['scenarios'][k][mode])
            rt = sum(res['scenarios'][k][mode]['reported_triples'] for k in keys if res['scenarios'][k][mode])
            entry = {'scenarios': len(keys), 'steps_hit': h, 'steps_total': tt,
                     'recall': round(h / tt, 6) if tt else 0.0, 'correct_edges': ce,
                     'reported_triples': rt, 'precision': round(ce / rt, 6) if rt else 0.0}
            if ds == 'all':
                res['merged'][mode] = entry
            else:
                res.setdefault('datasets', {}).setdefault(ds, {})[mode] = entry
    (out_root / 'summary.json').write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding='utf-8')
    for mode in ('mode_a', 'mode_b'):
        m = res['merged'][mode]
        print(f"\n[{mode}] MERGED: R={m['steps_hit']}/{m['steps_total']} ({m['recall']*100:.2f}%), P={m['correct_edges']}/{m['reported_triples']} ({m['precision']*100:.2f}%)", flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out-dir', default=str(DEFAULT_OUT))
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--only', default=None, help='逗号分隔的场景名')
    args = ap.parse_args()
    out_root = Path(args.out_dir).resolve()
    items = build_items()
    if args.only:
        want = set(x.strip() for x in args.only.split(',') if x.strip())
        items = [it for it in items if it[0] in want]
    t0 = time.time(); done = 0
    jobs = [(*it, str(out_root)) for it in items]
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_one, j) for j in jobs]
        for f in as_completed(futs):
            sc, ok, msg = f.result(); done += 1
            if not ok:
                print('FAIL', sc, msg, flush=True); sys.exit(1)
            print(f'[{done}/{len(jobs)}] {sc} ok ({time.time()-t0:.1f}s)', flush=True)
    summarize(items, out_root)
