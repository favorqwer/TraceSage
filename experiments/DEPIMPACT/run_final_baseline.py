#!/usr/bin/env python3
"""Run official DEPIMPACT on the 19 final-v1 scenarios (Sysdig 10 + DARPA E3 5 + DARPA E5 4).

Usage:
    python experiments/DEPIMPACT/run_final_baseline.py
    python experiments/DEPIMPACT/run_final_baseline.py --out-dir output/runs/engine/test
    python experiments/DEPIMPACT/run_final_baseline.py --only 1_Web_Exploit_Ransomware

Default output: output/experiment-runs/final-v1/depimpact-baseline/<场景>/
Each scenario directory contains baseline.json, groundtruth-eval.txt and score.json;
summary.json is written at the root.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJ = ROOT / 'experiments/DEPIMPACT'
DEFAULT_OUT = ROOT / 'output/experiment-runs/final-v1/depimpact-baseline'
CLASSES = PROJ / '.baseline-build-final' / 'classes'
JARS = [Path.home() / '.m2/repository' / p for p in [
    'org/jgrapht/jgrapht-core/1.1.0/jgrapht-core-1.1.0.jar',
    'org/jgrapht/jgrapht-ext/1.1.0/jgrapht-ext-1.1.0.jar',
    'org/jgrapht/jgrapht-io/1.1.0/jgrapht-io-1.1.0.jar',
    'com/fathzer/javaluator/3.0.3/javaluator-3.0.3.jar',
    'org/apache/commons/commons-jexl3/3.0/commons-jexl3-3.0.jar',
    'org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar',
    'org/apache/commons/commons-math3/3.6.1/commons-math3-3.6.1.jar',
    'guru/nidi/graphviz-java/0.18.1/graphviz-java-0.18.1.jar',
    'org/json/json/20180813/json-20180813.jar',
    'com/google/guava/guava/32.1.0-jre/guava-32.1.0-jre.jar',
    'junit/junit/4.13.2/junit-4.13.2.jar',
    'org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar']]
CP = ';'.join(str(p) for p in JARS)


def compile_java():
    CLASSES.mkdir(parents=True, exist_ok=True)
    srcs = sorted(str(p) for p in (PROJ / 'src/main/java').rglob('*.java')) + [str(PROJ / 'baseline/BaselineRunner.java')]
    r = subprocess.run(['javac', '-encoding', 'UTF-8', '-nowarn', '-d', str(CLASSES), '-cp', CP, *srcs],
                       cwd=str(PROJ), capture_output=True, text=True, encoding='utf-8', errors='replace')
    if r.returncode != 0:
        print('COMPILE FAIL', r.stderr[-1500:]); sys.exit(1)
    print('compiled official DEPIMPACT', flush=True)


def build_items():
    sysdig = json.load(open(ROOT / 'attack_graph/config/scenarios.json', encoding='utf-8'))['scenarios']
    darpa = json.load(open(ROOT / 'attack_graph/config/scenarios_darpa.json', encoding='utf-8'))['scenarios']
    items = []
    for sc, v in sysdig.items():
        p = v['poi']; args = []
        if p['kind'] == 'file':
            args = ['--poi-file', str(p['file_id']), '--poi-optype', str(p['syscall'])]
        elif p['kind'] == 'network':
            args = ['--poi-endpoints', str(p['network_id']), '--poi-optype', str(p['syscall'])]
        items.append((sc, 'sysdig', args, ROOT / f'groundtruth/sysdig/subgraph/{sc}.groundtruth.json'))
    for sc, v in darpa.items():
        p = v['poi']; args = []
        k = str(p.get('key')); kind = str(p['kind']).lower()
        if kind == 'file':
            args = ['--poi-file', k, '--poi-optype', str(p['syscall'])]
        elif kind == 'network':
            args = ['--poi-endpoints', k, '--poi-optype', str(p['syscall'])]
        elif kind == 'process':
            args = ['--poi-process', k, '--poi-optype', str(p['syscall'])]
        if p.get('event_id') is not None:
            args += ['--poi-event-id', str(p['event_id'])]
        ds = 'darpa-e3' if sc.startswith('E3_') else 'darpa-e5'
        items.append((sc, ds, args, ROOT / f'groundtruth/{ds}/{sc}.groundtruth.json'))
    return items


def run_one(args):
    sc, ds, poi_args, gt, out_root = args
    out = Path(out_root) / sc
    out.mkdir(parents=True, exist_ok=True)
    if (out / 'baseline.json').exists() and (out / 'score.json').exists():
        return sc, True, 'skip'
    cmd = ['java', '-cp', f'{CLASSES};{CP}', 'baseline.BaselineRunner', sc, str(out),
           '--tsg', str(ROOT / f'output/parser-v2/{sc}.tsg'), *poi_args]
    r = subprocess.run(cmd, cwd=str(PROJ), capture_output=True, text=True, encoding='utf-8', errors='replace')
    if r.returncode != 0:
        return sc, False, 'RUN ' + r.stdout[-400:] + r.stderr[-400:]
    s = subprocess.run([sys.executable, str(ROOT / 'tools/score_graph_product.py'), str(out / 'baseline.json'),
                        '--gt', str(gt), '--json-out', str(out / 'score.json')],
                       capture_output=True, text=True, encoding='utf-8', errors='replace')
    if s.returncode != 0:
        return sc, False, 'SCORE ' + s.stdout[-400:] + s.stderr[-400:]
    (out / 'groundtruth-eval.txt').write_text(s.stdout, encoding='utf-8')
    return sc, True, ''


def summarize(items, out_root):
    out_root = Path(out_root)
    datasets = ['sysdig', 'darpa-e3', 'darpa-e5']
    res = {'scoring_protocol': 'triplet-v1', 'method': 'DEPIMPACT', 'scenarios': {}, 'datasets': {}, 'merged': {}}
    for sc, ds, _, _ in items:
        f = out_root / sc / 'score.json'
        if not f.exists():
            continue
        t = json.load(open(f, encoding='utf-8'))['totals']
        res['scenarios'][sc] = {'dataset': ds, 'steps_hit': t['steps_hit'], 'steps_total': t['steps_total'],
                                'correct_edges': t['correct_edges'], 'reported_triples': t['reported_triples'],
                                'recall': round(t['recall_steps'], 6), 'precision': round(t['precision_edges'], 6)}
    for ds in datasets + ['all']:
        keys = [k for k, v in res['scenarios'].items() if ds == 'all' or v['dataset'] == ds]
        h = sum(res['scenarios'][k]['steps_hit'] for k in keys)
        tt = sum(res['scenarios'][k]['steps_total'] for k in keys)
        ce = sum(res['scenarios'][k]['correct_edges'] for k in keys)
        rt = sum(res['scenarios'][k]['reported_triples'] for k in keys)
        entry = {'scenarios': len(keys), 'steps_hit': h, 'steps_total': tt,
                 'recall': round(h / tt, 6) if tt else 0.0, 'correct_edges': ce,
                 'reported_triples': rt, 'precision': round(ce / rt, 6) if rt else 0.0}
        if ds == 'all':
            res['merged'] = entry
        else:
            res['datasets'][ds] = entry
    (out_root / 'summary.json').write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding='utf-8')
    m = res['merged']
    print(f"\nMERGED: R={m['steps_hit']}/{m['steps_total']} ({m['recall']*100:.2f}%), P={m['correct_edges']}/{m['reported_triples']} ({m['precision']*100:.2f}%)", flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out-dir', default=str(DEFAULT_OUT))
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--only', default=None, help='逗号分隔的场景名')
    ap.add_argument('--no-compile', action='store_true')
    args = ap.parse_args()
    out_root = Path(args.out_dir).resolve()
    items = build_items()
    if args.only:
        want = set(x.strip() for x in args.only.split(',') if x.strip())
        items = [it for it in items if it[0] in want]
    if not args.no_compile:
        compile_java()
    t0 = time.time(); done = 0
    jobs = [(*it, str(out_root)) for it in items]
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_one, j) for j in jobs]
        for f in as_completed(futs):
            sc, ok, msg = f.result(); done += 1
            if not ok:
                print('FAIL', sc, msg, flush=True); sys.exit(1)
            print(f'[{done}/{len(jobs)}] {sc} ok ({time.time()-t0:.1f}s)', flush=True)
    summarize(items, out_root)
