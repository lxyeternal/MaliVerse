"""Two-tier scanner: BLOCK (rules) -> REVIEW (ML >= threshold) -> ALLOW.

    python -m detector.scan <package-file-or-dir> [--eco pypi|npm] [--threshold 0.9] [--json]

Exit code: 2 if any BLOCK, 1 if any REVIEW, 0 otherwise (useful in CI/registry gates).
"""
from __future__ import annotations
import argparse, json, os, sys

from . import extract as extractor
from . import rules as R
from . import evidence as ev
from .model import Tier2

HERE = os.path.dirname(os.path.abspath(__file__))
MODELS = os.path.join(os.path.dirname(HERE), 'models')
DEFAULT_THRESHOLDS = {'pypi': 0.90, 'npm': 0.90}
_MODEL_CACHE = {}


def _model(eco):
    if eco not in _MODEL_CACHE:
        p = os.path.join(MODELS, f'tier2_{eco}')
        _MODEL_CACHE[eco] = Tier2.load(p) if os.path.exists(p + '.lgb') else None
    return _MODEL_CACHE[eco]


def scan_file(path, eco=None, threshold=None, with_evidence=True, llm_cfg=None, llm_gray=0.1, llm_all=False, llm_filter=False):
    eco, feats = extractor.extract(path, eco)
    threshold = threshold if threshold is not None else DEFAULT_THRESHOLDS.get(eco, 0.9)
    res = {'path': path, 'eco': eco,
           'package': feats.get('package') or os.path.basename(path)}
    if feats.get('meta_read_error'):
        res.update(verdict='ERROR', reason=feats.get('meta_exc', 'unreadable'))
        return res
    fired = R.fired(feats, eco)
    if fired:
        res.update(verdict='BLOCK', score=1.0,
                   rules=[{'id': k, 'why': R.RULE_DESC.get(k, k)} for k in fired])
    else:
        m = _model(eco)
        score = m.predict_one(feats) if m else 0.0
        res['score'] = round(score, 4)
        rev = R.review_fired(feats, eco)
        if score >= threshold:
            res['verdict'] = 'REVIEW'
        elif rev:
            res['verdict'] = 'REVIEW'
            res['review_rules'] = [{'id': k, 'why': R.RULE_DESC.get(k, k)} for k in rev]
        else:
            res['verdict'] = 'ALLOW'
    # evidence for anything not cleanly allowed
    need_ev = res['verdict'] in ('BLOCK', 'REVIEW') or (llm_cfg and res.get('score', 0) >= llm_gray)
    evd = ev.collect(path) if (with_evidence and need_ev) else None
    if evd is not None:
        res['evidence'] = evd
    # Tier-3 LLM explanation: every flagged package (BLOCK/REVIEW) + optional gray zone (or all).
    # It always explains (which file, which lines, why). With llm_filter it may also downgrade a
    # flag the LLM confidently judges benign (verdict -> FILTERED), for FP reduction.
    if llm_cfg is not None:
        run_llm = llm_all or res['verdict'] in ('BLOCK', 'REVIEW') or res.get('score', 0) >= llm_gray
        if run_llm:
            from . import llm as _llm
            if evd is None:
                evd = ev.collect(path)
            lm = _llm.explain(path, eco, res['verdict'], res.get('score', 1.0),
                              [r['id'] for r in res.get('rules', [])], feats, llm_cfg, ev=evd)
            res['llm'] = lm
            if (llm_filter and res['verdict'] in ('BLOCK', 'REVIEW')
                    and lm.get('is_malicious') is False and lm.get('confidence', 0) >= 0.8):
                res['verdict_before_llm'] = res['verdict']
                res['verdict'] = 'FILTERED'   # LLM confidently cleared it; drop from the queue
    return res


def _iter_targets(target):
    if os.path.isdir(target):
        for dp, _, fns in os.walk(target):
            for fn in fns:
                if fn.endswith(('.tar.gz', '.tgz', '.zip', '.whl', '.egg')):
                    yield os.path.join(dp, fn)
    else:
        yield target


def main(argv=None):
    ap = argparse.ArgumentParser(prog='detector.scan')
    ap.add_argument('target', help='package archive, or a directory of archives')
    ap.add_argument('--eco', choices=['pypi', 'npm'], default=None)
    ap.add_argument('--threshold', type=float, default=None)
    ap.add_argument('--json', action='store_true', help='JSON lines output')
    ap.add_argument('--no-evidence', action='store_true')
    ap.add_argument('--llm', nargs='?', const='', default=None,
                    help='LLM explanation for flagged packages; optional path to llm config json')
    ap.add_argument('--llm-gray', type=float, default=0.1,
                    help='also LLM-analyze packages with ML score >= this (gray zone; default 0.1)')
    ap.add_argument('--llm-all', action='store_true', help='LLM-analyze every package, including ALLOW')
    ap.add_argument('--llm-filter', action='store_true', help='let a confident LLM benign verdict downgrade a BLOCK/REVIEW to FILTERED')
    a = ap.parse_args(argv)

    llm_cfg = None
    if a.llm is not None:
        from . import llm as _llm
        llm_cfg = _llm.load_config(a.llm or None)

    worst = 0
    order = {'ERROR': -1, 'ALLOW': 0, 'REVIEW': 1, 'BLOCK': 2}
    for path in _iter_targets(a.target):
        r = scan_file(path, a.eco, a.threshold, with_evidence=not a.no_evidence,
                      llm_cfg=llm_cfg, llm_gray=a.llm_gray, llm_all=a.llm_all, llm_filter=a.llm_filter)
        worst = max(worst, order.get(r['verdict'], 0))
        if a.json:
            print(json.dumps(r))
        else:
            _print_human(r)
    return worst


def _print_human(r):
    icon = {'BLOCK': '⛔', 'REVIEW': '⚠️ ', 'ALLOW': '✅', 'ERROR': '❓', 'FILTERED': '🟡'}.get(r['verdict'], '')
    head = f"{icon} {r['verdict']:6s} [{r['eco']}] {r['package']}"
    if 'score' in r and r['verdict'] != 'BLOCK':
        head += f"  score={r['score']}"
    print(head)
    for rule in r.get('rules', []):
        print(f"    rule {rule['id']}: {rule['why']}")
    for e in r.get('evidence', [])[:8]:
        print(f"      {e['kind']:14s} {e['file']}:{e['line']}  {e['code']}")
    lm = r.get('llm')
    if lm and not lm.get('error'):
        print(f"    LLM: {lm.get('summary', '')}  (malicious={lm.get('is_malicious')}, conf={lm.get('confidence')})")
        for mf in lm.get('malicious_files', [])[:6]:
            print(f"      → {mf.get('file')}:{mf.get('lines','')}  [{mf.get('behavior','')}] {mf.get('why','')}")
        if lm.get('false_positive_reason'):
            print(f"      (likely FP: {lm['false_positive_reason']})")
    elif lm and lm.get('error'):
        print(f"    LLM error: {lm['error']}")
    if r['verdict'] == 'ERROR':
        print(f"    {r.get('reason')}")


if __name__ == '__main__':
    sys.exit(main())
