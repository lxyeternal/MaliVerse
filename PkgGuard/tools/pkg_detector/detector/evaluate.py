"""Measure the two-tier pipeline: Tier-1 rules (no training) + Tier-2 ML under
random / campaign-group / temporal splits, plus flag-rate on an independent holdout.

    python -m detector.evaluate --eco npm --mal m.jsonl --benign b1.jsonl b2.jsonl \
        [--ts npm_time.csv] [--holdout h.jsonl ...]

Campaign-group split: rows are grouped by a hash of their binarised behaviour signature so
near-duplicate campaign members never straddle train/test (random splits overstate recall).
"""
from __future__ import annotations
import argparse, hashlib, re
import numpy as np, pandas as pd
from sklearn.model_selection import StratifiedKFold, GroupKFold
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score

from . import rules as R
from .model import train as train_model, semantic_columns
from .typosquat import Typo


def _prf(y, p):
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, average='binary', zero_division=0)
    return dict(P=pr, R=rc, F1=f1, FP=int(((p == 1) & (y == 0)).sum()), FN=int(((p == 0) & (y == 1)).sum()))


def _add_typo(df, eco):
    T = Typo(eco); cache = {}
    def tf(n):
        if n not in cache: cache[n] = T.feats(n)
        return cache[n]
    return pd.concat([df, pd.DataFrame([tf(n) for n in df.package], index=df.index)], axis=1)


def _load(paths, eco, label=None):
    df = pd.concat([pd.read_json(p, lines=True) for p in paths], ignore_index=True)
    df = df[df.get('meta_read_error', 0).fillna(0) == 0].copy()
    if label is not None: df['label'] = label
    return _add_typo(df, eco)


def _groups(df):
    cols = [c for c in df.columns if re.match(r'^(cap_|inst_|flow_|hook_|rec_|top_|str_(?!n_|max))', c)]
    B = (df[cols].fillna(0).values > 0).astype(np.uint8)
    return np.array([hashlib.md5(r.tobytes()).hexdigest()[:12] for r in B])


def main(argv=None):
    ap = argparse.ArgumentParser(prog='detector.evaluate')
    ap.add_argument('--eco', choices=['pypi', 'npm'], required=True)
    ap.add_argument('--mal', nargs='+', required=True)
    ap.add_argument('--benign', nargs='+', required=True)
    ap.add_argument('--ts', default=None, help='npm malware_time.csv for temporal split')
    ap.add_argument('--holdout', nargs='*', default=[])
    ap.add_argument('--thresholds', nargs='+', type=float, default=[0.8, 0.9, 0.95])
    a = ap.parse_args(argv)

    mal = _load(a.mal, a.eco, 1); ben = _load(a.benign, a.eco, 0)
    df = pd.concat([mal, ben], ignore_index=True).reset_index(drop=True)
    y = df.label.values.astype(int)
    print(f'== {a.eco}: {len(df)} ({y.sum()} malicious / {(y==0).sum()} benign)')

    if a.ts:
        t = pd.read_csv(a.ts); t['key'] = t.package_name.str.replace('/', '##') + '@' + t.version.astype(str)
        tm = dict(zip(t.key, t.timestamp))
        df['ts'] = (df.package + '@' + df.version.astype(str)).map(tm)

    # ---- Tier-1 rules
    fired = df.apply(lambda r: bool(R.fired(r.to_dict(), a.eco)), axis=1).values
    print('\n-- Tier-1 block rules (no training) --', _prf(y, fired.astype(int)),
          f'benign_FPR={((fired)&(y==0)).sum()/(y==0).sum():.4%}')

    cols = semantic_columns(list(df.columns))
    X = df[cols].fillna(0).astype(float).values
    groups = _groups(df)
    print(f'   {len(cols)} semantic features; distinct behaviour signatures: mal={len(set(groups[y==1]))} ben={len(set(groups[y==0]))}')

    def cv_scores(split):
        s = np.zeros(len(df))
        for tr, te in split:
            m = train_model(df.iloc[tr]); s[te] = m.booster.predict(X[te])
        return s

    protos = {'random': StratifiedKFold(5, shuffle=True, random_state=0).split(X, y),
              'campaign-group': GroupKFold(5).split(X, y, groups)}
    for name, split in protos.items():
        s = cv_scores(list(split))
        print(f'\n-- Tier-2 [{name}] + Tier-1 --')
        for thr in a.thresholds:
            pred = fired | (s >= thr)
            print(f'   thr={thr:.2f}', _prf(y, pred.astype(int)), f'benign_FPR={((pred)&(y==0)).sum()/(y==0).sum():.4%}')

    if a.ts and (df.ts.notna().any()):
        ts = df.ts.fillna('').astype(str)
        mal_old = (y == 1) & (ts < '2023') & (ts != ''); mal_new = (y == 1) & (ts >= '2023')
        rng = np.random.RandomState(0); bi = np.where(y == 0)[0]; rng.shuffle(bi)
        tr = np.concatenate([np.where(mal_old)[0], bi[:len(bi)//2]]); te = np.concatenate([np.where(mal_new)[0], bi[len(bi)//2:]])
        m = train_model(df.iloc[tr]); s = m.booster.predict(X[te]); yt = y[te]; ff = fired[te]
        print('\n-- Tier-2 [temporal train<=2022 / test 2023+] + Tier-1 --')
        for thr in a.thresholds:
            pred = ff | (s >= thr)
            print(f'   thr={thr:.2f}', _prf(yt, pred.astype(int)), f'benign_FPR={((pred)&(yt==0)).sum()/(yt==0).sum():.4%}')

    if a.holdout:
        H = _load(a.holdout, a.eco)
        for c in cols:
            if c not in H: H[c] = 0
        fh = H.apply(lambda r: bool(R.fired(r.to_dict(), a.eco)), axis=1).values
        m = train_model(df); sh = m.booster.predict(H[cols].fillna(0).astype(float).values)
        print(f'\n-- Independent holdout ({len(H)} assumed-benign new packages) --')
        print(f'   Tier-1 flags: {fh.sum()} ({fh.mean():.4%})')
        for thr in a.thresholds:
            q = (~fh) & (sh >= thr)
            print(f'   thr={thr:.2f}: block {fh.sum()} + review {q.sum()} = {(fh|q).sum()} ({(fh|q).mean():.4%})')
        H['tier1'] = fh; H['score'] = sh
        H.sort_values('score', ascending=False)[['package', 'version', 'score', 'tier1']].head(60)\
            .to_csv(f'holdout_flagged_{a.eco}.csv', index=False)
        print(f'   wrote holdout_flagged_{a.eco}.csv (top 60 by score for manual triage)')


if __name__ == '__main__':
    main()
