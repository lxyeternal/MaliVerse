"""Train and persist the Tier-2 model from feature JSONL files.

    python -m detector.train --eco pypi --mal mal.jsonl --benign a.jsonl b.jsonl --out models/tier2_pypi

Adds typosquat features (needs top_pypi.json / top_npm.json) and drops unreadable rows.
"""
from __future__ import annotations
import argparse, os
import pandas as pd

from .model import train as train_model


def _load(paths, eco):
    frames = [pd.read_json(p, lines=True) for p in paths]
    df = pd.concat(frames, ignore_index=True)
    df = df[df.get('meta_read_error', 0).fillna(0) == 0].copy()
    from .typosquat import Typo
    T = Typo(eco); cache = {}

    def tf(n):
        if n not in cache:
            cache[n] = T.feats(n)
        return cache[n]
    tdf = pd.DataFrame([tf(n) for n in df.package], index=df.index)
    return pd.concat([df, tdf], axis=1)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='detector.train')
    ap.add_argument('--eco', choices=['pypi', 'npm'], required=True)
    ap.add_argument('--mal', nargs='+', required=True)
    ap.add_argument('--benign', nargs='+', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--estimators', type=int, default=500)
    a = ap.parse_args(argv)
    mal = _load(a.mal, a.eco); mal['label'] = 1
    ben = _load(a.benign, a.eco); ben['label'] = 0
    df = pd.concat([mal, ben], ignore_index=True)
    print(f'train {a.eco}: {len(mal)} malicious + {len(ben)} benign, {len(df)} total')
    m = train_model(df, n_estimators=a.estimators)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    m.save(a.out)
    print(f'saved {a.out}.lgb ({len(m.cols)} semantic features)')


if __name__ == '__main__':
    main()
