"""Parallel feature extraction over a directory tree of package archives -> JSONL.

    python -m detector.featurize <root> <out.jsonl> --eco pypi|npm --label 0|1

Layout is auto-walked: any *.tar.gz/*.tgz/*.whl/*.zip under <root> is one artifact; the
package name is the first path component under <root>, the version the second (matching the
name/version/file.ext registry layout).
"""
from __future__ import annotations
import argparse, json, os, signal, sys, time, multiprocessing as mp

from . import extract as extractor

_EXTS = ('.tar.gz', '.tgz', '.zip', '.whl', '.egg', '.tar.bz2')


class _TO(Exception):
    pass


def _alarm(*a):
    raise _TO()


def _job(args):
    root, path, eco, label = args
    rel = os.path.relpath(path, root).split(os.sep)
    pkg = rel[0] if rel else os.path.basename(path)
    ver = rel[1] if len(rel) > 2 else 'na'
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(120)
    try:
        _, f = extractor.extract(path, eco)
    except _TO:
        f = {'meta_read_error': 1, 'meta_exc': 'TIMEOUT'}
    except Exception as e:
        f = {'meta_read_error': 1, 'meta_exc': type(e).__name__}
    finally:
        signal.alarm(0)
    f = dict(f)
    f.update(package=pkg, version=ver, path=path, label=label)
    return f


def _walk(root):
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if fn.endswith(_EXTS):
                yield os.path.join(dp, fn)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='detector.featurize')
    ap.add_argument('root'); ap.add_argument('out')
    ap.add_argument('--eco', choices=['pypi', 'npm'], required=True)
    ap.add_argument('--label', type=int, default=0)
    ap.add_argument('--procs', type=int, default=min(48, os.cpu_count() or 8))
    a = ap.parse_args(argv)
    items = [(a.root, p, a.eco, a.label) for p in _walk(a.root)]
    print(f'{len(items)} artifacts -> {a.out}', flush=True)
    t = time.time(); n = 0
    with mp.Pool(a.procs) as pool, open(a.out, 'w') as fo:
        for i, r in enumerate(pool.imap_unordered(_job, items, chunksize=4)):
            fo.write(json.dumps(r) + '\n'); n += 1
            if i % 1000 == 0:
                print(i, round(time.time() - t), 's', flush=True)
    print(f'done {n} rows {round(time.time()-t)}s', flush=True)


if __name__ == '__main__':
    main()
