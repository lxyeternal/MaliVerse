#!/usr/bin/env python3
"""Deployment entry point: one package in, one JSON result out (with LLM reason).

    python detect.py <package-file> [--eco pypi|npm] [--no-llm] [--llm-config cfg.json]

Prints one JSON object to stdout. Exit code: 2 malicious(BLOCK), 1 malicious(REVIEW), 0 clean.
For batch use, pass a directory; prints one JSON object per line.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detector.api import analyze


def _targets(t):
    if os.path.isdir(t):
        for dp, _, fns in os.walk(t):
            for fn in fns:
                if fn.endswith(('.tar.gz', '.tgz', '.zip', '.whl', '.egg')):
                    yield os.path.join(dp, fn)
    else:
        yield t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('package', help='package archive, or a directory of archives')
    ap.add_argument('--eco', choices=['pypi', 'npm'], default=None)
    ap.add_argument('--no-llm', action='store_true', help='skip LLM reasoning (faster, no reason text)')
    ap.add_argument('--llm-config', default=None, help='path to LLM config json (default: auto-discover)')
    ap.add_argument('--no-llm-filter', action='store_true', help='keep LLM-cleared packages flagged (default: LLM filters them to FILTERED)')
    a = ap.parse_args()
    worst = 0
    for p in _targets(a.package):
        r = analyze(p, ecosystem=a.eco, llm=not a.no_llm, llm_config=a.llm_config, llm_filter=not a.no_llm_filter)
        print(json.dumps(r, ensure_ascii=False))
        worst = max(worst, {'ERROR': 0, 'ALLOW': 0, 'FILTERED': 0, 'REVIEW': 1, 'BLOCK': 2}.get(r['verdict'], 0))
    return worst


if __name__ == '__main__':
    sys.exit(main())
