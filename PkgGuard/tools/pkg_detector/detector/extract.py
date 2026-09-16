"""Turn a package archive into a flat feature dict, for either ecosystem.

PyPI (.tar.gz / .zip / .whl) is handled in-process by features_py.extract.
npm (.tgz) is unpacked to a temp dir and handed to the acorn-based extractor in jsparse/.
"""
from __future__ import annotations
import json, os, subprocess, tarfile, tempfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))


def extract_pypi(path):
    from . import features_py
    return features_py.extract(path)


def extract_npm(path):
    d = tempfile.mkdtemp(prefix='detnpm_')
    try:
        with tarfile.open(path) as t:
            t.extractall(d, filter='data')
        r = subprocess.run(
            ['node', os.path.join(HERE, 'jsparse', 'extract.js'), d],
            capture_output=True, text=True, timeout=180)
        if r.returncode == 0 and r.stdout.strip():
            return json.loads(r.stdout)
        return {'meta_read_error': 1, 'meta_exc': (r.stderr or 'no output')[-200:]}
    except Exception as e:
        return {'meta_read_error': 1, 'meta_exc': type(e).__name__}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def guess_eco(path):
    if path.endswith('.tgz'):
        # npm tarballs contain a top-level package/ dir; PyPI sdists do not.
        try:
            with tarfile.open(path) as t:
                names = t.getnames()[:50]
            if any(n == 'package' or n.startswith('package/') for n in names):
                return 'npm'
        except Exception:
            pass
        return 'pypi'
    if path.endswith(('.tar.gz', '.tar.bz2', '.zip', '.whl', '.egg')):
        return 'pypi'
    return 'pypi'


def extract(path, eco=None):
    eco = eco or guess_eco(path)
    feats = extract_npm(path) if eco == 'npm' else extract_pypi(path)
    return eco, feats
