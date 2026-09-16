"""Locate concrete evidence (file:line:snippet) inside a package for why it was flagged.

This re-reads the archive and greps a curated set of indicator patterns, so a BLOCK/REVIEW
verdict comes with lines an analyst can act on instead of an opaque score.
"""
from __future__ import annotations
import json, os, re, tarfile, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
_PAT = {k: re.compile(v[4:], re.I) if v.startswith('(?i)') else re.compile(v)
        for k, v in json.load(open(os.path.join(HERE, 'patterns.json'))).items()}

INDICATORS = [
    ('install-hook',      re.compile(r'"(pre|post)?install"\s*:|cmdclass\s*=|\(install\)|\(develop\)|\(egg_info\)')),
    ('dynamic-exec',      re.compile(r'(?<![\w.])(exec|eval)\s*\(|new Function\s*\(|\bcompile\s*\(|__import__\s*\(')),
    ('process-exec',      re.compile(r'os\.system|subprocess\.|os\.popen|child_process|execSync|spawnSync|\bspawn\(')),
    ('network',           re.compile(r'urlopen|urlretrieve|requests\.(get|post)|socket\.|https?\.request|fetch\(|dns\.(resolve|lookup)|axios')),
    ('decode',            re.compile(r'b64decode|base64\.|fromhex|unhexlify|zlib\.decompress|Buffer\.from\([^)]*(base64|hex)|atob\(')),
    ('sysinfo',           _PAT['sysinfo_words']),
    ('sensitive-path',    _PAT['sensitive_path']),
    ('persistence',       _PAT['persistence']),
    ('hide-window',       _PAT['hide_window']),
    ('reverse-shell',     _PAT['reverse_shell']),
    ('ioc-domain',        _PAT['webhook_domains']),
    ('ip-url',            _PAT['ip_url']),
    ('download-exec',     _PAT['download_exec']),
    ('obfuscation',       re.compile(r'getattr\(\s*__builtins__|_0x[0-9a-f]{4,}|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}')),
]

_CODE_EXT = ('.py', '.js', '.cjs', '.mjs', '.ts', '.json', '.cfg', '.toml')


def _iter_files(path, max_bytes=1_000_000):
    try:
        if path.endswith(('.tar.gz', '.tgz', '.tar.bz2', '.tar')) and tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t.getmembers():
                    if m.isfile() and m.size < max_bytes and m.name.endswith(_CODE_EXT):
                        yield m.name, t.extractfile(m).read().decode('utf-8', 'ignore')
        elif path.endswith(('.zip', '.whl', '.egg')) or zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.file_size < max_bytes and i.filename.endswith(_CODE_EXT):
                        yield i.filename, z.read(i).decode('utf-8', 'ignore')
    except Exception:
        return


def collect(path, limit_per_kind=3, max_hits=25):
    """Return list of {kind, file, line, code}. Concrete, deduplicated, capped."""
    out, per = [], {}
    for name, src in _iter_files(path):
        lines = src.splitlines()
        for i, line in enumerate(lines, 1):
            if len(line) > 400:
                line_probe = line[:400]
            else:
                line_probe = line
            for kind, pat in INDICATORS:
                if per.get(kind, 0) >= limit_per_kind:
                    continue
                if pat.search(line_probe):
                    out.append({'kind': kind, 'file': name, 'line': i, 'code': line.strip()[:200]})
                    per[kind] = per.get(kind, 0) + 1
                    break
            if len(out) >= max_hits:
                return out
    return out
