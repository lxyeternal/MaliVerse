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

# .pth is code: every line that starts with "import" runs at interpreter start-up. Four
# typosquat wheels (openaii, ollamaa, transfomers, langgrap) hid exec/subprocess in a
# *-setup.pth and were ALLOWed because nothing here ever read the file.
_CODE_EXT = ('.py', '.js', '.cjs', '.mjs', '.ts', '.json', '.cfg', '.toml', '.pth')
_SRC_KINDS = frozenset({'sensitive-path', 'sysinfo'})
_SINK_KINDS = frozenset({'network', 'ioc-domain', 'ip-url'})
_EXEC_KINDS = frozenset({'process-exec', 'dynamic-exec', 'download-exec'})
_LOADER_KINDS = frozenset({'decode', 'download-exec', 'dynamic-exec'})
_STEALTH_KINDS = frozenset({'hide-window', 'obfuscation', 'persistence'})
_REAL_CODE_EXT = ('.py', '.js', '.cjs', '.mjs', '.ts', '.pth')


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


# shape() runs on EVERY package (ALLOW included), so it has a hard cost budget. Without
# one it scanned every line of every code file with every indicator: 3.3x the cost of
# feature extraction, 183 s on a 35 MB npm tarball. The signal lives in small files
# (malicious median: 3 files), so large members are skipped, the per-package byte and
# time budgets are capped, and only the kinds the shape rules use are tested.
_SHAPE_MAX_MEMBER_BYTES = 300_000      # bigger = vendored/minified bundle: no per-file signal
_SHAPE_MAX_TOTAL_BYTES = 3_000_000
_SHAPE_MAX_FILES = 200
_SHAPE_TIME_BUDGET_S = 2.0
_SHAPE_KINDS = (_SRC_KINDS | _SINK_KINDS | _EXEC_KINDS | _LOADER_KINDS | _STEALTH_KINDS)
_SHAPE_INDICATORS = [(k, p) for k, p in INDICATORS if k in _SHAPE_KINDS]


def _iter_members(path, max_bytes):
    """Like _iter_files but yields (name, size, reader) so callers can skip before reading."""
    try:
        if path.endswith(('.tar.gz', '.tgz', '.tar.bz2', '.tar')) and tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t.getmembers():
                    if m.isfile() and m.name.endswith(_CODE_EXT):
                        yield m.name, m.size, (lambda m=m, t=t: t.extractfile(m).read())
        elif path.endswith(('.zip', '.whl', '.egg')) or zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.filename.endswith(_CODE_EXT):
                        yield i.filename, i.file_size, (lambda i=i, z=z: z.read(i))
    except Exception:
        return


def shape(path, max_bytes=_SHAPE_MAX_MEMBER_BYTES):
    """Same-file co-occurrence of indicator kinds — the signal that separates malware from
    feature-rich benign tools.

    Presence counts do not separate them (benign CLI packages that reach the analyst carry
    MORE sysinfo/network/exec indicators per package than malware). What does: a
    collection point and a network sink in the SAME file (19% of malicious evidence files
    vs 3% of benign), and a small package. Returns flat features for the rule layer; no
    IOC list is involved, so it survives infrastructure rotation.
    """
    import time as _time
    started = _time.time()
    per_file = {}
    n_code = 0
    scanned_bytes = 0
    truncated = 0
    for name, size, read in _iter_members(path, max_bytes):
        if name.endswith(_REAL_CODE_EXT):
            n_code += 1
        if size > max_bytes:
            continue
        if scanned_bytes + size > _SHAPE_MAX_TOTAL_BYTES or len(per_file) >= _SHAPE_MAX_FILES \
                or _time.time() - started > _SHAPE_TIME_BUDGET_S:
            truncated = 1
            continue                      # keep counting code files, stop scanning content
        try:
            src = read().decode('utf-8', 'ignore')
        except Exception:
            continue
        scanned_bytes += size
        kinds = set()
        for line in src.splitlines():
            probe = line[:400]
            for kind, pat in _SHAPE_INDICATORS:
                if kind in kinds:
                    continue
                if pat.search(probe):
                    kinds.add(kind)
            if len(kinds) == len(_SHAPE_KINDS):
                break
        if kinds:
            per_file[name] = kinds
    vals = list(per_file.values())
    def any_file(cond):
        return int(any(cond(k) for k in vals))
    return {
        'shape_n_code_files': n_code,
        'shape_src_sink_same': any_file(lambda k: k & _SRC_KINDS and k & _SINK_KINDS),
        'shape_sink_exec_same': any_file(lambda k: k & _SINK_KINDS and k & _EXEC_KINDS),
        'shape_src_sink_exec_same': any_file(lambda k: k & _SRC_KINDS and k & _SINK_KINDS and k & _EXEC_KINDS),
        'shape_loader_stealth_same': any_file(lambda k: len(k & _LOADER_KINDS) >= 2 and k & _STEALTH_KINDS),
        'shape_files_with_evidence': len(per_file),
        'shape_truncated': truncated,
        'shape_ms': int((_time.time() - started) * 1000),
    }
