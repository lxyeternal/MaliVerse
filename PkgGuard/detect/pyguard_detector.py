"""PyGuard v2 — pkg-detector static tiers + the legacy PyGuard LLM+RAG analyst.

Pipeline (unchanged from pkg-detector, see tools/pkg_detector/README.md):

    archive → ① AST feature extraction → ② BLOCK rules → ③ LightGBM + REVIEW rules
            → ALLOW  : benign, no LLM
            → BLOCK / REVIEW : Tier-3 analyst  →  reason + may clear a REVIEW (FILTERED)

The ONLY thing swapped is the Tier-3 analyst: pkg-detector's ``detector.llm.explain``
(a single chat completion over the suspicious files) is replaced by the legacy PyGuard
pipeline (``core.package_analyzer.PackageAnalyzer``: README understanding → LLM code
slicing → API triple modelling → dual-similarity RAG judgement).  The REVIEW-only filter
policy (confidence >= 0.85) and "BLOCK is never overturned" are pkg-detector's own logic
in ``detector/api.py`` and are not modified.  File selection follows pkg-detector's
evidence ranking but hands over up to 10 files and adds the entry points (index.js,
package.json main/bin) — see _select_files.

Mapping legacy PyGuard output onto the analyst contract expected by ``detector/api.py``:

    is_malicious      ← PackageAnalysisResult.is_package_malicious
    confidence        ← malicious: max FileAnalysisResult.max_confidence (legacy formula)
                        benign: 1.0 when every analysed slice is benign and no LLM stage
                        failed (legacy formula caps ~0.8, below the 0.85 filter gate)
    malicious_files[] ← one entry per malicious slice (file, behaviour, explanation)
    summary           ← package-level sentence built from the slice explanations
    error             ← set when any LLM stage failed and nothing malicious was found,
                        so api.py keeps the static verdict instead of clearing it

The tool result stored in ``pyguard_details.report`` keeps the legacy
``PackageAnalysisResult`` shape at the top level (the frontend renders it) and adds a
``static_detector`` block with pkg-detector's verdict / score / rules / evidence.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import zipfile
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from loguru import logger

from configs.config import PyGuardConfig

PKG_DETECTOR_DIR = PyGuardConfig.PKG_DETECTOR_DIR

# File-selection limits. pkg-detector's own analyst used max 5 files (detector/llm.py:
# select_files); for the legacy analyzer we hand over up to 10 and also pull in the
# package entry points, so a payload in the main module is not missed.
_MAX_FILES = 10
_MAX_MEMBER_BYTES = 200_000
_MANIFESTS = ('setup.py', 'package.json', 'index.js')

# Files above _MAX_MEMBER_BYTES used to be dropped outright. When the dropped file was
# the one carrying the static evidence the analyst had nothing to look at and the whole
# package came back as flag 3 — 259 of the last 300 pyguard errors, every one of them
# npm, because npm ships bundled dist/*.js while pypi ships source. Instead of skipping
# them we now hand the analyst an EXCERPT built around the evidence lines: the suspicious
# code still gets reviewed, and a 4 MB minified bundle does not blow up the token bill.
_SLICE_CONTEXT_LINES = 120          # lines kept either side of an evidence line
_SLICE_CHARS_AROUND = 4_000         # chars kept either side inside one minified mega-line
_SLICE_BUDGET_BYTES = 150_000       # total excerpt size, stays under the full-file cap
_SLICE_SCAN_BYTES = 16 * 1024 * 1024  # do not read a member larger than this to slice it
_COMMENT_PREFIX = {'.py': '#', '.rb': '#', '.sh': '#', '.pl': '#'}

# Static (AST) slicing replaces the LLM slicing round-trip; set PYGUARD_STATIC_SLICING=0
# to go back to sending whole files to the slicing model.
_STATIC_SLICING = os.getenv('PYGUARD_STATIC_SLICING', '1') not in ('0', 'false', 'False')

# Analysis of the last analysed archive, handed from the analyst hook back to run_pyguard()
# (detector/api.py only keeps a few fields of the analyst's reply, not the full object).
_LAST_ANALYSIS: Dict[str, Dict[str, Any]] = {}


# --------------------------------------------------------------------------- imports

def _load_pkg_detector():
    p = str(PKG_DETECTOR_DIR)
    if p not in sys.path:
        sys.path.insert(0, p)
    import detector.api as api          # noqa: WPS433
    import detector.llm as llm          # noqa: WPS433
    import detector.evidence as evidence  # noqa: WPS433
    return api, llm, evidence


# --------------------------------------------------------------------------- archive helpers

def _all_names(path: str) -> List[str]:
    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                return t.getnames()
        with zipfile.ZipFile(path) as z:
            return z.namelist()
    except Exception:
        return []


_INSTALL_HOOKS = ('preinstall', 'install', 'postinstall')


def _execution_roles(path: str, names: List[str]) -> Dict[str, str]:
    """Which selected files RUN, and when — the fact the judge was never told.

    Every one of the OSV-listed npm packages the analyst cleared on 2026-09-21 put its
    payload in the file a `postinstall` hook runs, and that file was selected and ranked
    first: the judge read the collect-and-send code and called it benign. Shown as
    ordinary source it is ordinary — `process.env`, an HTTPS request. What makes it
    malware is that npm executes it on `npm install`, before the user runs anything, and
    nothing in the prompt said so.

    Returns {file: role} for install-hook targets, package entry points and setup.py.
    """
    roles: Dict[str, str] = {}
    pj = next((n for n in names if os.path.basename(n) == 'package.json' and n.count('/') <= 1), None)
    if pj:
        try:
            if tarfile.is_tarfile(path):
                with tarfile.open(path) as t:
                    raw = t.extractfile(t.getmember(pj)).read()
            else:
                with zipfile.ZipFile(path) as z:
                    raw = z.read(pj)
            meta = json.loads(raw.decode('utf-8', 'ignore'))
        except Exception:
            meta = {}
        scripts = meta.get('scripts') or {}
        prefix = pj[: -len('package.json')]
        for hook in _INSTALL_HOOKS:
            cmd = scripts.get(hook)
            if not isinstance(cmd, str):
                continue
            for ref in re.findall(r'[\w./@-]+\.[cm]?js\b', cmd):
                ref = ref.lstrip('./')
                for n in names:
                    if n == prefix + ref or n.endswith('/' + ref) or os.path.basename(n) == os.path.basename(ref):
                        roles[n] = f'run automatically by the npm "{hook}" script'
                        break
        # The declared entry points run whenever anything imports or invokes the package.
        # Weaker than an install hook, but still "this executes for the user", which is the
        # distinction the judge needs.
        for ref in _npm_entry_points(path, names):
            roles.setdefault(ref, "the package's declared entry point, loaded whenever the "
                                  "package is imported or its command is run")
    for n in names:
        if os.path.basename(n) == 'setup.py' and n.count('/') <= 1:
            roles.setdefault(n, 'run automatically when the package is installed from source')
        elif os.path.basename(n) == '__init__.py' and n.count('/') <= 2:
            roles.setdefault(n, "the package's import entry point, executed as soon as the "
                                "package is imported")
    return roles


def _npm_entry_points(path: str, names: List[str]) -> List[str]:
    """Files referenced by the top-level package.json ``main`` / ``bin`` fields."""
    pj = next((n for n in names if os.path.basename(n) == 'package.json' and n.count('/') <= 1), None)
    if not pj:
        return []
    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                raw = t.extractfile(t.getmember(pj)).read()
        else:
            with zipfile.ZipFile(path) as z:
                raw = z.read(pj)
        meta = json.loads(raw.decode('utf-8', 'ignore'))
    except Exception:
        return []
    refs: List[str] = []
    main = meta.get('main')
    if isinstance(main, str):
        refs.append(main)
    b = meta.get('bin')
    if isinstance(b, str):
        refs.append(b)
    elif isinstance(b, dict):
        refs.extend(v for v in b.values() if isinstance(v, str))
    root = pj.rsplit('/', 1)[0] + '/' if '/' in pj else ''
    out: List[str] = []
    for r in refs:
        r = r.lstrip('./')
        for cand in (root + r, root + r + '.js', root + r + '/index.js'):
            if cand in names and cand not in out:
                out.append(cand)
                break
    return out



def _max_files() -> int:
    """Files handed to the analyst per package — a cost knob
    (settings.detection_tools.pyguard_slicing.max_files, default _MAX_FILES)."""
    try:
        from runtime_config import get_section
        v = ((get_section('detection_tools', {}) or {}).get('pyguard_slicing') or {}).get('max_files')
        if v:
            return max(1, int(v))
    except Exception:
        pass
    return _MAX_FILES


_MAX_ANCILLARY = 2      # slots an analyst budget may spend on tests/examples/docs

_ANCILLARY_DIRS = frozenset({
    'test', 'tests', 'testing', '__tests__', 'spec', 'specs', 'example', 'examples',
    'sample', 'samples', 'demo', 'demos', 'doc', 'docs', 'documentation', 'benchmark',
    'benchmarks', 'fixtures', 'fixture', 'e2e', '__mocks__', 'mocks',
})
_ANCILLARY_FILE = re.compile(
    r'(^|/)(test_[^/]+|conftest)\.py$|[._-](test|spec)\.[cm]?[jt]sx?$|(^|/)example[^/]*\.[a-z]+$',
    re.IGNORECASE)


def _is_ancillary(name: str) -> int:
    """1 for files that ship with a package but never run for its users."""
    parts = name.split('/')
    if any(p.lower() in _ANCILLARY_DIRS for p in parts[:-1]):
        return 1
    return 1 if _ANCILLARY_FILE.search(name) else 0


def _select_files(path: str, ev: List[Dict[str, Any]]) -> Tuple[List[str], Optional[str]]:
    """Files handed to the legacy analyzer: evidence-bearing files ranked by hit count
    (pkg-detector's ranking), then the top-level manifests / entry points
    (setup.py, package.json, index.js, and whatever package.json ``main``/``bin`` point
    at), capped at _MAX_FILES.  Returns (ranked, readme) where readme is the shallowest
    README.md (needed by legacy PyGuard's package-understanding step; not counted
    against the cap)."""
    by_file: Dict[str, int] = {}
    for e in ev:
        by_file[e['file']] = by_file.get(e['file'], 0) + 1
    # Rank shipping code above examples/tests/docs. Hit count alone let a package's own
    # example file win the budget: pyjstat-smooth 2.5.1 was cleared on
    # `examples/example.py` fetching a public dataset while the obfuscated import-time
    # payload sat in the library module. Ancillary files are demoted, never dropped, so a
    # payload hidden in tests/ is still analysed when there is room for it.
    ranked = sorted(by_file, key=lambda f: (_is_ancillary(f), -by_file[f], f))
    names = _all_names(path)
    for manifest in _MANIFESTS:
        for n in names:
            if os.path.basename(n) == manifest and n.count('/') <= 1 and n not in ranked:
                ranked.append(n)
                break
    for entry in _npm_entry_points(path, names):
        if entry not in ranked:
            ranked.append(entry)
    # Spend the budget on code that runs. pyjstat-smooth filled 5 of its 8 slots with
    # vendored JS under docs/build/html/_static; every one of those is an analyst call
    # that can only ever come back benign, and a benign file is what the judge then
    # reports. At most `_MAX_ANCILLARY` non-shipping files, and only once the shipping
    # ones are in.
    shipping = [f for f in ranked if not _is_ancillary(f)]
    ancillary = [f for f in ranked if _is_ancillary(f)]
    ranked = (shipping + ancillary[:_MAX_ANCILLARY])[:_max_files()]
    readmes = [n for n in names if os.path.basename(n).lower() == 'readme.md']
    readme = min(readmes, key=lambda n: n.count('/')) if readmes else None
    return ranked, readme


def _safe_join(root: Path, member: str) -> Optional[Path]:
    dest = (root / member.lstrip('/')).resolve()
    try:
        dest.relative_to(root.resolve())
    except ValueError:
        return None
    return dest



def _merge_ranges(ranges: List[tuple]) -> List[tuple]:
    """Merge overlapping/adjacent (start, end) line ranges, 1-based inclusive."""
    out: List[tuple] = []
    for start, end in sorted(ranges):
        if out and start <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def _evidence_excerpt(raw: bytes, hits: List[dict], name: str) -> Optional[str]:
    """Build an excerpt of an oversized file around the static detector's evidence.

    hits are the evidence records for this file ({'line', 'code', ...}). Returns None
    when nothing usable could be cut, in which case the caller skips the file as before.
    """
    if not hits:
        return None
    try:
        text = raw.decode('utf-8', errors='ignore')
    except Exception:
        return None
    lines = text.splitlines()
    if not lines:
        return None

    by_line = {}
    for h in hits:
        try:
            ln = int(h.get('line') or 0)
        except (TypeError, ValueError):
            continue
        if 1 <= ln <= len(lines):
            by_line.setdefault(ln, h.get('code') or '')
    if not by_line:
        return None

    ranges = _merge_ranges([(max(1, ln - _SLICE_CONTEXT_LINES),
                             min(len(lines), ln + _SLICE_CONTEXT_LINES)) for ln in by_line])

    prefix = _COMMENT_PREFIX.get(os.path.splitext(name)[1].lower(), '//')
    parts = [f"{prefix} excerpt of {os.path.basename(name)} "
             f"({len(raw)} bytes, {len(lines)} lines) around static-detector evidence"]
    used = len(parts[0])
    for start, end in ranges:
        if used >= _SLICE_BUDGET_BYTES:
            break
        for idx in range(start - 1, end):
            line = lines[idx]
            # A minified bundle can be one line of megabytes: centre on the matched
            # snippet instead of taking the whole line.
            if len(line) > 2 * _SLICE_CHARS_AROUND:
                code = (by_line.get(idx + 1) or '').strip()
                centre = line.find(code[:80]) if code else -1
                if centre < 0:
                    centre = 0
                line = line[max(0, centre - _SLICE_CHARS_AROUND):centre + _SLICE_CHARS_AROUND]
            if used + len(line) + 1 > _SLICE_BUDGET_BYTES:
                break
            parts.append(line)
            used += len(line) + 1
    return "\n".join(parts) + "\n" if len(parts) > 1 else None

def _extract_members(path: str, wanted: List[str], dst: Path,
                     ev: Optional[List[dict]] = None) -> tuple:
    """Extract only ``wanted`` members (size-capped, path-traversal safe) into dst.

    A member over _MAX_MEMBER_BYTES is not dropped any more: if the static detector
    reported evidence in it, an excerpt around those lines is written in its place.
    Returns (written, excerpted).
    """
    want = set(wanted)
    hits_by_file: dict = {}
    for e in (ev or []):
        hits_by_file.setdefault(e.get('file'), []).append(e)
    written: List[str] = []
    excerpted: List[str] = []

    # With static slicing on, a big file is NOT pre-trimmed: the AST slicer reduces it
    # itself, and it must see the whole file to resolve a dependency that lives far from
    # the evidence line. Pre-trimming would also renumber the lines the evidence refers
    # to, so the slicer would seed on the wrong statements. The byte excerpt stays as the
    # fallback for the LLM-slicing path (and for files too big to parse at all).
    whole_file_limit = _SLICE_SCAN_BYTES if _STATIC_SLICING else _MAX_MEMBER_BYTES

    def _place(name: str, size: int, read_bytes) -> None:
        """Write a member whole, or as an evidence excerpt when it is oversized."""
        dest = _safe_join(dst, name)
        if dest is None:
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        if size < whole_file_limit:
            dest.write_bytes(read_bytes())
            written.append(name)
            return
        if name not in hits_by_file or size > _SLICE_SCAN_BYTES:
            return
        excerpt = _evidence_excerpt(read_bytes(), hits_by_file[name], name)
        if not excerpt:
            return
        dest.write_text(excerpt, encoding='utf-8')
        written.append(name)
        excerpted.append(name)

    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t.getmembers():
                    if m.isfile() and m.name in want:
                        _place(m.name, m.size, lambda m=m: t.extractfile(m).read())
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.filename in want:
                        _place(i.filename, i.file_size, lambda i=i: z.read(i))
    except Exception:
        pass
    return written, excerpted


# --------------------------------------------------------------------------- legacy PyGuard


# Lines that are pure structure/punctuation and may legitimately appear in a slice without a
# character-exact match in the source (closing brackets, decorators re-indented, etc.).
_TRIVIAL_LINE = re.compile(r'^[\s\)\]\}\,;:]*$')
_FABRICATION_DROP_RATIO = 0.30


def _norm_line(line: str) -> str:
    # whitespace- and quote-style-insensitive (models freely swap ' and ")
    return re.sub(r'\s+', '', line).replace('"', "'")


def _drop_fabricated_lines(file_path: str, slices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep only lines that exist verbatim in the source file.

    The slicing prompt asks the LLM for complete, executable fragments; some models
    "complete" a slice by inventing example usage (e.g. a call with an attacker URL) that
    is not in the file, and the judge then flags code that does not exist. Any slice line
    not found in the source (whitespace-insensitive) is removed; if more than
    _FABRICATION_DROP_RATIO of a slice's non-trivial lines were invented the slice is
    discarded. Counts are recorded on the slice for the report."""
    try:
        src = Path(file_path).read_text(encoding='utf-8', errors='ignore')
    except Exception:
        return slices
    src_lines = {_norm_line(l) for l in src.splitlines() if l.strip()}
    src_norm = _norm_line(src)
    kept: List[Dict[str, Any]] = []
    for sl in slices or []:
        if not isinstance(sl, dict):
            continue
        code = str(sl.get('code') or '')
        out_lines, checked, removed = [], 0, []
        for line in code.splitlines():
            if not line.strip() or _TRIVIAL_LINE.match(line):
                out_lines.append(line)
                continue
            n = _norm_line(line)
            # exact line match, or the line is a fragment of a longer source line (joined/split lines)
            if n in src_lines or (len(n) >= 12 and n in src_norm):
                out_lines.append(line)
            else:
                removed.append(line.strip()[:120])
            checked += 1
        if checked and len(removed) / checked > _FABRICATION_DROP_RATIO:
            print(f"[pyguard-v2] dropping fabricated slice {sl.get('slice_id')} in {os.path.basename(file_path)}: "
                  f"{len(removed)}/{checked} lines not in source, e.g. {removed[:2]}")
            continue
        if removed:
            print(f"[pyguard-v2] removed {len(removed)} fabricated line(s) from {sl.get('slice_id')} in "
                  f"{os.path.basename(file_path)}: {removed[:3]}")
            sl['code'] = '\n'.join(out_lines)
            sl['fabricated_lines_removed'] = removed
        kept.append(sl)
    return kept

_SLICER_PATCHED = False


def _patch_slicer_to_raise():
    """Make a failed LLM slicing stage raise instead of silently yielding zero slices.

    core.code_slicer.LLMBasedSlicing.slice() swallows parse/transport failures and returns
    an empty slice list, which PackageAnalyzer scores as a benign file. Here a benign file
    can become a FILTERED verdict, so an LLM outage must surface as an error instead. The
    raised exception is caught per file by _analyze_file_core() and lands in
    FileAnalysisResult.error — which also survives the process pool, unlike in-memory
    bookkeeping, so the legacy 5-worker parallelism is kept as-is."""
    global _SLICER_PATCHED
    if _SLICER_PATCHED:
        return
    from core.code_slicer import LLMBasedSlicing
    original = LLMBasedSlicing.slice

    def slice_or_raise(self, file_path: str):
        out = original(self, file_path)
        summary = str(out.analysis_summary or '')
        if summary.startswith(('Failed to parse', 'Error:')):
            raise RuntimeError(f'LLM slicing failed: {summary[:200]}')
        out.slices = _drop_fabricated_lines(file_path, out.slices)
        return out

    LLMBasedSlicing.slice = slice_or_raise
    _SLICER_PATCHED = True


_LLM_RETRY_PATCHED = False


def _patch_llm_retry(max_retries: int = 1):
    """Retry an LLM call whose HTTP reply was 200 but whose content is empty or not JSON.

    Reasoning models (glm-5.3-flash) sometimes spend the whole output budget thinking and
    return an empty/truncated body; the legacy client treats that as a successful call.
    Every legacy stage expects JSON, so one blank reply used to fail the whole file and
    (by the fail-safe rule) block a REVIEW from ever being cleared. Retrying once recovers
    most of these at the cost of one extra call."""
    global _LLM_RETRY_PATCHED
    if _LLM_RETRY_PATCHED:
        return
    from utils.llm_client import LLMAgent
    original = LLMAgent.perform_query

    def _usable(out) -> bool:
        if isinstance(out, dict):
            return bool(out)
        if not isinstance(out, str) or not out.strip():
            return False
        return LLMAgent.loads_lenient(out) is not None

    def perform_query_with_retry(self, *args, **kwargs):
        out = original(self, *args, **kwargs)
        attempt = 0
        while not _usable(out) and attempt < max_retries:
            attempt += 1
            print(f"[pyguard-v2] LLM reply empty/non-JSON, retry {attempt}/{max_retries}")
            out = original(self, *args, **kwargs)
        return out

    LLMAgent.perform_query = perform_query_with_retry
    _LLM_RETRY_PATCHED = True


def _run_legacy_pyguard(workdir: Path, eco: str, ev: Optional[List[dict]] = None,
                        roles: Optional[Dict[str, str]] = None):
    from core.package_analyzer import PackageAnalyzer
    from core.code_slicer import CodeSlicer

    _patch_slicer_to_raise()
    _patch_llm_retry()

    slicer = None
    slicing_spec = None
    if _STATIC_SLICING:
        try:
            from core.static_slicer import HybridSlicing
            seed_map: Dict[str, List[int]] = {}
            for e in (ev or []):
                name, line = e.get('file'), e.get('line')
                if name and isinstance(line, int):
                    seed_map.setdefault(name, []).append(line)
            # Slicing is a dependency problem, so it is solved statically: the analyst
            # receives the evidence statement plus what it reads and what guards it,
            # instead of the whole file going into a slicing prompt.
            slicer = CodeSlicer(HybridSlicing(seed_map=seed_map, workdir=str(workdir)))
            # File analysis runs in a process pool, and a slicer object cannot cross that
            # boundary — the configuration has to travel with each task instead.
            slicing_spec = {'engine': 'static', 'seed_map': seed_map,
                            'workdir': str(workdir), 'llm_fallback': True}
        except Exception as e:
            logger.warning(f"[pyguard-v2] static slicer unavailable, using LLM slicing: {e}")

    analyzer = PackageAnalyzer(slicer=slicer)   # legacy defaults: 5 parallel file workers
    if slicer is not None:
        analyzer.slicing_spec = slicing_spec
    # `roles` is resolved but deliberately not pushed into the judge prompt: a 15-package
    # A/B on a model weaker than production caught 5/5 install-time payloads WITHOUT it and
    # 5/5 with it, so there is no measured reason to carry the extra context. Kept here
    # because the evaluation harness uses _execution_roles to find the file that runs.
    result = analyzer.analyze_package(package_path=str(workdir), package_manager=eco)
    return result


def _rel(p: str, root: Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(root.resolve()))
    except Exception:
        return os.path.basename(p)


def _pyguard_explain(path, eco, verdict, score, rules, feats, cfg, ev=None):
    """Drop-in replacement for detector.llm.explain (same signature, same return contract)."""
    _, _, evidence = _load_pkg_detector()
    ev = ev if ev is not None else evidence.collect(path)
    ranked, readme = _select_files(path, ev)
    wanted = list(ranked) + ([readme] if readme else [])
    if not ranked:
        return {'error': 'no readable code files selected for analysis'}

    workdir = Path(tempfile.mkdtemp(prefix='pyguard_v2_'))
    try:
        written, excerpted = _extract_members(path, wanted, workdir, ev)
        if excerpted:
            logger.info(f"[pyguard-v2] analysing evidence excerpts for oversized file(s): "
                        f"{', '.join(excerpted)}")
        if not any(w in ranked for w in written):
            return {'error': 'selected files could not be extracted from the archive'}
        # The files that actually carry the static evidence (as opposed to the manifest
        # padding). If none of them could be extracted (e.g. over the 200 KB member cap),
        # the analyst never saw the suspicious code — never let that clear the verdict.
        evidence_files = {e['file'] for e in ev}
        evidence_written = [w for w in written if w in evidence_files]
        if evidence_files and not evidence_written:
            # Nothing left to look at even after excerpting (unreadable, or past
            # _SLICE_SCAN_BYTES) — keep the static verdict rather than clearing it.
            return {'error': 'evidence-bearing files exceed the analysable size cap; static verdict kept'}

        result = _run_legacy_pyguard(workdir, eco, ev, roles=_execution_roles(path, _all_names(path)))
        slice_failures = [fr.file_path for fr in result.file_results
                          if str(fr.error or '').startswith('LLM slicing failed')]

        rag_failures = []
        for fr in result.file_results:
            for sa in fr.slice_analyses:
                reasoning = str(sa.get('llm_reasoning') or '')
                explanation = str(sa.get('explanation') or '')
                # `extraction_error` is the API-modelling call failing; without it an
                # outage looks exactly like "this code calls nothing interesting".
                if sa.get('extraction_error') or reasoning.startswith('Detection failed') or explanation.startswith(
                        ('Analysis failed', 'Error occurred during detection')):
                    rag_failures.append(_rel(fr.file_path, workdir))
        file_errors = [_rel(fr.file_path, workdir) for fr in result.file_results
                       if fr.error and not str(fr.error).startswith('LLM slicing failed')]

        # Relativise paths before persisting (the temp dir is meaningless later).
        analysis = asdict(result)
        analysis['package_path'] = os.path.basename(path)
        for fr in analysis.get('file_results', []):
            fr['file_path'] = _rel(fr['file_path'], workdir)
            for s in fr.get('slices', []) or []:
                if isinstance(s, dict) and s.get('file_path'):
                    s['file_path'] = _rel(s['file_path'], workdir)
        analysis['selected_files'] = ranked
        analysis['readme_included'] = readme
        analysis['llm_stage_failures'] = {
            'slicing': [_rel(f, workdir) for f in slice_failures],
            'rag_judgement': rag_failures,
            'file_errors': file_errors,
        }
        _LAST_ANALYSIS[path] = analysis

        is_malicious = bool(result.is_package_malicious)
        slices_analysed = sum(len(fr.slice_analyses) for fr in result.file_results)
        # A slice the judge never saw (empty modelling, failed call) proves nothing. Older
        # reports have no `judged` key; treat those as judged so historical data still reads.
        slices_judged = sum(1 for fr in result.file_results for sa in fr.slice_analyses
                            if sa.get('judged', True))
        files_analysed = len(result.file_results)

        analysed_paths = {_rel(fr.file_path, workdir) for fr in result.file_results}
        if not is_malicious and evidence_files and not (analysed_paths & set(evidence_written)):
            return {'error': 'evidence-bearing files were not analysed by legacy PyGuard; static verdict kept'}
        # The evidence-bearing files were handed over, but did the judge see any of their
        # code? gmgn-trading-kit, idx_form_script, sql-limit-enforcer and soltinel-pro were
        # all cleared with `slices=0` on the very file holding the payload: selected,
        # "analysed", sliced into nothing, and the package declared benign on whatever else
        # was left. A weaker model than production flags every one of them once it is shown
        # that code, so the failure is that it was never shown.
        evidence_judged = 0
        for fr in result.file_results:
            if _rel(fr.file_path, workdir) not in evidence_files:
                continue
            evidence_judged += sum(1 for sa in fr.slice_analyses if sa.get('judged', True))
        if not is_malicious and evidence_files and evidence_judged == 0:
            return {'error': ('no evidence-bearing file produced a judged slice '
                              '(the analyst never saw the flagged code); static verdict kept')}
        if not is_malicious and slices_analysed > 0 and slices_judged == 0:
            # Every slice was skipped, so "benign" here is the absence of an opinion, not
            # one. Clearing on it turned an LLM outage into 137 silently cleared packages
            # on 2026-09-21; keep the static verdict and let the rescan job re-run it.
            return {'error': ('legacy PyGuard produced no judged slice '
                              f'({slices_analysed} slice(s) skipped); static verdict kept')}
        if not is_malicious and (slice_failures or rag_failures or file_errors):
            return {'error': (
                f'legacy PyGuard LLM stage failed (slicing={len(slice_failures)}, '
                f'rag={len(rag_failures)}, file_errors={len(file_errors)}); '
                'static verdict kept')}

        malicious_files: List[Dict[str, Any]] = []
        benign_notes: List[str] = []
        for fr in result.file_results:
            desc_by_id = {}
            for s in fr.slices or []:
                if isinstance(s, dict):
                    desc_by_id[s.get('slice_id')] = s.get('behavior_description') or ''
            for sa in fr.slice_analyses:
                why = (sa.get('explanation') or sa.get('llm_reasoning') or '').strip()
                if sa.get('is_malicious'):
                    malicious_files.append({
                        'file': _rel(fr.file_path, workdir),
                        'lines': '',
                        'behavior': (desc_by_id.get(sa.get('slice_id')) or 'other')[:200],
                        'why': why[:600],
                        'risk_level': sa.get('risk_level'),
                        'confidence': sa.get('confidence'),
                    })
                elif why and len(benign_notes) < 3:
                    benign_notes.append(f"{_rel(fr.file_path, workdir)}: {why[:300]}")

        if is_malicious:
            confidence = max((fr.max_confidence for fr in result.file_results if fr.is_malicious), default=0.0)
            first = malicious_files[0]['why'] if malicious_files else ''
            summary = (f"Legacy PyGuard (LLM+RAG) flagged {result.malicious_file_count} of "
                       f"{files_analysed} analysed file(s) as malicious. {first}")[:400]
            return {'is_malicious': True, 'confidence': float(confidence),
                    'malicious_files': malicious_files, 'summary': summary}

        # Legacy PyGuard has no self-reported confidence; its formula (0.3*pattern-sim +
        # 0.3*case-sim + 0.4*label-consistency) tops out around 0.8 for a benign verdict,
        # i.e. below pkg-detector's 0.85 filter gate, so a faithful pass-through would make
        # the REVIEW -> FILTERED path practically unreachable. A clean benign verdict (every
        # analysed slice benign, no LLM-stage failure) is therefore reported at 1.0; the
        # legacy figure is kept in the report (legacy_confidence) for display.
        legacy_conf = max((fr.max_confidence for fr in result.file_results), default=0.0)
        confidence = 1.0
        if slices_judged > 0:
            fp_reason = '; '.join(benign_notes) or 'all analysed slices judged benign'
        else:
            fp_reason = 'code slicer found no security-relevant behaviour in the selected files'
        analysis['legacy_confidence'] = legacy_conf
        summary = (f"Legacy PyGuard (LLM+RAG) analysed {files_analysed} file(s) / "
                   f"{slices_judged} judged slice(s) and found no malicious behaviour.")
        return {'is_malicious': False, 'confidence': float(confidence), 'malicious_files': [],
                'summary': summary, 'false_positive_reason': fp_reason[:600]}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# --------------------------------------------------------------------------- tool entry

_STATIC_KEYS = ('verdict', 'score', 'detected_by', 'evidence', 'reason', 'reason_source',
                'behaviors', 'malicious_files', 'llm_confidence', 'llm_disagrees',
                'llm_override_denied', 'verdict_before_llm', 'filtered_reason', 'llm_error',
                # routing/shape are what the evaluation harness attributes tiers by
                'routing', 'shape', 'provenance')


def _skeleton(archive: str, eco: str, elapsed: float) -> Dict[str, Any]:
    return {
        'package_path': os.path.basename(archive), 'package_manager': eco,
        'analysis_timestamp': datetime.now().isoformat(),
        'total_files_found': 0, 'total_files_analyzed': 0, 'high_priority_files': 0,
        'file_results': [], 'is_package_malicious': False, 'malicious_file_count': 0,
        'max_risk_level': 'benign', 'total_analysis_time': elapsed,
        'package_purpose': None, 'package_features': None,
        'configuration': {'max_files': _MAX_FILES, 'package_manager': eco},
    }


def run_pyguard(unzip_path: str, compressed_path: str, package_manager: str):
    """PkgGuard tool entry. Returns (flag, report_json, execution_time)."""
    start = time.time()
    eco = package_manager.lower()
    archive = compressed_path
    if not archive or not os.path.isfile(archive):
        return 3, f'PyGuard v2 needs the package archive; not found: {compressed_path}', 0.0

    api, llm, _ = _load_pkg_detector()
    # Swap the Tier-3 analyst in place (detector/api.py looks these up on the module).
    llm.load_config = lambda p=None: {'backend': 'legacy-pyguard-llm-rag'}
    llm.explain = _pyguard_explain
    _LAST_ANALYSIS.pop(archive, None)

    # settings.detection_tools.pyguard_routing.analyst = False → static tiers only.
    use_analyst = bool(api._routing().get('analyst', True))
    res = api.analyze(archive, ecosystem=eco, llm=use_analyst)
    elapsed = time.time() - start

    verdict = res.get('verdict')
    final_malicious = bool(res.get('malicious'))
    analyst_failed = bool(res.get('llm_error'))
    if verdict == 'ERROR':
        flag = 3
    elif verdict == 'REVIEW' and analyst_failed:
        # REVIEW is the static tiers' own "low precision, needs the analyst" label. If the
        # analyst could not complete, the package is neither confirmed malicious nor cleared:
        # record it as error (3) so pyguard does not cast a malicious vote on an unfinished
        # analysis and so pyguard_rescan.py (which targets error/timeout rows) re-runs it.
        # BLOCK (rule precision >= 0.97) is unaffected and stays malicious.
        flag = 3
        final_malicious = False
    else:
        flag = 1 if final_malicious else 0

    report = dict(_LAST_ANALYSIS.pop(archive, None) or _skeleton(archive, eco, elapsed))
    report['is_package_malicious'] = final_malicious
    if flag == 3 and verdict == 'REVIEW':
        report['max_risk_level'] = 'unknown'
        report['analysis_incomplete'] = True
    if final_malicious and report.get('max_risk_level') in (None, 'benign', 'unknown'):
        report['max_risk_level'] = 'high' if verdict == 'BLOCK' else 'medium'
    report['total_analysis_time'] = elapsed
    report['static_detector'] = {k: res.get(k) for k in _STATIC_KEYS if k in res}
    report['detector'] = ('pkg-detector static tiers + legacy PyGuard LLM+RAG (Tier-3)' if use_analyst
                          else 'pkg-detector static tiers only (rules + LightGBM, no LLM)')
    return flag, json.dumps(report, ensure_ascii=False, default=str), elapsed
