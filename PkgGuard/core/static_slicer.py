"""Static backward slicing — the analyst's input without an LLM round-trip.

The legacy pipeline asked an LLM to read a whole file and hand back the "interesting"
fragments. That cost a full-file prompt per file, and the model sometimes invented code
that was never in the source (hence ``_drop_fabricated_lines`` in the pyguard bridge).

Slicing is a static problem, so it is solved statically here. Starting from seed
statements — the lines where the static detector found evidence, or, absent those, the
risky call sites — we keep:

* **data dependencies**: the declarations/assignments/imports that bind the identifiers a
  seed reads, followed transitively, so a reviewer sees where a value came from;
* **control dependencies**: the headers of the enclosing if/for/while/try/def/class,
  including the identifiers those headers themselves read, so the conditions under which
  the code runs are visible.

Everything else is dropped. The output is the same ``SliceOutput`` the LLM engine
produced, so the downstream API modelling and RAG judge are untouched.

Python is sliced with ``ast``; JavaScript/TypeScript through ``jsparse/slice.js`` (acorn),
which cuts by character offset and therefore also works on a minified single-line bundle.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from loguru import logger

from .code_slicer import CodeSlicingEngine, SliceOutput

# Budget for the code handed to the analyst, in characters.
# Live cost read (2026-09-20, fair baseline 09-16 with the analyst alive): the old LLM
# slicer produced ~14 small semantic slices per analysed package at ~10.6k prompt tokens
# per call; the first static slicer produced fewer-but-huge fragments (up to 60k chars)
# at ~18.4k tokens per call, 3.6x the tokens per package. The RAG judge pays for every
# character of a fragment, so fragments are kept slice-sized: 12k chars per file, 5k per
# fragment (head + tail kept: definitions first, seed statement last), 3 per seeded file.
SLICE_BUDGET_CHARS = int(os.getenv("PYGUARD_SLICE_BUDGET", "12000"))
FRAGMENT_MAX_CHARS = int(os.getenv("PYGUARD_SLICE_FRAGMENT_CHARS", "5000"))


def _sizes():
    """Slice sizes are the cost knob, so they are runtime settings
    (settings.detection_tools.pyguard_slicing: budget_chars, fragment_chars, max_fragments)
    with the env/module defaults as fallback — retune from the console, no restart."""
    budget, frag, maxf = SLICE_BUDGET_CHARS, FRAGMENT_MAX_CHARS, MAX_FRAGMENTS_PER_FILE
    try:
        from runtime_config import get_section
        cfg = (get_section("detection_tools", {}) or {}).get("pyguard_slicing") or {}
        budget = int(cfg.get("budget_chars") or budget)
        frag = int(cfg.get("fragment_chars") or frag)
        maxf = int(cfg.get("max_fragments") or maxf)
    except Exception:
        pass
    return budget, frag, maxf
# How many hops of transitive data dependencies to follow.
MAX_DEPTH = 6
# When the AST slice cannot be produced (unparseable file, unsupported syntax, slicer
# error, or a slice that comes back empty) the analyst still gets the evidence in
# context: plain +/- this many lines around every seed line. Never hand back nothing.
FALLBACK_CONTEXT_LINES = 100

_PY_EXT = {".py", ".pyw"}
_JS_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}

_JS_SLICER = (Path(__file__).resolve().parent.parent
              / "tools" / "pkg_detector" / "detector" / "jsparse" / "slice.js")

# Call targets worth slicing from when no evidence lines are supplied.
_INTERESTING_CALLS = {
    "eval", "exec", "execfile", "compile", "__import__", "system", "popen", "spawn",
    "call", "check_output", "run", "Popen", "urlopen", "urlretrieve", "get", "post",
    "request", "connect", "socket", "recv", "send", "sendall", "loads", "load",
    "b64decode", "b64encode", "a85decode", "decompress", "decode", "fromhex",
    "unhexlify", "chmod", "chown", "remove", "rmtree", "write_bytes", "write_text",
}
_INTERESTING_MODULES = {
    "os", "sys", "subprocess", "socket", "requests", "urllib", "urllib2", "httplib",
    "http", "base64", "codecs", "marshal", "pickle", "ctypes", "shutil", "tempfile",
    "cryptography", "Crypto", "zlib", "lzma", "bz2", "platform", "getpass",
}


# --------------------------------------------------------------------------- python


class _PythonSlicer:
    def __init__(self, source: str) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.tree = ast.parse(source)
        self.parents: Dict[ast.AST, ast.AST] = {}
        for node in ast.walk(self.tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        self.statements = [n for n in ast.walk(self.tree) if isinstance(n, ast.stmt)]

    # -- helpers

    @staticmethod
    def _span(node: ast.AST) -> Tuple[int, int]:
        start = getattr(node, "lineno", 0)
        return start, getattr(node, "end_lineno", start) or start

    def _enclosing_stmt(self, node: ast.AST) -> Optional[ast.stmt]:
        cur: Optional[ast.AST] = node
        while cur is not None and not isinstance(cur, ast.stmt):
            cur = self.parents.get(cur)
        return cur if isinstance(cur, ast.stmt) else None

    @staticmethod
    def _names_read(node: ast.AST) -> Set[str]:
        """Identifiers a subtree reads. For ``a.b.c`` only ``a`` matters."""
        names: Set[str] = set()
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                names.add(n.id)
            elif isinstance(n, ast.Attribute):
                base = n
                while isinstance(base, ast.Attribute):
                    base = base.value
                if isinstance(base, ast.Name):
                    names.add(base.id)
        return names

    def _binders(self, name: str) -> List[ast.stmt]:
        """Statements that bind ``name`` anywhere in the module."""
        found: List[ast.stmt] = []
        for stmt in self.statements:
            bound: Set[str] = set()
            if isinstance(stmt, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for t in targets:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name):
                            bound.add(n.id)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(stmt.name)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    bound.add((alias.asname or alias.name).split(".")[0])
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                for n in ast.walk(stmt.target):
                    if isinstance(n, ast.Name):
                        bound.add(n.id)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        for n in ast.walk(item.optional_vars):
                            if isinstance(n, ast.Name):
                                bound.add(n.id)
            if name in bound:
                found.append(stmt)
        return found

    def _is_interesting(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        func = node.func
        if isinstance(func, ast.Name):
            return func.id in _INTERESTING_CALLS
        if isinstance(func, ast.Attribute):
            if func.attr in _INTERESTING_CALLS:
                return True
            base = func.value
            while isinstance(base, ast.Attribute):
                base = base.value
            return isinstance(base, ast.Name) and base.id in _INTERESTING_MODULES
        return False

    # -- main

    def slice(self, seed_lines: Optional[List[int]]) -> List[Dict[str, Any]]:
        seeds: Set[ast.stmt] = set()
        if seed_lines:
            wanted = set(seed_lines)
            for stmt in self.statements:
                lo, hi = self._span(stmt)
                if any(lo <= ln <= hi for ln in wanted):
                    seeds.add(stmt)
        if not seeds:
            for node in ast.walk(self.tree):
                if self._is_interesting(node):
                    stmt = self._enclosing_stmt(node)
                    if stmt is not None:
                        seeds.add(stmt)
        if not seeds:
            return []

        # Identifiers read by the control-flow headers guarding each seed count as
        # dependencies too: `if platform.system() == "Linux":` makes `platform` relevant.
        frontier: List[ast.AST] = list(seeds)
        for seed in seeds:
            cur = self.parents.get(seed)
            while cur is not None:
                if isinstance(cur, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.With,
                                    ast.AsyncWith, ast.Try, ast.FunctionDef,
                                    ast.AsyncFunctionDef, ast.ClassDef)):
                    for attr in ("test", "iter", "items", "decorator_list", "bases"):
                        part = getattr(cur, attr, None)
                        if isinstance(part, list):
                            frontier.extend(p for p in part if isinstance(p, ast.AST))
                        elif isinstance(part, ast.AST):
                            frontier.append(part)
                cur = self.parents.get(cur)

        kept: Set[ast.stmt] = set(seeds)
        resolved: Set[str] = set()
        for _ in range(MAX_DEPTH):
            if not frontier:
                break
            nxt: List[ast.AST] = []
            for node in frontier:
                for name in self._names_read(node):
                    if name in resolved:
                        continue
                    resolved.add(name)
                    for binder in self._binders(name):
                        if binder not in kept:
                            kept.add(binder)
                            nxt.append(binder)
            frontier = nxt

        # Control dependencies: the header lines of every enclosing construct.
        wanted_lines: Set[int] = set()
        for stmt in kept:
            lo, hi = self._span(stmt)
            wanted_lines.update(range(lo, hi + 1))
            cur = self.parents.get(stmt)
            while cur is not None:
                if isinstance(cur, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.With,
                                    ast.AsyncWith, ast.Try, ast.FunctionDef,
                                    ast.AsyncFunctionDef, ast.ClassDef)):
                    head_start = getattr(cur, "lineno", None)
                    body = getattr(cur, "body", None)
                    if head_start and body:
                        head_end = max(head_start, body[0].lineno - 1)
                        wanted_lines.update(range(head_start, head_end + 1))
                        for dec in getattr(cur, "decorator_list", []) or []:
                            d_lo, d_hi = self._span(dec)
                            wanted_lines.update(range(d_lo, d_hi + 1))
                cur = self.parents.get(cur)

        # A file the static detector found no evidence in only contributes risky-call
        # seeds of its own; one merged fragment is enough for the analyst and costs a
        # single extractor + RAG round instead of up to four.
        budget, _, maxf = _sizes()
        cap = maxf if seed_lines else 1
        return _emit_line_slices(self.lines, wanted_lines, budget, cap=cap)


# Every fragment handed downstream costs one API-modelling call and one RAG-judge call
# (~23k tokens with retrieved context). The first static slicer emitted one fragment per
# dependency site — median 2, p90 13, max 28 per file against the old slicer's median 0,
# p90 2 — and multiplied analyst spend by ~8x. So fragments are coalesced: nearby ranges
# are bridged, and a file never yields more than MAX_FRAGMENTS_PER_FILE; the bridged
# lines are real code and stay inside the character budget.
BRIDGE_GAP_LINES = int(os.getenv("PYGUARD_SLICE_BRIDGE_LINES", "40"))
MAX_FRAGMENTS_PER_FILE = int(os.getenv("PYGUARD_SLICE_MAX_FRAGMENTS", "3"))


def _coalesce(chunks: List[Tuple[int, int]], gap: int, cap: int) -> List[Tuple[int, int]]:
    """Merge ranges closer than `gap`, then keep merging the closest pair until <= cap."""
    if not chunks:
        return []
    merged: List[Tuple[int, int]] = [chunks[0]]
    for start, end in chunks[1:]:
        if start - merged[-1][1] <= gap:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    while len(merged) > cap:
        # merge the pair with the smallest gap between them
        i = min(range(len(merged) - 1), key=lambda j: merged[j + 1][0] - merged[j][1])
        merged[i] = (merged[i][0], max(merged[i][1], merged[i + 1][1]))
        del merged[i + 1]
    return merged


def _trim_fragment(code: str, limit: int) -> str:
    """Keep a fragment slice-sized: head (where the definitions are) + tail (where the
    seed statement is), with a marker in between, so the analyst's prompt stays small."""
    if len(code) <= limit:
        return code
    half = max(200, (limit - 60) // 2)
    return code[:half].rstrip() + "\n# ... %d chars omitted ...\n" % (len(code) - 2 * half) + code[-half:].lstrip()


def _emit_line_slices(lines: List[str], wanted: Set[int], budget: int,
                      cap: int = 0) -> List[Dict[str, Any]]:
    """Turn a set of 1-based line numbers into contiguous code chunks (cap = max fragments)."""
    if not wanted:
        return []
    ordered = sorted(ln for ln in wanted if 1 <= ln <= len(lines))
    chunks: List[Tuple[int, int]] = []
    for ln in ordered:
        if chunks and ln <= chunks[-1][1] + 2:      # bridge one-line gaps
            chunks[-1] = (chunks[-1][0], ln)
        else:
            chunks.append((ln, ln))
    chunks = _coalesce(chunks, BRIDGE_GAP_LINES, cap if cap else MAX_FRAGMENTS_PER_FILE)

    slices: List[Dict[str, Any]] = []
    used = 0
    for start, end in chunks:
        if used >= budget:
            break
        code = "\n".join(lines[start - 1:end])
        code = _trim_fragment(code, _sizes()[1])
        if len(code) > budget - used:
            code = code[: budget - used]
        if not code.strip():
            continue
        slices.append({
            "code": code,
            "purpose": "static backward slice (data + control dependencies)",
            "lines": [start, end],
        })
        used += len(code)
    return slices


def _context_window(lines: List[str], seed_lines: List[int]) -> List[Dict[str, Any]]:
    """Plain +/- FALLBACK_CONTEXT_LINES around each seed — the last-resort fallback."""
    if not lines or not seed_lines:
        return []
    wanted: Set[int] = set()
    for ln in seed_lines:
        wanted.update(range(max(1, ln - FALLBACK_CONTEXT_LINES),
                            min(len(lines), ln + FALLBACK_CONTEXT_LINES) + 1))
    out = _emit_line_slices(lines, wanted, _sizes()[0])
    for item in out:
        item["purpose"] = (f"context window (+/-{FALLBACK_CONTEXT_LINES} lines) around "
                           f"detector evidence; AST slice unavailable")
    return out


# --------------------------------------------------------------------------- javascript


def _slice_javascript(path: str, seed_lines: Optional[List[int]]) -> List[Dict[str, Any]]:
    if not _JS_SLICER.is_file():
        logger.warning(f"[static-slice] js slicer missing at {_JS_SLICER}")
        return []
    budget, frag, maxf = _sizes()
    payload = json.dumps({"file": path, "seedLines": seed_lines or [],
                          "budget": budget, "fragmentMax": frag,
                          "maxFragments": maxf if seed_lines else 1})
    try:
        proc = subprocess.run(
            ["node", str(_JS_SLICER)], input=payload, capture_output=True,
            text=True, timeout=120, cwd=str(_JS_SLICER.parent),
        )
    except Exception as e:
        logger.warning(f"[static-slice] node slicer failed for {path}: {e}")
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        logger.warning(f"[static-slice] node slicer rc={proc.returncode} for {path}: "
                       f"{(proc.stderr or '')[:200]}")
        return []
    try:
        data = json.loads(proc.stdout)
    except Exception:
        return []
    if not data.get("ok"):
        logger.warning(f"[static-slice] js slicer error for {path}: {data.get('error')}")
        return []
    return data.get("slices") or []


# --------------------------------------------------------------------------- engine


class StaticSlicing(CodeSlicingEngine):
    """Dependency-based slicing. Returns no slices when the language is unsupported."""

    supported_extensions = _PY_EXT | _JS_EXT

    @classmethod
    def supports(cls, file_path: str) -> bool:
        return Path(file_path).suffix.lower() in cls.supported_extensions

    def slice(self, file_path: str, seed_lines: Optional[List[int]] = None) -> SliceOutput:
        try:
            source = Path(file_path).read_text(encoding="utf-8", errors="ignore")
        except Exception as e:
            return SliceOutput(file_path=file_path, slices=[],
                               analysis_summary=f"unreadable: {e}", original_lines=0)
        total_lines = len(source.splitlines())
        if not source.strip():
            return SliceOutput(file_path=file_path, slices=[],
                               analysis_summary="Empty file", original_lines=0)

        suffix = Path(file_path).suffix.lower()
        slices: List[Dict[str, Any]] = []
        mode = "slice"
        try:
            if suffix in _PY_EXT:
                slices = _PythonSlicer(source).slice(seed_lines)
            elif suffix in _JS_EXT:
                slices = _slice_javascript(file_path, seed_lines)
        except SyntaxError as e:
            logger.info(f"[static-slice] {Path(file_path).name} does not parse ({e}); "
                        f"falling back to context window")
        except Exception as e:
            logger.warning(f"[static-slice] failed on {file_path}: {e}")

        if not slices and seed_lines:
            # Slicing did not produce anything usable — hand over the evidence with
            # +/- FALLBACK_CONTEXT_LINES of context rather than dropping the file.
            slices = _context_window(source.splitlines(), seed_lines)
            mode = "context-window"

        base = Path(file_path).stem
        for i, item in enumerate(slices):
            item["slice_id"] = f"{base}_slice_{i + 1}"
            item["file_path"] = file_path

        kept_chars = sum(len(s.get("code", "")) for s in slices)
        if slices:
            logger.info(f"[static-slice] {Path(file_path).name}: {mode}, {len(slices)} "
                        f"fragment(s), {kept_chars}/{len(source)} chars kept "
                        f"({kept_chars * 100 // max(len(source), 1)}%)")
        return SliceOutput(
            file_path=file_path,
            slices=slices,
            analysis_summary=(f"{mode}: {len(slices)} fragment(s), "
                              f"{kept_chars} of {len(source)} chars"),
            original_lines=total_lines,
        )


class HybridSlicing(CodeSlicingEngine):
    """Static slicing first, the old LLM slicer only as a fallback.

    ``seed_map`` maps a file (as named inside the archive, or just its basename) to the
    line numbers where the static detector found evidence. With seeds the slice is
    anchored on the actual findings; without them the slicer falls back to risky call
    sites, which is what the LLM prompt used to look for anyway.
    """

    def __init__(self, seed_map: Optional[Dict[str, List[int]]] = None,
                 workdir: Optional[str] = None, llm_fallback: bool = True) -> None:
        self.seed_map = seed_map or {}
        self.workdir = Path(workdir).resolve() if workdir else None
        self.llm_fallback = llm_fallback
        self._static = StaticSlicing()
        self._llm: Optional[CodeSlicingEngine] = None

    def _seeds_for(self, file_path: str) -> List[int]:
        keys = [file_path, os.path.basename(file_path)]
        if self.workdir:
            try:
                keys.append(str(Path(file_path).resolve().relative_to(self.workdir)))
            except ValueError:
                pass
        for key in keys:
            if key in self.seed_map:
                return self.seed_map[key]
        # archives usually prefix members with "package/" or "<name>-<version>/"
        base = os.path.basename(file_path)
        for key, lines in self.seed_map.items():
            if key.endswith("/" + base) or os.path.basename(key) == base:
                return lines
        return []

    def slice(self, file_path: str) -> SliceOutput:
        if StaticSlicing.supports(file_path):
            out = self._static.slice(file_path, self._seeds_for(file_path))
            if out.slices:
                return out
            logger.info(f"[static-slice] no static slice for {os.path.basename(file_path)}"
                        + ("; falling back to the LLM slicer" if self.llm_fallback else ""))
        if not self.llm_fallback:
            return SliceOutput(file_path=file_path, slices=[],
                               analysis_summary="no static slice; LLM fallback disabled",
                               original_lines=0)
        if self._llm is None:
            from .code_slicer import LLMBasedSlicing
            self._llm = LLMBasedSlicing()
        return self._llm.slice(file_path)
