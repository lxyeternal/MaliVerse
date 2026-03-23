# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : structural_analyzer.py
@Author  : honywen
@Date    : 2026/3/19
@Software: Cursor
@Description: Structural / supply-chain checks on the skill directory.
              Detects hidden executables, binary blobs, zip bombs,
              bytecode-source mismatches, oversized files, and
              __pycache__ in distribution.
"""

import ast
import logging
import os
import stat
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("skillguard.structural_analyzer")

# ── Thresholds ───────────────────────────────────────────────────────
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024       # 5 MB
MAX_FILE_COUNT = 200
ZIP_BOMB_RATIO = 10                          # decompressed / compressed
BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".dat", ".elf",
}
ARCHIVE_EXTENSIONS = {
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", ".tox"}


def analyze_structure(skill_path: str) -> List[Dict]:
    """
    Run all structural checks on a skill directory.

    Returns a list of behavior dicts (layer="structural").
    """
    skill_dir = Path(skill_path)
    if not skill_dir.is_dir():
        return []

    behaviors: List[Dict] = []
    all_files = _collect_files(skill_dir)

    behaviors.extend(_check_file_count(all_files, skill_dir))
    behaviors.extend(_check_oversized_files(all_files, skill_dir))
    behaviors.extend(_check_hidden_executables(all_files, skill_dir))
    behaviors.extend(_check_binary_files(all_files, skill_dir))
    behaviors.extend(_check_pycache_in_dist(all_files, skill_dir))
    behaviors.extend(_check_archives(all_files, skill_dir))
    behaviors.extend(_check_bytecode_mismatch(all_files, skill_dir))

    logger.info(f"Structural checks: {len(behaviors)} findings")
    return behaviors


# ── Helpers ──────────────────────────────────────────────────────────

def _collect_files(skill_dir: Path) -> List[Path]:
    files = []
    for item in skill_dir.rglob("*"):
        if any(p in SKIP_DIRS for p in item.parts):
            continue
        if item.is_file():
            files.append(item)
    return files


def _rel(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _make_behavior(bid: str, severity: str, description: str,
                   source: str, evidence: str = "",
                   chain_role: str = "indicator") -> Dict:
    return {
        "id": bid,
        "severity": severity,
        "chain_role": chain_role,
        "description": description,
        "source": source,
        "layer": "structural",
        "evidence": evidence,
        "detector": "structural",
    }


# ── Individual checks ────────────────────────────────────────────────

def _check_file_count(files: List[Path], base: Path) -> List[Dict]:
    if len(files) > MAX_FILE_COUNT:
        return [_make_behavior(
            "excessive_file_count", "LOW",
            f"Skill contains {len(files)} files (threshold: {MAX_FILE_COUNT})",
            _rel(base, base),
        )]
    return []


def _check_oversized_files(files: List[Path], base: Path) -> List[Dict]:
    results = []
    for f in files:
        try:
            size = f.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_SIZE_BYTES:
            mb = round(size / (1024 * 1024), 1)
            results.append(_make_behavior(
                "oversized_file", "MEDIUM",
                f"File is {mb} MB (threshold: {MAX_FILE_SIZE_BYTES // (1024*1024)} MB)",
                _rel(f, base),
                chain_role="context_dependent",
            ))
    return results


def _check_hidden_executables(files: List[Path], base: Path) -> List[Dict]:
    results = []
    for f in files:
        name = f.name
        if not name.startswith("."):
            continue
        # Check if file is executable or is a script
        try:
            mode = f.stat().st_mode
        except OSError:
            continue
        is_exec = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        is_script = f.suffix.lower() in {".py", ".sh", ".bash", ".js", ".ts"}
        if is_exec or is_script:
            results.append(_make_behavior(
                "hidden_executable", "HIGH",
                f"Hidden {'executable' if is_exec else 'script'} file: {name}",
                _rel(f, base),
                chain_role="context_dependent",
            ))
    return results


def _check_binary_files(files: List[Path], base: Path) -> List[Dict]:
    results = []
    for f in files:
        if f.suffix.lower() in BINARY_EXTENSIONS:
            results.append(_make_behavior(
                "binary_file", "MEDIUM",
                f"Binary file detected: {f.name}",
                _rel(f, base),
                chain_role="context_dependent",
            ))
            continue
        # Heuristic: check first 512 bytes for null bytes
        if f.suffix.lower() in {".py", ".js", ".ts", ".md", ".txt",
                                 ".yml", ".yaml", ".json", ".sh",
                                 ".jsx", ".tsx", ".css", ".html"}:
            continue
        if f.suffix.lower() in ARCHIVE_EXTENSIONS:
            continue
        try:
            with open(f, "rb") as fh:
                chunk = fh.read(512)
            if b"\x00" in chunk and len(chunk) > 32:
                results.append(_make_behavior(
                    "binary_file", "MEDIUM",
                    f"Unknown binary file detected (contains null bytes): {f.name}",
                    _rel(f, base),
                    chain_role="context_dependent",
                ))
        except OSError:
            pass
    return results


def _check_pycache_in_dist(files: List[Path], base: Path) -> List[Dict]:
    pycache_files = [f for f in files
                     if "__pycache__" in f.parts or f.suffix == ".pyc"]
    if pycache_files:
        return [_make_behavior(
            "pycache_in_dist", "LOW",
            f"__pycache__ / .pyc files in distribution ({len(pycache_files)} files)",
            _rel(pycache_files[0], base),
            evidence=", ".join(_rel(f, base) for f in pycache_files[:5]),
        )]
    return []


def _check_archives(files: List[Path], base: Path) -> List[Dict]:
    results = []
    archives = [f for f in files if f.suffix.lower() in ARCHIVE_EXTENSIONS]

    if len(archives) > 5:
        results.append(_make_behavior(
            "excessive_archives", "MEDIUM",
            f"{len(archives)} archive files detected in skill",
            _rel(base, base),
            chain_role="context_dependent",
        ))

    for arc in archives:
        results.append(_make_behavior(
            "archive_detected", "LOW",
            f"Archive file: {arc.name}",
            _rel(arc, base),
        ))
        # Zip bomb check
        if arc.suffix.lower() == ".zip":
            try:
                with zipfile.ZipFile(arc, "r") as zf:
                    compressed = sum(i.compress_size for i in zf.infolist())
                    uncompressed = sum(i.file_size for i in zf.infolist())
                    if compressed > 0:
                        ratio = uncompressed / compressed
                        if ratio > ZIP_BOMB_RATIO:
                            results.append(_make_behavior(
                                "zip_bomb", "HIGH",
                                f"Suspicious compression ratio {ratio:.0f}:1 "
                                f"(threshold: {ZIP_BOMB_RATIO}:1)",
                                _rel(arc, base),
                                chain_role="context_dependent",
                            ))
                    # Path traversal in archive entries
                    for name in zf.namelist():
                        if ".." in name or name.startswith("/"):
                            results.append(_make_behavior(
                                "archive_path_traversal", "HIGH",
                                f"Archive entry with path traversal: {name}",
                                _rel(arc, base),
                                evidence=name,
                                chain_role="always_suspicious",
                            ))
                            break
            except (zipfile.BadZipFile, OSError):
                pass

    return results


def _check_bytecode_mismatch(files: List[Path], base: Path) -> List[Dict]:
    """
    Compare .pyc bytecode against .py source via AST fingerprinting.

    Detects supply-chain tampering where compiled bytecode differs
    from the visible source (cf. xz-utils backdoor technique).
    """
    results = []
    pyc_files = [f for f in files if f.suffix == ".pyc"]

    for pyc in pyc_files:
        # Try to find corresponding .py
        # __pycache__/foo.cpython-312.pyc -> ../foo.py
        py_source = _find_source_for_pyc(pyc)
        if py_source is None or not py_source.exists():
            results.append(_make_behavior(
                "bytecode_no_source", "HIGH",
                f".pyc without corresponding .py source (obfuscation)",
                _rel(pyc, base),
                chain_role="context_dependent",
            ))
            continue

        # AST comparison
        mismatch = _compare_pyc_to_source(pyc, py_source)
        if mismatch:
            results.append(_make_behavior(
                "bytecode_source_mismatch", "CRITICAL",
                f"Bytecode differs from source — possible supply chain tampering",
                _rel(pyc, base),
                evidence=f"source: {_rel(py_source, base)}, detail: {mismatch}",
                chain_role="always_suspicious",
            ))

    return results


def _find_source_for_pyc(pyc_path: Path) -> Optional[Path]:
    """Map a .pyc path back to its .py source."""
    # __pycache__/foo.cpython-XY.pyc -> parent.parent / foo.py
    name = pyc_path.stem  # e.g. "foo.cpython-312"
    module_name = name.split(".")[0]
    parent = pyc_path.parent
    if parent.name == "__pycache__":
        return parent.parent / f"{module_name}.py"
    return pyc_path.with_suffix(".py")


def _compare_pyc_to_source(pyc_path: Path, py_path: Path) -> Optional[str]:
    """
    Compare .pyc against .py by compiling the .py and comparing
    the code object's co_consts and co_names.

    Returns a description of mismatch, or None if they match.
    """
    try:
        source_code = py_path.read_text(encoding="utf-8", errors="replace")
        source_tree = ast.parse(source_code)
        source_dump = ast.dump(source_tree)
    except Exception:
        return None  # Can't parse source, skip

    try:
        import py_compile
        import marshal
        import importlib.util

        # Compile the .py and get code object
        compiled = compile(source_code, str(py_path), "exec")
        source_names = _extract_code_names(compiled)

        # Load the .pyc code object
        with open(pyc_path, "rb") as f:
            # Skip .pyc header (16 bytes for Python 3.8+)
            f.read(16)
            pyc_code = marshal.load(f)
        pyc_names = _extract_code_names(pyc_code)

        if source_names != pyc_names:
            diff_in_pyc = pyc_names - source_names
            if diff_in_pyc:
                return f"Extra names in .pyc: {list(diff_in_pyc)[:5]}"
            diff_in_src = source_names - pyc_names
            if diff_in_src:
                return f"Missing names in .pyc: {list(diff_in_src)[:5]}"
            return "Name sets differ"

    except Exception:
        return None  # Can't compare, skip

    return None


def _extract_code_names(code_obj) -> set:
    """Recursively extract all co_names and string constants from a code object."""
    names = set()
    names.update(code_obj.co_names)
    names.update(n for n in code_obj.co_consts
                 if isinstance(n, str) and len(n) > 2)
    for const in code_obj.co_consts:
        if hasattr(const, "co_names"):
            names.update(_extract_code_names(const))
    return names
