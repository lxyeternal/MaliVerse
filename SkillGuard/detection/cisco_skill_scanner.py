"""Wrapper for Cisco AI Defense skill-scanner (static mode only).

https://github.com/cisco-ai-defense/skill-scanner  (PyPI: cisco-ai-skill-scanner)

Runs the core analyzers (YAML signatures + YARA-X, AST/bytecode, pipeline,
correlation) plus the behavioral dataflow analyzer. No LLM judge, no
VirusTotal / AI Defense / OSV — nothing leaves the machine.

The scanner is built once per worker process and reused: construction loads the
rule packs and YARA rules (~8 s), a scan itself takes ~0.1–2 s. The SkillGuard
process pool recycles workers every MAX_TASKS_PER_CHILD tasks, which rebuilds it.

Output mapping (the tool's own pass/fail definition, ScanResult.is_safe):
    any CRITICAL/HIGH finding → flag 1 (malicious)
    otherwise                 → flag 0 (benign)
    exception                 → flag 3 (error)

Three kinds of input the scanner refuses outright are made scannable here, because
"error" on them says nothing about the skill (see _rescue):
    * a Markdown file that is not UTF-8 (GBK, UTF-16) or carries stray NUL bytes
      → scanned from a scratch copy in which that file is transcoded; the
      skill's own files are never written to (archived files are hard links);
    * no SKILL.md and no Markdown at the top level → the skills found further
      down are scanned and reported together;
    * a Markdown link no file system could hold (an inline `data:` image) → the
      link is not followed.
A file that is not text at all (a ZIP named SKILL.md) stays an error.
"""

import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

from loguru import logger as _logger

logger = _logger.bind(detection=True)

_scanner = None
MAX_FINDINGS = 200
# One finding carried a 1 MB code snippet and a whole report reached 67 MB, which
# MongoDB cannot store (16 MB per document) — the skill was then rescanned forever.
MAX_TEXT_CHARS = 2000            # any single string inside the report
MAX_REPORT_BYTES = 1_000_000     # the report as stored

WORK_DIR = None                  # where scratch copies go (None = system temp dir)
SCRATCH_PREFIX = "sgscan-"
SCRATCH_MAX_AGE_SEC = 3600       # a killed worker cannot clean up after itself
MAX_COPY_BYTES = 500 << 20
MAX_MD_BYTES = 10 << 20
MAX_MD_FILES = 5000
MAX_REF_NAME_BYTES = 255
MAX_REF_PATH_BYTES = 1024
_BINARY_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"%PDF", b"\x89PNG", b"GIF8", b"\xff\xd8\xff",
                 b"\x1f\x8b", b"\x7fELF", b"Rar!", b"7z\xbc\xaf", b"BZh", b"\xfd7zXZ")
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SKIP_DIRS = {".git", "node_modules", "__pycache__"}


def _get_scanner():
    global _scanner
    if _scanner is None:
        from multiprocessing import util as mp_util
        from skill_scanner.core.analyzer_factory import build_analyzers
        from skill_scanner.core.scan_policy import ScanPolicy
        from skill_scanner.core.scanner import SkillScanner

        start = time.time()
        _skip_unstorable_references()
        _remove_stale_scratch()
        policy = ScanPolicy.default()
        _scanner = SkillScanner(
            analyzers=build_analyzers(policy, use_behavioral=True),
            policy=policy,
        )
        # Pool workers leave via os._exit, which skips atexit; Finalize still runs.
        mp_util.Finalize(_scanner, _scanner.close, exitpriority=10)
        logger.info(f"[cisco-skill-scanner] scanner ready in {time.time() - start:.1f}s")
    return _scanner


def _skip_unstorable_references():
    """The scanner follows every Markdown link as a file inside the skill and
    crashes with "File name too long" when the link is an inline `data:` image
    tens of KB long. Such a link cannot name a file, so it is not followed."""
    from skill_scanner.core.loader import SkillLoader

    original = SkillLoader._extract_referenced_files
    if getattr(original, "_skips_unstorable", False):
        return

    def extract(self, *args, **kwargs):
        return [ref for ref in original(self, *args, **kwargs) if could_be_a_file(ref)]

    extract._skips_unstorable = True
    SkillLoader._extract_referenced_files = extract


def could_be_a_file(reference: str) -> bool:
    raw = str(reference).encode("utf-8", "replace")
    return (len(raw) <= MAX_REF_PATH_BYTES
            and all(len(part) <= MAX_REF_NAME_BYTES for part in raw.split(b"/")))


def _remove_stale_scratch():
    base = WORK_DIR or tempfile.gettempdir()
    try:
        names = [n for n in os.listdir(base) if n.startswith(SCRATCH_PREFIX)]
    except OSError:
        return
    for name in names:
        path = os.path.join(base, name)
        try:
            if time.time() - os.lstat(path).st_mtime > SCRATCH_MAX_AGE_SEC:
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass


def to_utf8(data: bytes) -> Tuple[Optional[str], str]:
    """Text of a Markdown file that is not clean UTF-8 → (text, how it was read),
    or (None, why not) when the bytes are not text."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text, how = data.decode("utf-16", "replace"), "utf-16"
    else:
        if data.startswith(_BINARY_MAGIC):
            return None, "binary file"
        body = data.replace(b"\x00", b"")
        removed = len(data) - len(body)
        text, how = None, ""
        try:
            text, how = body.decode("utf-8-sig"), "utf-8"
        except UnicodeDecodeError:
            # GBK/GB18030 text: the non-ASCII bytes come in pairs. A lone high
            # byte means another encoding — decoding that as GBK would swallow
            # the ASCII letter after it.
            runs = re.findall(rb"[\x80-\xff]+", body)
            odd = sum(len(r) % 2 for r in runs)
            if odd <= len(runs) * 0.02:
                try:
                    text, how = body.decode("gb18030"), "gb18030"
                except UnicodeDecodeError:
                    pass
            if text is None:
                # Keeps every ASCII character, which is what the rules match on.
                text = body.decode("utf-8", "replace")
                bad = text.count("�")
                if bad > len(text) * 0.25:
                    return None, "not text in a known encoding"
                how = f"utf-8, {bad} undecodable sequences replaced"
        if removed:
            how += f", {removed} NUL bytes removed"
    # What is left of a binary once its NUL bytes are gone is still full of
    # control characters; text has none.
    if len(re.findall(r"[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f]", text)) > len(text) * 0.005:
        return None, "binary content"
    return text, how


def _is_clean_utf8(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8-sig")
        return True
    except UnicodeDecodeError:
        return False


class CiscoSkillScanner:
    """Static (no-LLM) Cisco skill-scanner run in-process."""

    def run(self, skill_path: str, skill_id: str) -> Dict:
        start_time = time.time()
        try:
            if not Path(skill_path).exists():
                return self._make_result(3, f"Path does not exist: {skill_path}", time.time() - start_time)

            from skill_scanner.core.exceptions import SkillLoadError
            try:
                result = _get_scanner().scan_skill(skill_path, lenient=True)
                flag, report = (0 if result.is_safe else 1), result.to_dict()
            except SkillLoadError as refusal:
                flag, report = self._rescue(Path(skill_path), refusal)

            if flag == 3:
                logger.error(f"[cisco-skill-scanner] Error for {skill_id}: {report}")
                return self._make_result(3, str(report), time.time() - start_time)

            report = self._slim(report)
            logger.info(
                f"[cisco-skill-scanner] {skill_id}: max_severity={report.get('max_severity')}, "
                f"findings={report.get('findings_count')}, flag={flag}"
            )
            return self._make_result(flag, json.dumps(report, ensure_ascii=False, default=str),
                                     time.time() - start_time)

        except Exception as e:
            logger.error(f"[cisco-skill-scanner] Error for {skill_id}: {e}")
            return self._make_result(3, f"{type(e).__name__}: {e}", time.time() - start_time)

    # ------------------------------------------------------------------ refused input

    def _rescue(self, skill_dir: Path, refusal: Exception):
        """The scanner would not load the skill. → (flag, report dict), or
        (3, reason) when there is still nothing that can be scanned."""
        reason = f"{type(refusal).__name__}: {refusal}"
        nested = "No SKILL.md and no .md files" in reason
        if not nested and "not valid UTF-8" not in reason and "null bytes" not in reason:
            return 3, reason

        scratch, scan_dir, notes = None, skill_dir, []
        try:
            fixes, hopeless = self._undecodable_markdown(skill_dir)
            if fixes:
                scratch = Path(tempfile.mkdtemp(prefix=SCRATCH_PREFIX, dir=WORK_DIR))
                scan_dir = self._scratch_copy(skill_dir, scratch, fixes)
                notes = [{"file": rel, "read_as": how} for rel, (_, how) in sorted(fixes.items())]
            elif not nested:
                why = "; ".join(f"{rel}: {why}" for rel, why in sorted(hopeless.items())[:5])
                return 3, f"{reason} [{why}]" if why else reason

            if nested:
                flag, report = self._scan_nested(scan_dir, reason)
            else:
                result = _get_scanner().scan_skill(scan_dir, lenient=True)
                flag, report = (0 if result.is_safe else 1), result.to_dict()
        except Exception as e:
            flag, report = 3, f"{type(e).__name__}: {e}"
        finally:
            if scratch is not None:
                shutil.rmtree(scratch, ignore_errors=True)

        if scratch is not None:          # the report must name the skill, not the copy
            if isinstance(report, dict):
                report = json.loads(json.dumps(report, ensure_ascii=False, default=str)
                                    .replace(json.dumps(str(scan_dir))[1:-1], json.dumps(str(skill_dir))[1:-1]))
            else:
                report = report.replace(str(scan_dir), str(skill_dir))
        if isinstance(report, dict) and notes:
            report["input_normalised"] = notes
        return flag, report

    @staticmethod
    def _undecodable_markdown(skill_dir: Path):
        """Markdown files the scanner would refuse → ({relpath: (utf-8 text, how)},
        {relpath: why it cannot be read as text})."""
        fixes, hopeless, seen = {}, {}, 0
        for root, dirs, files in os.walk(skill_dir):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            for name in files:
                if not name.lower().endswith(".md"):
                    continue
                seen += 1
                if seen > MAX_MD_FILES:
                    return fixes, hopeless
                path = Path(root) / name
                try:
                    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MD_BYTES:
                        continue
                    data = path.read_bytes()
                except OSError:
                    continue
                if _is_clean_utf8(data):
                    continue
                rel = path.relative_to(skill_dir).as_posix()
                text, how = to_utf8(data)
                if text is None:
                    hopeless[rel] = how
                else:
                    fixes[rel] = (text, how)
        return fixes, hopeless

    @staticmethod
    def _scratch_copy(skill_dir: Path, scratch: Path, fixes: Dict) -> Path:
        copied = 0

        def copy(src, dst):
            nonlocal copied
            copied += os.lstat(src).st_size
            if copied > MAX_COPY_BYTES:
                raise OSError(f"skill is larger than {MAX_COPY_BYTES >> 20} MB, not copied for transcoding")
            return shutil.copyfile(src, dst)

        target = scratch / skill_dir.name
        try:
            shutil.copytree(skill_dir, target, symlinks=True, copy_function=copy)
        except shutil.Error as e:
            if copied > MAX_COPY_BYTES:
                raise OSError(f"skill is larger than {MAX_COPY_BYTES >> 20} MB, not copied for transcoding")
            logger.warning(f"[cisco-skill-scanner] {len(e.args[0])} entries of {skill_dir} not copied")
        for rel, (text, _) in fixes.items():
            (target / rel).write_text(text, encoding="utf-8")
        return target

    @staticmethod
    def _scan_nested(scan_dir: Path, reason: str):
        """Nothing to scan at the top level: scan every skill found below and
        report them as one package."""
        results = [r.to_dict() for r in
                   _get_scanner().scan_directory(scan_dir, recursive=True, lenient=True).scan_results]
        skills, failed, findings = [], [], []
        for r in results:
            try:
                rel = Path(r.get("skill_path", "")).resolve().relative_to(scan_dir.resolve()).as_posix()
            except ValueError:
                rel = str(r.get("skill_path", ""))
            if "__MACOSX" in Path(rel).parts:      # macOS archive metadata, not a skill
                continue
            # scan_directory turns "could not be loaded" into a HIGH finding. Not
            # having read a skill is no evidence against it.
            load_failure = [f for f in r.get("findings") or [] if f.get("rule_id") == "SKILL_LOAD_FAILED"]
            if load_failure:
                failed.append({"path": rel, "reason": load_failure[0].get("description", "")})
                continue
            for f in r.get("findings") or []:
                if rel not in ("", ".") and f.get("file_path"):
                    f["file_path"] = f"{rel}/{f['file_path']}"
                findings.append(f)
            skills.append({"path": rel, "name": r.get("skill_name"), "is_safe": r.get("is_safe"),
                           "max_severity": r.get("max_severity"), "findings_count": r.get("findings_count")})

        if not skills:
            return 3, reason
        is_safe = all(s["is_safe"] for s in skills)
        if is_safe and failed:
            listed = "; ".join(f"{f['path']}: {f['reason']}" for f in failed[:5])
            return 3, (f"{len(failed)} of {len(failed) + len(skills)} skills in this package could not be "
                       f"loaded, the rest are clean: {listed}")
        worst = min((str(f.get("severity", "")).upper() for f in findings),
                    key=lambda sev: _SEVERITY_ORDER.get(sev, 5), default="SAFE")
        report = {
            "skill_name": skills[0]["name"] if len(skills) == 1 else f"{len(skills)} skills",
            "skill_path": str(scan_dir),
            "is_safe": is_safe,
            "max_severity": worst,
            "findings_count": len(findings),
            "findings": findings,
            "scan_duration_seconds": round(sum(r.get("scan_duration_seconds") or 0 for r in results), 3),
            "nested_scan": "no SKILL.md at the top level; scanned the skills found below it",
            "skills_scanned": len(skills),
            "skills": skills[:MAX_FINDINGS],
        }
        if failed:
            report["skills_failed"] = failed[:MAX_FINDINGS]
        return (0 if is_safe else 1), report

    # ------------------------------------------------------------------ report size

    @classmethod
    def _slim(cls, report: Dict, max_bytes: int = None) -> Dict:
        """Keep the report storable: each finding carries long OWASP/MITRE mapping
        lists (~3 KB apiece) that add nothing per row, a noisy skill can produce
        hundreds of findings, and a single snippet can be a megabyte long."""
        max_bytes = max_bytes or MAX_REPORT_BYTES
        findings = sorted(report.get("findings") or [],
                          key=lambda f: _SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 5))
        total = len(findings)
        for f in findings:
            meta = f.get("metadata")
            if isinstance(meta, dict):
                meta.pop("aitech_mappings", None)
                meta.pop("aisubtech_mappings", None)
        report["findings"] = []
        report = cls._clip(report)
        findings = [cls._clip(f) for f in findings[:MAX_FINDINGS]]

        # Worst findings first, as many as fit.
        room = max_bytes - cls._size(report) - 64
        kept = []
        for f in findings:
            room -= cls._size(f) + 2
            if room < 0:
                break
            kept.append(f)
        report["findings"] = kept
        if len(kept) < total:
            report["findings_truncated"] = total - len(kept)
        return report

    @classmethod
    def _clip(cls, value):
        if isinstance(value, str):
            if len(value) > MAX_TEXT_CHARS:
                return f"{value[:MAX_TEXT_CHARS]}… [{len(value) - MAX_TEXT_CHARS} more chars]"
            return value
        if isinstance(value, dict):
            return {k: cls._clip(v) for k, v in value.items()}
        if isinstance(value, list):
            return [cls._clip(v) for v in value]
        return value

    @staticmethod
    def _size(value) -> int:
        return len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8", "replace"))

    @staticmethod
    def _make_result(flag: int, report: str, execution_time: float) -> Dict:
        return {"flag": flag, "report": report, "execution_time": execution_time}
