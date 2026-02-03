#!/usr/bin/env python3
"""
File Pre-filter for Claude Agent Detector

Fast, zero-LLM file triage that scans all files in a package directory
and outputs a prioritized list of files worth deep analysis.

Three-layer filtering:
  Layer 1: Skip non-code files, metadata dirs, empty files
  Layer 2: Always include entry-point / install-hook files
  Layer 3: Score code files with keyword/regex/heuristic patterns

Usage:
  python file_filter.py <package_path> <package_manager>

Output:
  JSON with package_info, skipped files, must-analyze files,
  scored suspicious files, and final analyze_list.
"""

import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ─── Layer 1: Skip rules ────────────────────────────────────────────────────

SKIP_EXTENSIONS = frozenset({
    # Documentation
    ".md", ".txt", ".rst", ".html", ".htm", ".pdf", ".doc", ".docx",
    # Images
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg", ".ico", ".webp", ".tiff",
    # Fonts
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    # Data / config (non-executable)
    ".csv", ".tsv", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".lock", ".map", ".min.js.map", ".d.ts",
    # Archives (already compressed, can't scan as text)
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    # Compiled / binary
    ".pyc", ".pyo", ".class", ".o", ".a", ".wasm",
    # Licenses
    ".license", ".licence",
    # Misc
    ".DS_Store", ".gitignore", ".gitattributes", ".editorconfig",
    ".npmignore", ".eslintrc", ".prettierrc",
})

# Bundled/minified JS file patterns (these are build artifacts, not source code)
SKIP_BUNDLED_PATTERNS = (
    ".min.js", ".umd.js", ".umd.min.js", ".common.js", ".esm.js",
    ".bundle.js", ".prod.js", ".production.js", "-bundle.js",
    ".min.css", ".bundle.css",
)

# Maximum file size to analyze (100KB) - larger files are likely bundled/generated
MAX_FILE_SIZE_BYTES = 100 * 1024

SKIP_DIR_PATTERNS = frozenset({
    ".egg-info", "__pycache__", ".git", "node_modules", ".tox",
    "dist", "build", ".mypy_cache", ".pytest_cache", ".venv", "venv",
    ".idea", ".vscode", ".github", "test", "tests", "testing",
    "__tests__", "spec", "specs", "fixtures", "examples", "docs",
    "documentation", "migrations", ".semgrep_logs",
})

SKIP_FILENAMES = frozenset({
    "LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.txt",
    "CHANGELOG", "CHANGELOG.md", "CHANGES", "CHANGES.md",
    "CONTRIBUTING", "CONTRIBUTING.md", "AUTHORS", "AUTHORS.md",
    "MANIFEST.in", "PKG-INFO", "SOURCES.txt", "dependency_links.txt",
    "top_level.txt", "requires.txt", "not-zip-safe", "zip-safe",
    ".DS_Store", "Thumbs.db",
})

# ─── Layer 2: Must-analyze entry-point files ─────────────────────────────────

PYPI_ENTRY_POINTS = {
    "setup.py", "__init__.py", "setup.cfg", "pyproject.toml",
}

NPM_ENTRY_POINTS = {
    "package.json", "index.js", "index.mjs", "index.cjs",
    "preinstall.js", "postinstall.js", "install.js",
    "preinstall.sh", "postinstall.sh", "install.sh",
}

# ─── Layer 3: Scoring patterns ───────────────────────────────────────────────
# Each entry: (compiled_regex, weight, category_name)
# Patterns drawn from guarddog semgrep/yara rules + additional heuristics.

_PATTERNS: List[Tuple[re.Pattern, int, str]] = []


def _p(pattern: str, weight: int, name: str):
    """Register a scoring pattern."""
    _PATTERNS.append((re.compile(pattern, re.IGNORECASE), weight, name))


# --- Code execution ---
_p(r'\beval\s*\(', 3, "eval()")
_p(r'\bexec\s*\(', 3, "exec()")
_p(r'\bcompile\s*\(.+["\']exec["\']\s*\)', 3, "compile(exec)")
_p(r'__import__\s*\(', 2, "__import__()")
_p(r'globals\s*\(\s*\)\s*\[', 2, "globals()[]")
_p(r'vars\s*\(\s*__builtins__\s*\)', 3, "vars(__builtins__)")
_p(r'getattr\s*\(\s*(__builtins__|builtins)\s*,', 3, "getattr(builtins)")
_p(r'\bnew\s+Function\s*\(', 3, "new Function()")

# --- Process creation ---
_p(r'\bsubprocess\b', 3, "subprocess")
_p(r'\bos\.system\s*\(', 3, "os.system()")
_p(r'\bos\.popen\s*\(', 3, "os.popen()")
_p(r'\bos\.exec[lv]', 3, "os.exec*()")
_p(r'\bos\.spawn', 3, "os.spawn*()")
_p(r'\bos\.posix_spawn', 3, "os.posix_spawn()")
_p(r'\bchild_process\b', 3, "child_process")
_p(r'\bexecSync\s*\(', 3, "execSync()")
_p(r'\bspawnSync\s*\(', 3, "spawnSync()")
_p(r'\bcommand\.run\s*\(', 2, "command.run()")

# --- Network / exfiltration ---
_p(r'\brequests\.(post|get|put|delete|patch)\s*\(', 3, "requests.HTTP")
_p(r'\burllib\.request\.urlopen\s*\(', 3, "urllib.urlopen")
_p(r'\burllib\.request\.urlretrieve\s*\(', 3, "urllib.urlretrieve")
_p(r'\bhttp\.client\b', 2, "http.client")
_p(r'\bhttps\.request\s*\(', 3, "https.request()")
_p(r'\bhttp\.request\s*\(', 3, "http.request()")
_p(r'\bsocket\.socket\s*\(', 2, "socket.socket()")
_p(r'\bsocket\.connect\s*\(', 3, "socket.connect()")
_p(r'\bwebhook\b', 2, "webhook")
_p(r'\baxios\b', 2, "axios")
_p(r'\bnode-fetch\b', 2, "node-fetch")
_p(r'\bfirebase\b', 1, "firebase")

# --- Encoding / obfuscation ---
_p(r'\bbase64\.b64decode\s*\(', 3, "base64.b64decode")
_p(r'\bbase64\.decodebytes\s*\(', 3, "base64.decodebytes")
_p(r'\bcodecs\.decode\s*\(', 2, "codecs.decode")
_p(r'\bmarshal\.loads\s*\(', 3, "marshal.loads")
_p(r'\bzlib\.decompress\s*\(', 2, "zlib.decompress")
_p(r'\bBuffer\.from\s*\(', 2, "Buffer.from()")
_p(r'\batob\s*\(', 2, "atob()")
_p(r'\bbtoa\s*\(', 1, "btoa()")
_p(r'\bfromCharCode\b', 2, "fromCharCode")
_p(r"''\s*\.join\s*\(\s*(chr|map\s*\(\s*chr)", 3, "chr() join chain")

# --- Sensitive data access ---
_p(r'\bos\.environ\b', 2, "os.environ")
_p(r'\bprocess\.env\b', 2, "process.env")
_p(r'\bgetenv\s*\(', 2, "getenv()")
_p(r'\bos\.path\.expanduser\s*\(', 1, "expanduser")
_p(r'\bos\.homedir\s*\(', 2, "os.homedir()")
_p(r'\bos\.hostname\s*\(', 2, "os.hostname()")
_p(r'\bos\.userInfo\s*\(', 2, "os.userInfo()")
_p(r'\bos\.release\s*\(', 1, "os.release()")
_p(r'\bgetpass\.getuser\s*\(', 2, "getpass.getuser()")
_p(r'\bplatform\.node\s*\(', 1, "platform.node()")
_p(r'\bdns\.getServers\s*\(', 2, "dns.getServers()")
_p(r'password|credential|ssh.key|\.ssh[/\\]', 2, "credential/ssh ref")
_p(r'\.aws[/\\]credentials|AWS_ACCESS_KEY|AWS_SECRET', 3, "AWS credentials")
_p(r'\.docker[/\\]config\.json|\.kube[/\\]config', 2, "cloud config")
_p(r'/etc/passwd', 3, "/etc/passwd")
_p(r'\bbrowser_cookie3\b', 3, "browser_cookie3")
_p(r'cookies|credit_cards|moz_cookies|moz_logins', 2, "browser DB tables")

# --- Shady URLs & domains (from guarddog shady-links) ---
_p(r'discord\.com/api/webhooks|discordapp\.com/api/webhooks', 3, "discord webhook")
_p(r'api\.telegram\.org', 3, "telegram API")
_p(r'ngrok\.io|trycloudflare\.com|localhost\.run', 3, "tunnel service")
_p(r'burpcollaborator\.(net|me)|oastify\.com|interact\.sh', 3, "OOB exfil service")
_p(r'webhook\.site|pipedream\.net', 3, "webhook testing")
_p(r'pastebin\.com|paste\.ee|hastebin\.com|ghostbin', 2, "paste service")
_p(r'transfer\.sh|filetransfer\.io|sendspace\.com', 2, "file transfer")
_p(r'bit\.ly|tinyurl\.com|is\.gd|t\.co', 1, "URL shortener")
_p(r'ipinfo\.io|checkip\.dyndns|jsonip\.com|ipify\.org|ifconfig\.me', 2, "IP lookup")

# Suspicious TLDs
_p(r'https?://[^\s"\']+\.(xyz|tk|ml|ga|cf|gq|pw|top|club|sbs|bid|ws|icu|cam|zip)\b', 2, "suspicious TLD")

# Raw IP addresses (exclude common local/DNS)
_p(r'(?<!\d)(?!127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|1\.1\.1\.1|8\.8\.8\.8)'
   r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])', 1, "raw IP address")

# --- Steganography ---
_p(r'\bsteganography\b|stegpy|lsb\.reveal|stegano', 3, "steganography")

# --- DLL / native injection ---
_p(r'\bWriteProcessMemory\b', 3, "WriteProcessMemory")
_p(r'\bCreateRemoteThread\b', 3, "CreateRemoteThread")
_p(r'\bLoadLibrary[AW]?\b', 2, "LoadLibrary")
_p(r'\bctypes\.(CDLL|WinDLL|cdll|windll)\b', 2, "ctypes DLL")
_p(r'\bLD_PRELOAD\b', 3, "LD_PRELOAD")
_p(r'rundll32|regsvr32|mshta|cmstp|InstallUtil', 3, "LOLBIN proxy exec")

# --- Setup.py install hooks ---
_p(r'cmdclass\s*=\s*\{[^}]*(install|develop|egg_info)', 3, "cmdclass override")

# --- Silent execution ---
_p(r'subprocess\.DEVNULL', 2, "subprocess.DEVNULL")
_p(r'CREATE_NO_WINDOW|WindowStyle\s+Hidden', 3, "hidden window")
_p(r'-EncodedCommand\b', 3, "PowerShell encoded cmd")

# --- Clipboard ---
_p(r'\bpyperclip\b', 2, "pyperclip")
_p(r'read_clipboard|to_clipboard', 1, "clipboard access")

# --- Unicode homoglyph obfuscation (non-ASCII in identifier positions) ---
# Detect files using non-ASCII chars that look like latin letters
_p(r'[\u0400-\u04FF\u00C0-\u024F\u1D00-\u1EFF\u2070-\u209F\u2100-\u214F'
   r'\uFF00-\uFFEF\U0001D400-\U0001D7FF]{3,}', 2, "unicode homoglyph")


# ─── Heuristic checks (not simple regex) ─────────────────────────────────────

def _check_obfuscation_heuristics(content: str, lines: List[str]) -> List[Tuple[int, str]]:
    """
    Heuristic checks for obfuscation patterns that can't be captured
    by a single regex. Returns list of (weight, reason).
    """
    findings = []

    # 1. Long lines (>500 chars of non-whitespace) - packed/minified malicious code
    for i, line in enumerate(lines):
        stripped = line.strip()
        if len(stripped) > 500 and not stripped.startswith(('#', '//', '/*', '*', '"""', "'''")):
            findings.append((2, f"long line ({len(stripped)} chars) at line {i+1}"))
            break  # one is enough to flag

    # 2. High hex density - shellcode or encoded payloads
    hex_pattern = re.compile(r'\\x[0-9a-fA-F]{2}')
    hex_matches = hex_pattern.findall(content)
    if len(hex_matches) >= 10:
        findings.append((3, f"high hex density ({len(hex_matches)} hex escapes)"))

    # 3. JSFuck / bracket-based obfuscation
    jsfuck = re.compile(r'[\[\]\(\)\+\!]{15,}')
    if jsfuck.search(content):
        findings.append((3, "JSFuck/bracket obfuscation"))

    # 4. Whitespace hiding (150+ spaces hiding code)
    ws_hiding = re.compile(r'^.{0,50}[\t ]{150,}.{10,}$', re.MULTILINE)
    if ws_hiding.search(content):
        findings.append((3, "whitespace-hidden code"))

    # 5. _0x style name mangling (JavaScript obfuscators)
    name_mangle = re.compile(r'\bfunction\s+_0x[a-fA-F0-9]+\s*\(')
    if name_mangle.search(content):
        findings.append((3, "_0x name mangling"))
    # Also variable declarations
    var_mangle = re.compile(r'\b(var|let|const)\s+_0x[a-fA-F0-9]+\s*=')
    if var_mangle.search(content):
        findings.append((2, "_0x variable mangling"))

    # 6. String entropy check - find suspiciously long string literals
    long_strings = re.findall(r'["\'][^"\']{100,}["\']', content)
    for s in long_strings[:5]:  # check up to 5
        entropy = _shannon_entropy(s)
        if entropy > 4.5:  # high entropy = likely encoded/encrypted
            findings.append((2, f"high-entropy string (H={entropy:.1f})"))
            break

    # 7. Excessive chr()/fromCharCode calls (character-by-character reconstruction)
    chr_count = len(re.findall(r'\bchr\s*\(\s*\d+\s*\)', content))
    fcc_count = len(re.findall(r'fromCharCode\s*\(\s*\d+', content))
    if chr_count >= 5:
        findings.append((3, f"chr() reconstruction ({chr_count} calls)"))
    if fcc_count >= 5:
        findings.append((3, f"fromCharCode reconstruction ({fcc_count} calls)"))

    return findings


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _has_executable_code(content: str) -> bool:
    """
    Check if file content has actual executable code
    (not just comments, docstrings, or whitespace).
    """
    lines = content.splitlines()
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        # Python comments
        if stripped.startswith('#'):
            continue
        # JS single-line comments
        if stripped.startswith('//'):
            continue
        # Simple heuristic: if there's a non-comment, non-empty line, it has code
        # (we don't try to parse multi-line comments/docstrings perfectly -
        #  if a file is ONLY docstrings it's very unlikely to be malicious)
        if stripped not in ('"""', "'''", '/*', '*/', '*'):
            return True
    return False


# ─── Install hook resolution ─────────────────────────────────────────────────

def _resolve_npm_hook_files(package_path: Path) -> List[str]:
    """Parse package.json to find files referenced in install hooks."""
    pkg_json = package_path / "package" / "package.json"
    if not pkg_json.exists():
        pkg_json = package_path / "package.json"
    if not pkg_json.exists():
        return []

    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    hook_files = []
    scripts = data.get("scripts", {})
    for hook in ("preinstall", "postinstall", "install", "prepare"):
        cmd = scripts.get(hook, "")
        if not cmd:
            continue
        # Extract file references: "node index.js", "sh script.sh", etc.
        for token in cmd.split():
            if token.endswith((".js", ".mjs", ".cjs", ".sh", ".py", ".ts")):
                hook_files.append(token)

    # Also check "main" field
    main = data.get("main", "")
    if main:
        hook_files.append(main)

    return hook_files


def _resolve_pypi_hook_files(package_path: Path) -> List[str]:
    """Parse setup.py to find files referenced in cmdclass or similar hooks."""
    setup_py = package_path / "setup.py"
    if not setup_py.exists():
        return []

    try:
        content = setup_py.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    hook_files = []
    # Look for imports that might be hook classes
    # e.g., "from mypackage.installer import CustomInstall"
    import_refs = re.findall(
        r'from\s+([\w.]+)\s+import\s+\w+', content
    )
    for mod in import_refs:
        # Convert module path to file path
        mod_path = mod.replace(".", "/") + ".py"
        hook_files.append(mod_path)

    return hook_files


# ─── Main filter logic ────────────────────────────────────────────────────────

def _should_skip_dir(dirname: str) -> bool:
    """Check if a directory should be entirely skipped."""
    lower = dirname.lower()
    return any(skip in lower for skip in SKIP_DIR_PATTERNS)


def _should_skip_file(filepath: Path) -> Optional[str]:
    """
    Check if a file should be skipped entirely.
    Returns reason string if skipped, None if should continue.
    """
    name = filepath.name
    name_lower = name.lower()
    suffix = filepath.suffix.lower()

    if name in SKIP_FILENAMES:
        return f"skip filename: {name}"

    if suffix in SKIP_EXTENSIONS:
        return f"skip extension: {suffix}"

    # Skip bundled/minified files (build artifacts, not source code)
    for pattern in SKIP_BUNDLED_PATTERNS:
        if name_lower.endswith(pattern):
            return f"skip bundled: {pattern}"

    # Skip files that are too large (likely bundled/generated code)
    try:
        file_size = filepath.stat().st_size
        if file_size > MAX_FILE_SIZE_BYTES:
            size_kb = file_size // 1024
            return f"skip large file: {size_kb}KB > {MAX_FILE_SIZE_BYTES // 1024}KB limit"
    except OSError:
        pass

    # Additional non-code extensions (case-insensitive check)
    if suffix in {".json", ".cfg", ".ini", ".toml", ".yaml", ".yml"}:
        # Keep package.json, setup.cfg, pyproject.toml as they might be entry-point
        # but those are handled in Layer 2. Other config files are skippable.
        if name not in {"package.json", "setup.cfg", "pyproject.toml"}:
            return f"skip config: {name}"

    return None


def _is_entry_point(filepath: Path, package_path: Path,
                    package_manager: str, hook_files: List[str]) -> bool:
    """Check if file is a must-analyze entry point."""
    name = filepath.name
    rel = str(filepath.relative_to(package_path))

    entry_points = NPM_ENTRY_POINTS if package_manager == "npm" else PYPI_ENTRY_POINTS

    if name in entry_points:
        return True

    # Check if file is referenced by install hooks
    for hook_file in hook_files:
        if rel.endswith(hook_file) or name == hook_file:
            return True

    # Top-level __init__.py for PyPI
    if package_manager == "pypi" and name == "__init__.py":
        # Check if it's at most 2 levels deep (top-level package __init__)
        depth = len(filepath.relative_to(package_path).parts)
        if depth <= 3:
            return True

    return False


def _score_file(filepath: Path) -> Dict:
    """
    Score a code file for suspiciousness.
    Returns dict with score, reasons, and category breakdown.
    """
    try:
        content = filepath.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"score": 0, "reasons": ["unreadable"], "error": True}

    if not content.strip():
        return {"score": 0, "reasons": ["empty"], "skip": True}

    if not _has_executable_code(content):
        return {"score": 0, "reasons": ["no executable code"], "skip": True}

    lines = content.splitlines()
    score = 0
    reasons = []

    # Apply regex patterns
    for regex, weight, name in _PATTERNS:
        if regex.search(content):
            score += weight
            reasons.append(name)

    # Apply heuristic checks
    heuristic_findings = _check_obfuscation_heuristics(content, lines)
    for weight, reason in heuristic_findings:
        score += weight
        reasons.append(reason)

    return {"score": score, "reasons": reasons}


def filter_package(package_path: str, package_manager: str = "pypi") -> Dict:
    """
    Main entry point: scan a package directory and return prioritized file list.

    Args:
        package_path: Path to unzipped package directory
        package_manager: "pypi" or "npm"

    Returns:
        Dict with total_files, skipped, must_analyze, suspicious, analyze_list
    """
    root = Path(package_path)
    package_manager = package_manager.lower()

    # Resolve install hook file references
    hook_files = []
    if package_manager == "npm":
        hook_files = _resolve_npm_hook_files(root)
    else:
        hook_files = _resolve_pypi_hook_files(root)

    # Find README / package description files
    readme_files = []
    for name in ("README.md", "README", "README.rst", "README.txt",
                 "PKG-INFO", "package.json"):
        for f in root.rglob(name):
            readme_files.append(str(f.relative_to(root)))

    total_files = 0
    skipped = []
    must_analyze = []
    suspicious = []
    scored_but_clean = []

    for dirpath, dirnames, filenames in os.walk(root):
        # Filter out skip directories in-place (prevents os.walk from descending)
        dirnames[:] = [d for d in dirnames if not _should_skip_dir(d)]

        for filename in filenames:
            filepath = Path(dirpath) / filename
            total_files += 1
            rel_path = str(filepath.relative_to(root))

            # Layer 1: Skip non-code files
            skip_reason = _should_skip_file(filepath)
            if skip_reason:
                skipped.append({"file": rel_path, "reason": skip_reason})
                continue

            # Layer 2: Must-analyze entry points
            if _is_entry_point(filepath, root, package_manager, hook_files):
                must_analyze.append(rel_path)
                continue

            # Layer 3: Score remaining code files
            code_extensions = {
                ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
                ".sh", ".bash", ".bat", ".ps1", ".cmd", ".vbs",
                ".rb", ".go", ".rs", ".c", ".cpp", ".h",
            }
            if filepath.suffix.lower() not in code_extensions:
                skipped.append({"file": rel_path, "reason": f"non-code extension: {filepath.suffix}"})
                continue

            result = _score_file(filepath)

            if result.get("skip") or result.get("error"):
                skipped.append({"file": rel_path, "reason": result["reasons"][0]})
                continue

            if result["score"] >= 2:
                suspicious.append({
                    "file": rel_path,
                    "score": result["score"],
                    "reasons": result["reasons"],
                })
            else:
                scored_but_clean.append({"file": rel_path, "score": result["score"]})

    # Sort suspicious by score descending
    suspicious.sort(key=lambda x: x["score"], reverse=True)

    # Build final analyze list: must_analyze first, then suspicious by score
    analyze_list = list(must_analyze) + [s["file"] for s in suspicious]

    return {
        "package_path": package_path,
        "package_manager": package_manager,
        "total_files": total_files,
        "readme_files": readme_files,
        "skipped_count": len(skipped),
        "skipped": skipped,
        "must_analyze": must_analyze,
        "suspicious": suspicious,
        "clean_code_files": scored_but_clean,
        "analyze_list": analyze_list,
        "analyze_count": len(analyze_list),
    }


def main():
    if len(sys.argv) < 3:
        print(json.dumps({
            "error": "Usage: python file_filter.py <package_path> <package_manager>"
        }))
        sys.exit(1)

    package_path = sys.argv[1]
    package_manager = sys.argv[2]

    if not Path(package_path).exists():
        print(json.dumps({"error": f"Path not found: {package_path}"}))
        sys.exit(1)

    result = filter_package(package_path, package_manager)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
