"""Canonical ecosystems for the malicious-package threat table.

The extraction rules (prompts/EntityRules/entity-1) define 13 ecosystems. Sources
write many spellings of them (pip/PyPI, rubygems/RubyGem, cargo/Rust, "Chrome Web
Store", LLM lists like "['npm', 'pypi']"), and blog extraction also produces rows
that are not packages at all (CVE ids, malware families, OS components). The
merger uses this module as the single gate into intelliradar_threat; the raw
values stay untouched in intelliradar_analysis.
"""
import re
from typing import Optional

ECOSYSTEMS = ("pypi", "npm", "maven", "nuget", "rubygem", "go", "vscode", "mcp",
              "skill", "chrome", "crates", "packagist", "wordpress")

# lowercased, whitespace-collapsed raw value -> canonical ecosystem
_ALIASES = {
    "pypi": "pypi", "pip": "pypi",
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "vlt": "npm", "bun": "npm",
    "maven": "maven", "maven central": "maven",
    "nuget": "nuget",
    "rubygem": "rubygem", "rubygems": "rubygem", "gem": "rubygem",
    "go": "go", "golang": "go",
    "vscode": "vscode", "vsix": "vscode", "vsc": "vscode", "vs code": "vscode",
    "vscode marketplace": "vscode", "vs code marketplace": "vscode",
    "open vsx": "vscode", "openvsx": "vscode", "open vsx registry": "vscode",
    "mcp": "mcp",
    "skill": "skill", "skills": "skill", "clawhub": "skill", "skills.sh": "skill",
    "openclaw": "skill",
    "chrome": "chrome", "chrome web store": "chrome", "chrome extension": "chrome",
    "chrome_extension": "chrome", "chrome web store extension": "chrome",
    "crates": "crates", "crates.io": "crates", "cargo": "crates", "rust": "crates",
    "rust crate": "crates", "rust crates": "crates",
    "packagist": "packagist", "composer": "packagist", "php composer": "packagist",
    "wordpress": "wordpress", "wordpress plugin": "wordpress",
}

_CVE_LIKE = re.compile(r"^(CVE-\d{4}-\d+|GHSA(-[0-9a-z]{4}){3})$", re.I)
_PLACEHOLDER = {"", "n/a", "na", "none", "null", "unknown", "unnamed", "-"}

# Registry naming rules, applied to names extracted from free text only.
_NAME_RULES = {
    "npm": re.compile(r"^(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$", re.I),
    "pypi": re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$", re.I),
    # groupId:artifactId[:version] -- a bare word ("Spring4Shell", "log4j") is a
    # product or vulnerability name, not a Maven coordinate (NTU review 6.5)
    "maven": re.compile(r"^[a-z0-9_.-]+:[a-z0-9_.-]+(:[a-z0-9_.-]+)?$", re.I),
    "nuget": re.compile(r"^[a-z0-9_.-]+$", re.I),
    "rubygem": re.compile(r"^[a-z0-9_.-]+$", re.I),
    "go": re.compile(r"^[a-z0-9._~/-]+$", re.I),
    "crates": re.compile(r"^[a-z0-9_-]+$", re.I),
    "packagist": re.compile(r"^[a-z0-9_.-]+/[a-z0-9_.-]+$", re.I),
}
_MAX_NAME = 214  # npm's limit, the longest of the registries


def _one(raw: str) -> Optional[str]:
    key = re.sub(r"\s+", " ", raw.strip().strip("'\"").lower())
    key = re.sub(r"\s*\(.*\)$", "", key)  # "Packagist (PHP)" -> "packagist"
    return _ALIASES.get(key)


def canonical_ecosystem(raw) -> Optional[str]:
    """Map a raw Package Manager value to one of ECOSYSTEMS, or None.

    Lists (real or stringified) are accepted only when every element maps to
    the same ecosystem; a package claimed for several ecosystems is ambiguous."""
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)):
        parts = [str(x) for x in raw]
    else:
        s = str(raw).strip()
        if s.startswith("[") and s.endswith("]"):
            parts = [p for p in re.split(r"\s*,\s*", s[1:-1]) if p.strip()]
        elif "," in s:
            parts = s.split(",")
        else:
            parts = [s]
    found = {_one(p) for p in parts}
    if len(found) != 1 or None in found:
        return None
    return found.pop()


def is_package_name(name, ecosystem: str, curated: bool) -> bool:
    """Reject rows that are not a package of `ecosystem`.

    Every source: empty/placeholder names and CVE/GHSA ids (those belong to the
    vulnerability feed). Free-text (LLM) sources additionally must follow the
    registry's naming rules, which drops sentences, malware families and product
    names. Curated databases publish real registry names and are not re-validated."""
    if not isinstance(name, str):
        return False
    n = name.strip()
    if n.lower() in _PLACEHOLDER or _CVE_LIKE.match(n) or len(n) > _MAX_NAME:
        return False
    if curated:
        return True
    if "\n" in n:
        return False
    rule = _NAME_RULES.get(ecosystem)
    if rule is not None:
        return bool(rule.match(n))
    # vscode / chrome / mcp / skill / wordpress: ids or display names
    return len(n) <= 128 and not re.search(r"[.!?]\s", n)
