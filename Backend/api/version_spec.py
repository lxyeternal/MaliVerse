"""Parse free-form version strings from threat intelligence into structured ranges.

Threat feeds and LLM extraction emit versions as arbitrary prose: exact versions
("1.2.3"), bounds ("<=1.21.8"), intervals ("5.2.0 to 5.2.19"), wildcards ("all
versions") and outright noise (CVE ids, dates). Storing those verbatim makes it
impossible to answer "is version X affected?", so every writer and every reader
goes through this module instead.

Output model mirrors OSV's affected[].ranges — introduced/last_affected, both
inclusive — because OSV is already one of our ingestion sources.

Branch-line semantics: advisories list one upper bound per maintained release
line ("<=1.20, <=1.21.8, <=1.22.1" means 1.21.9 IS fixed). Bounds are therefore
grouped by major.minor and each one caps only its own line; the lowest line keeps
an open lower bound. A literal union would wrongly mark 1.21.9 as affected.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

# Strings that mean "every version is affected".
WILDCARD_TOKENS = {
    "*", "all", "any", "latest", "all versions", "all version",
    ">= 0", ">=0", "> 0", ">0", "[0,)", "[0,]", "[*]", "*.*.*", "x.x.x",
    "所有版本", "全部版本",
}

# Noise that must never be treated as a version.
_CVE_RE = re.compile(r"^(CVE|GHSA|MAL|OSV|SNYK|DSA|RHSA)[-:]", re.I)
_DATE_RE = re.compile(r"^\d{1,2}[-/][A-Za-z]{3,}[-/]\d{2,4}$|^\d{4}-\d{2}-\d{2}$")

# A version core: 1, 1.2, 1.2.3, 1.2.3.4 optionally followed by a suffix
# (9.5p1, 2.0-beta9, 11.0.0-M16, 1.0.0_rc1).
_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)([.\-_+]?[A-Za-z][A-Za-z0-9.\-_]*)?$")

_UPPER_RE = re.compile(r"^(<=|<|=<)\s*v?(.+)$")
_LOWER_RE = re.compile(r"^(>=|>|=>)\s*v?(.+)$")
_EXACT_RE = re.compile(r"^=\s*v?(.+)$")
# ">= 2.0.0 && <= 2.1.0", ">=2.0.0, <=2.1.0"
_COMPOUND_RE = re.compile(
    r"^(>=?|=>)\s*v?([^\s&,|]+)\s*(?:&&|,|\|\||and)\s*(<=?|=<)\s*v?([^\s&,|]+)$", re.I
)
# "5.2.0 to 5.2.19", "5.2.0 through 5.2.19", "8.5.0-8.5.98"
_INTERVAL_RE = re.compile(
    r"^v?(\d[\w.\-]*)\s*(?:-|–|—|~|to|through|until)\s*v?(\d[\w.\-]*)$", re.I
)


# "14.5.0 and earlier" often reaches us split across elements, leaving a bare
# "earlier" next to the versions. Dropping it would shrink the range to a single
# point and under-report every older patch, so it is treated as a direction flag.
_EARLIER_TOKENS = {"earlier", "and earlier", "or earlier", "older", "and older",
                   "older versions", "prior", "and prior", "or below", "below",
                   "及更早", "及以下", "以下版本"}
# "All versions prior to 2.4.4.RELEASE" / "before 12.1.0.0" — an exclusive upper
# bound written as prose. Treating it as a wildcard would flag every version.
_PRIOR_RE = re.compile(
    r"^(?:all\s+versions?\s+)?(?:prior\s+to|before|earlier\s+than)\s+v?([\d][\w.\-]*)$", re.I)
# "5.8.5+" — everything from that version onwards.
_PLUS_RE = re.compile(r"^v?([\d][\w.\-]*)\+$")


def _is_noise(token: str) -> bool:
    return bool(_CVE_RE.match(token) or _DATE_RE.match(token))


def parse_version(token: str) -> Optional[Tuple[List[int], str]]:
    """Split a single version into (numeric parts, suffix) or None if not a version."""
    if not token:
        return None
    m = _VERSION_RE.match(token.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    return nums, (m.group(2) or "").lower()


def compare_versions(a: str, b: str) -> Optional[int]:
    """-1/0/1 comparing two version strings; None when either is unparseable.

    A suffixed build sorts below the bare release (2.0-beta9 < 2.0) since
    advisories use suffixes for pre-releases far more often than for patches.
    """
    pa, pb = parse_version(a), parse_version(b)
    if pa is None or pb is None:
        return None
    na, sa = pa
    nb, sb = pb
    length = max(len(na), len(nb))
    na = na + [0] * (length - len(na))
    nb = nb + [0] * (length - len(nb))
    if na != nb:
        return -1 if na < nb else 1
    if sa == sb:
        return 0
    if not sa:
        return 1          # bare release outranks any suffixed build
    if not sb:
        return -1
    return -1 if sa < sb else 1


def compare_at_bound_precision(version: str, bound: str) -> Optional[int]:
    """Compare `version` to a range endpoint, at the endpoint's own precision.

    Advisories name a release line by its prefix: "<=1.20" means the whole 1.20
    line (1.20.14 included), not literally 1.20.0 — Go 1.20 went EOL unpatched,
    so every 1.20.x is affected. Comparing strictly would drop those patches and
    under-report. Only the components the bound actually states are compared.
    """
    pv, pb = parse_version(version), parse_version(bound)
    if pv is None or pb is None:
        return None
    nv, sv = pv
    nb, sb = pb
    width = min(len(nv), len(nb))
    head_v, head_b = nv[:width], nb[:width]
    if head_v != head_b:
        return -1 if head_v < head_b else 1
    if len(nb) < len(nv):
        # Bound names only a line prefix and the version sits in it — 1.20.14 is
        # inside "1.20". Report equal so an inclusive bound accepts it.
        return 0
    # Bound is at least as precise as the version: fall back to a full compare.
    return compare_versions(version, bound)


def _branch_key(version: str) -> Optional[Tuple[int, int]]:
    parsed = parse_version(version)
    if parsed is None:
        return None
    nums = parsed[0]
    return (nums[0], nums[1] if len(nums) > 1 else 0)


def _apply_branch_semantics(upper_bounds: List[str],
                            other_branches: Optional[set] = None) -> List[Dict[str, Any]]:
    """Turn bare upper bounds into per-release-line ranges (see module docstring).

    `other_branches` carries release lines already described explicitly elsewhere
    in the same advisory. The lowest bound only gets an open lower bound when no
    such line sits below it — otherwise "<=9.0.85" alongside "8.5.0-8.5.98" would
    swallow 8.5.99, which that line already fixed.
    """
    groups: Dict[Tuple[int, int], str] = {}
    for bound in upper_bounds:
        key = _branch_key(bound)
        if key is None:
            continue
        current = groups.get(key)
        if current is None or (compare_versions(bound, current) or 0) > 0:
            groups[key] = bound

    other_branches = other_branches or set()
    ranges = []
    for index, key in enumerate(sorted(groups)):
        bound = groups[key]
        # A lone bound is literal ("before 4.17.12" covers every earlier version);
        # only when several lines are capped does the split become meaningful.
        has_lower_explicit = (len(groups) > 1
                              and any(other < key for other in other_branches))
        if index == 0 and not has_lower_explicit:
            introduced = "0"
        else:
            introduced = f"{key[0]}.{key[1]}.0"
        ranges.append({
            "introduced": introduced,
            "last_affected": bound,
            "inferred": len(groups) > 1,   # branch split is a heuristic, flag it
        })
    return ranges


def parse_specs(raw_versions: Any) -> Dict[str, Any]:
    """Normalize a raw version list into display strings + structured ranges.

    Returns {"versions": [...], "ranges": [...], "wildcard": bool, "dropped": [...]}.
    "versions" keeps human-readable text for the UI; "ranges" is what matching uses.
    """
    if raw_versions is None:
        raw_versions = []
    if isinstance(raw_versions, str):
        raw_versions = [raw_versions]
    if not isinstance(raw_versions, list):
        raw_versions = [str(raw_versions)]

    tokens = [str(v).strip() for v in raw_versions if v is not None and str(v).strip()]
    if not tokens:
        return {"versions": ["*"], "ranges": [{"introduced": "0", "last_affected": None}],
                "wildcard": True, "dropped": []}

    wildcard = False
    exact: List[str] = []
    uppers: List[str] = []
    fixed_bounds: List[str] = []          # exclusive upper bounds ("prior to X", "<X")
    ranges: List[Dict[str, Any]] = []
    dropped: List[str] = []
    display: List[str] = []

    earlier_marker = False
    for token in tokens:
        low = token.lower()
        if low in WILDCARD_TOKENS:
            wildcard = True
            continue
        if low in _EARLIER_TOKENS:
            earlier_marker = True      # "<version> and earlier" split across elements
            continue
        prior = _PRIOR_RE.match(token)
        if prior and parse_version(prior.group(1)):
            fixed_bounds.append(prior.group(1))
            display.append(token)
            continue
        plus = _PLUS_RE.match(token)
        if plus and parse_version(plus.group(1)):
            ranges.append({"introduced": plus.group(1), "last_affected": None})
            display.append(token)
            continue
        if _is_noise(token):
            dropped.append(token)          # CVE ids / dates never belong here
            continue

        compound = _COMPOUND_RE.match(token)
        if compound:
            lo, hi = compound.group(2), compound.group(4)
            if parse_version(lo) and parse_version(hi):
                ranges.append({"introduced": lo, "last_affected": hi})
                display.append(token)
                continue

        interval = _INTERVAL_RE.match(token)
        if interval:
            lo, hi = interval.group(1), interval.group(2)
            if parse_version(lo) and parse_version(hi):
                ranges.append({"introduced": lo, "last_affected": hi})
                display.append(token)
                continue

        upper = _UPPER_RE.match(token)
        if upper:
            bound = upper.group(2).strip()
            if parse_version(bound):
                if upper.group(1) == "<":
                    # Strict: "<2.0" must not include 2.0 itself.
                    fixed_bounds.append(bound)
                else:
                    uppers.append(bound)
                display.append(token)
                continue

        lower = _LOWER_RE.match(token)
        if lower:
            bound = lower.group(2).strip()
            if parse_version(bound):
                ranges.append({"introduced": bound, "last_affected": None})
                display.append(token)
                continue

        eq = _EXACT_RE.match(token)
        candidate = eq.group(1).strip() if eq else token
        if parse_version(candidate):
            exact.append(candidate)
            display.append(candidate)
            continue

        # Unparseable but plausibly a real version ("2.26.1-1ubuntu1~16.04.10",
        # "2018 Hotfix 5"): keep it visible instead of deleting evidence. It just
        # contributes no range, so matching falls back to the legacy text path.
        display.append(token)

    if wildcard:
        # A universal marker subsumes everything else that was listed with it.
        return {"versions": ["*"], "ranges": [{"introduced": "0", "last_affected": None}],
                "wildcard": True, "dropped": dropped}

    # Release lines described explicitly (intervals, exact versions) constrain how
    # far the lowest bare bound may reach downwards.
    other_branches = set()
    for rng in ranges:
        for endpoint in (rng.get("introduced"), rng.get("last_affected")):
            key = _branch_key(endpoint) if endpoint else None
            if key:
                other_branches.add(key)
    for version in exact:
        key = _branch_key(version)
        if key:
            other_branches.add(key)

    ranges.extend(_apply_branch_semantics(uppers, other_branches))
    # Same per-release-line treatment for exclusive bounds: an advisory listing
    # "prior to 2.4.4.RELEASE" and "prior to 3.0.5.RELEASE" fixed each line
    # separately, so 2.4.4 is safe even though it is below 3.0.5.
    for rng in _apply_branch_semantics(fixed_bounds, other_branches):
        ranges.append({"introduced": rng["introduced"],
                       "fixed": rng["last_affected"],
                       "inferred": rng.get("inferred", False)})

    if earlier_marker and exact:
        # "14.5.0 and earlier": the listed versions are upper bounds of their
        # release lines, not single affected points.
        ranges.extend(_apply_branch_semantics(exact, other_branches))
    else:
        # Exact versions only add a range when no bound already covers them, so a
        # record listing both "9.0.85" and "<=9.0.85" doesn't carry a duplicate.
        for version in exact:
            if is_affected(version, ranges) is not True:
                ranges.append({"introduced": version, "last_affected": version})

    versions = sorted(set(display))
    if not versions:
        # Only definitive noise (CVE ids / dates) was present — record nothing
        # rather than inventing a wildcard, so a bad extraction can't silently
        # widen a threat to "all versions".
        return {"versions": [], "ranges": [], "wildcard": False, "dropped": dropped}
    return {"versions": versions, "ranges": ranges, "wildcard": False, "dropped": dropped}


def is_affected(version: str, ranges: List[Dict[str, Any]]) -> Optional[bool]:
    """Is `version` inside any range? None when the comparison isn't decidable."""
    if not ranges:
        return None
    target = parse_version(str(version).strip())
    if target is None:
        return None

    undecided = False
    for rng in ranges:
        introduced = rng.get("introduced")
        last = rng.get("last_affected")
        if introduced in (None, "", "0"):
            lower_ok = True
        else:
            cmp_low = compare_at_bound_precision(str(version), str(introduced))
            if cmp_low is None:
                undecided = True
                continue
            lower_ok = cmp_low >= 0
        fixed = rng.get("fixed")
        if fixed not in (None, ""):
            cmp_fix = compare_at_bound_precision(str(version), str(fixed))
            if cmp_fix is None:
                undecided = True
                continue
            upper_ok = cmp_fix < 0          # exclusive: the fixed release is safe
        elif last in (None, ""):
            upper_ok = True
        else:
            cmp_high = compare_at_bound_precision(str(version), str(last))
            if cmp_high is None:
                undecided = True
                continue
            upper_ok = cmp_high <= 0
        if lower_ok and upper_ok:
            return True
    return None if undecided else False
