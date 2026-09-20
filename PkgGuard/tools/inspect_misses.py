#!/usr/bin/env python3
"""Where did the detector go blind on the packages OSV says are malicious but we ALLOWed?

For each archive the three static stages are re-run in isolation and a wide-net scan
of *every* member (any extension, full line length) is added, so the loss can be pinned
to one of:

  COVERAGE   the payload sits in a file the extractor never reads (wrong extension,
             over the size cap, only in a hook script, minified past the probe cap)
  FEATURES   the extractor read the file but produced (almost) no features
  RULES      indicators are present (evidence.collect sees them) but no rule fired and
             the model scored low  -> a rule/model gap, not an extraction gap
  NO_CODE    nothing executable in the archive at all (typosquat / dependency-confusion
             listing, or the malicious version is a different one)

Input: /tmp/miss_paths.json (from the eval harness). Output: /tmp/miss_inspect.json + table.
"""

import json
import os
import re
import sys
import tarfile
import zipfile
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
from detector import extract as _extract, evidence as _evidence, rules as _rules  # noqa: E402

CODE_EXT = {".py", ".js", ".cjs", ".mjs", ".ts", ".json", ".cfg", ".toml"}
PY_ONLY = {".py"}
WIDE = re.compile(
    r"(child_process|subprocess|os\.system|os\.popen|\beval\(|\bexec\(|\bFunction\(|__import__|"
    r"marshal\.loads|pickle\.loads|base64\.b64decode|atob\(|Buffer\.from\([^)]*base64|"
    r"\bsocket\.|\.connect\(|requests\.(get|post)|urllib|urlopen|http\.get|https\.get|fetch\(|axios|"
    r"XMLHttpRequest|webhook|discord(app)?\.com|telegram|pastebin|ngrok|burpcollaborator|oastify|"
    r"curl |wget |powershell|cmd\.exe|/dev/tcp|bash -c|sh -c|nohup|crontab|\.ssh/|\.aws/|"
    r"\.npmrc|\.env\b|process\.env|os\.environ|getpass|whoami|hostname|ifconfig|ipconfig|"
    r"\\x[0-9a-f]{2}\\x[0-9a-f]{2}|_0x[0-9a-f]{4}|chr\(\d+\)|fromCharCode|\bpostinstall\b|"
    r"\bpreinstall\b|cmdclass|install_requires|setup\(|keylog|clipboard|screenshot|wallet|"
    r"metamask|exodus|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
    re.I,
)


def members(path):
    """[(name, size, bytes_or_None)] for every member, reading up to 4 MB each."""
    out = []
    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t.getmembers():
                    if not m.isfile():
                        continue
                    data = t.extractfile(m).read() if m.size <= 4_000_000 else None
                    out.append((m.name, m.size, data))
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if i.is_dir():
                        continue
                    data = z.read(i) if i.file_size <= 4_000_000 else None
                    out.append((i.filename, i.file_size, data))
    except Exception as e:
        out.append(("<unreadable: %s>" % e, 0, None))
    return out


def inspect(row):
    path, eco = row["path"], row["ecosystem"]
    mem = members(path)
    exts = Counter(os.path.splitext(n)[1].lower() or "<none>" for n, _, _ in mem)
    read_ext = PY_ONLY if eco == "pypi" else CODE_EXT
    cap = 3_000_000 if eco == "pypi" else 2_000_000

    wide_hits = defaultdict(list)          # file -> [tokens]
    unread_with_hits = []                  # files the extractor would skip that carry signal
    max_line = 0
    for name, size, data in mem:
        if data is None:
            continue
        text = data.decode("utf-8", "ignore")
        for line in text.splitlines():
            max_line = max(max_line, len(line))
        toks = sorted({m.group(0).lower()[:24] for m in WIDE.finditer(text)})
        if not toks:
            continue
        wide_hits[name] = toks
        ext = os.path.splitext(name)[1].lower()
        is_hook = os.path.basename(name) in ("package.json", "setup.py", "setup.cfg", "pyproject.toml")
        if (ext not in read_ext and not is_hook) or size > cap:
            unread_with_hits.append((name, size, toks[:6]))

    try:
        _, feats = _extract.extract(path, eco)
    except Exception as e:
        feats = {"meta_exc": str(e)[:80]}
    nonzero = {k: v for k, v in (feats or {}).items() if v and not k.startswith("meta_")}
    fired = []
    review = []
    try:
        fired = _rules.fired(feats, eco)
        review = _rules.review_fired(feats, eco)
    except Exception:
        pass
    try:
        ev = _evidence.collect(path)
    except Exception:
        ev = []
    ev_kinds = Counter(e.get("kind") for e in ev if isinstance(e, dict))

    code_files = [n for n, _, _ in mem if os.path.splitext(n)[1].lower() in CODE_EXT]
    if not code_files and not wide_hits:
        cause = "NO_CODE"
    elif unread_with_hits and not ev:
        cause = "COVERAGE"
    elif len(nonzero) <= 2 and wide_hits:
        cause = "FEATURES"
    elif ev or wide_hits:
        cause = "RULES"
    else:
        cause = "NO_SIGNAL"

    return {
        "name": row.get("real_name") or row["name"], "version": row["version"], "eco": eco,
        "cause": cause, "n_members": len(mem), "exts": dict(exts.most_common(6)),
        "max_line_len": max_line, "score": row.get("score"),
        "nonzero_features": len(nonzero),
        "top_features": sorted(nonzero, key=lambda k: -abs(float(nonzero[k])) if isinstance(nonzero[k], (int, float)) else 0)[:8],
        "block_fired": fired, "review_fired": review,
        "evidence_kinds": dict(ev_kinds),
        "wide_files": len(wide_hits),
        "wide_tokens": sorted({t for ts in wide_hits.values() for t in ts})[:12],
        "unread_with_signal": unread_with_hits[:4],
    }


def main():
    rows = [r for r in json.load(open("/tmp/miss_paths.json")) if r.get("on_disk")]
    results = []
    for i, r in enumerate(rows, 1):
        try:
            results.append(inspect(r))
        except Exception as e:
            results.append({"name": r["name"], "version": r["version"], "eco": r["ecosystem"],
                            "cause": "INSPECT_ERROR", "error": str(e)[:120]})
        print(f"[{i}/{len(rows)}] {results[-1]['cause']:12s} {r['ecosystem']:5s} "
              f"{r['name']}@{r['version']}", flush=True)
    json.dump(results, open("/tmp/miss_inspect.json", "w"), indent=1)

    print("\n=== cause of miss ===")
    for k, v in Counter(r["cause"] for r in results).most_common():
        print(f"  {v:4d}  {k}")
    print("\n=== by ecosystem ===")
    by = defaultdict(Counter)
    for r in results:
        by[r["eco"]][r["cause"]] += 1
    for eco, c in by.items():
        print(f"  {eco}: " + "  ".join(f"{k}={v}" for k, v in c.most_common()))
    print("\n=== wide-net tokens seen across misses (what the payloads actually use) ===")
    tok = Counter(t for r in results for t in r.get("wide_tokens", []))
    for k, v in tok.most_common(25):
        print(f"  {v:4d}  {k}")
    print("\n=== files the extractor skips but that carry signal ===")
    skip = Counter()
    for r in results:
        for name, size, _ in r.get("unread_with_signal", []):
            skip[os.path.splitext(name)[1].lower() or "<none>"] += 1
    for k, v in skip.most_common(10):
        print(f"  {v:4d}  {k}")
    print("\n=== evidence kinds the regex layer DOES see on ALLOWed misses ===")
    evk = Counter()
    for r in results:
        for k, v in r.get("evidence_kinds", {}).items():
            evk[k] += v
    for k, v in evk.most_common(12):
        print(f"  {v:4d}  {k}")


if __name__ == "__main__":
    main()
