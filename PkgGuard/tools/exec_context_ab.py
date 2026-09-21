#!/usr/bin/env python3
"""Can a WEAKER model catch the install-time payloads, once it is told when the file runs?

Swapping in a stronger judge is not evolution — anyone can buy a better model, and the
production pipeline still runs the one it runs. The 2026-09-21 adjudication used a strong
model only as a ruler: it caught 12 of the 24 OSV-listed packages our analyst cleared,
reading the SAME slices, which proved the evidence was sufficient and the judgement was
what failed.

This tests the actual fix on a model WEAKER than production. Each package is judged twice
through the real RAG path, identical in every respect except one sentence:

  A  as today — the judge sees the slice, the package purpose and the retrieved cases
  B  same, plus "this file is run automatically by the npm postinstall script"

Malicious cases must flip to malicious; benign controls must stay benign, or the sentence
is just a thumb on the scale.

Usage (inside MaliVerse-PkgGuard):
    LLM_CONTEXT=pkgguard_evolve_weak python3 tools/exec_context_ab.py
"""

import argparse
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient

HOST, LOCAL = "/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor"


def norm_name(name, pm):
    n = str(name or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if pm == "pypi" else n


def archive_of(db, name, eco, version):
    t = db.pyguard_threats.find_one(
        {"package_name": name, "package_manager": eco, "version": version},
        {"local_path": 1, "_id": 0}) or db.pyguard_threats.find_one(
        {"package_name": name, "package_manager": eco}, {"local_path": 1, "_id": 0},
        sort=[("_id", -1)])
    p = ((t or {}).get("local_path") or "").replace(HOST, LOCAL)
    return p if p and os.path.isfile(p) else None


def install_role(archive):
    """Does this package run anything at install time? Reads package.json out of the
    archive — no extraction. Screening controls this way first matters: most npm packages
    have no install hook, and extracting hundreds of them to find out is slow enough to
    look like a hang."""
    import detect.pyguard_detector as bridge
    try:
        return bridge._execution_roles(archive, bridge._all_names(archive))
    except Exception:
        return {}


def stored_slice(db, name, version, eco, prefer=None):
    """The slice the judge actually saw in production, read back from its own report.

    Re-slicing the archive would give the same code, but it means extracting a tarball per
    package, and on this host that competes for disk with everything else. The report
    already holds `code_snippet` and the modelled sequences — and using them makes this a
    faithful replay of the call that got the verdict wrong, not an approximation of it.
    """
    q = {"tool_name": "pyguard", "package_name": name}
    if version:
        q["version"] = version
    d = db.pyguard_details.find_one(q, {"report": 1, "_id": 0})
    if not d:
        return None
    try:
        rep = json.loads(d.get("report") or "{}")
    except Exception:
        return None
    best = None
    for fr in rep.get("file_results") or []:
        for sa in fr.get("slice_analyses") or []:
            code = str(sa.get("code_snippet") or "")
            actions = [a for a in (sa.get("action_sequence") or []) if a]
            apis = [a for a in (sa.get("api_sequence") or []) if a]
            if len(code.strip()) < 120 or not (actions or apis):
                continue
            cand = {"file": fr.get("file_path") or "", "code": code[:6000],
                    "api": (actions or apis)[:30]}
            # Prefer the file that actually runs. Picking the longest snippet instead
            # silently tested the wrong file: soltinel-pro's postinstall payload lost to a
            # longer slice of its CLI.
            wanted = bool(prefer) and any(cand["file"].endswith(k) or k.endswith(cand["file"])
                                          for k in prefer)
            if best is None or (wanted and not best.get("wanted")) or (
                    wanted == bool(best.get("wanted")) and len(cand["code"]) > len(best["code"])):
                cand["wanted"] = wanted
                best = cand
    return best


def role_file_slice(archive, roles):
    """Slice ONLY the files that actually run, pulled one member at a time.

    The stored reports rarely contain the postinstall payload — the analyst either never
    stored that file's slices or never saw them — so for the malicious set the code has to
    come from the archive. Extracting the whole tarball for that is what made earlier runs
    fight the pipeline for disk; a hook target is one member, so take just that.
    """
    import shutil
    import tarfile
    import tempfile
    import zipfile
    from collections import defaultdict
    from detector import evidence as _ev
    from core.static_slicer import StaticSlicing

    if not roles:
        return None
    ev = _ev.collect(archive, limit_per_kind=6, max_hits=60)
    seeds = defaultdict(list)
    for e in ev:
        if e.get("file") and isinstance(e.get("line"), int):
            seeds[e["file"]].append(e["line"])
    candidates = [f for f in seeds if any(f.endswith(k) or k.endswith(f) for k in roles)]
    if not candidates:
        return None
    target = max(candidates, key=lambda f: len(seeds[f]))
    role = roles.get(target) or next(v for k, v in roles.items()
                                     if target.endswith(k) or k.endswith(target))
    tmp = tempfile.mkdtemp(prefix="abm_")
    try:
        dest = os.path.join(tmp, target)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if tarfile.is_tarfile(archive):
            with tarfile.open(archive) as t:
                with t.extractfile(t.getmember(target)) as src, open(dest, "wb") as out:
                    out.write(src.read())
        elif zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z, open(dest, "wb") as out:
                out.write(z.read(target))
        else:
            return None
        # StaticSlicing takes no constructor arguments and returns a SliceOutput; the
        # seed_map/workdir form belongs to HybridSlicing. Getting this wrong returns an
        # empty result silently, which is why earlier runs prepared zero samples.
        out = StaticSlicing().slice(dest, seed_lines=sorted(set(seeds[target])))
        frags = list(getattr(out, "slices", None) or [])
        code = "\n\n".join(str(f.get("code") if isinstance(f, dict) else f) for f in frags[:3])
        return {"file": target, "code": code[:6000], "role": role} if len(code.strip()) > 80 else None
    except Exception:
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval-json", default="/app/pkgguard/logs/eval_round3.json")
    ap.add_argument("--adjudication", default="/tmp/adjudication_from_eval.json")
    ap.add_argument("--controls", type=int, default=12)
    ap.add_argument("--out", default="/app/pkgguard/logs/exec_context_ab.json")
    args = ap.parse_args()
    if not str(os.getenv("LLM_CONTEXT", "")).startswith("pkgguard_evolve"):
        sys.exit("refusing to run: set LLM_CONTEXT to an offline evolution profile")

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    from utils.llm_client import LLMAgent
    from core.malice_detector import MaliceDetector
    from core.api_extractor import APISequenceExtractor

    agent = LLMAgent()
    print(f"judge under test: {agent.query_type} / {agent._get_current_model()}", flush=True)
    detector = MaliceDetector()
    extractor = APISequenceExtractor()

    # Malicious: the packages OSV lists and our analyst cleared.
    ev = json.load(open(args.eval_json))
    targets = [m for m in (ev.get("misses") or []) if m.get("outcome") == "T3_CLEARED"]
    # Benign controls: packages nobody lists that the pipeline cleared, with an install hook
    # where possible — the point is that the sentence must not flip ordinary packages.
    controls = []
    for t in db.pyguard_threats.find(
            {"detection_results.pyguard": 0, "package_manager": "npm",
             "local_path": {"$exists": True, "$ne": ""}},
            {"package_name": 1, "version": 1, "package_manager": 1, "_id": 0}
    ).sort([("_id", -1)]).limit(1500):
        controls.append({"name": t["package_name"], "version": t.get("version"),
                         "ecosystem": "npm", "label": "benign"})
    for t in targets:
        t["label"] = "malware"

    rows = []
    for item in targets + controls:
        if len(rows) >= len(targets) + args.controls:
            break
        if item["label"] == "benign" and sum(1 for r in rows if r["label"] == "benign") >= args.controls:
            continue
        a = archive_of(db, item["name"], item["ecosystem"], item.get("version"))
        if not a:
            continue
        roles = install_role(a)
        if item["label"] == "benign" and not roles:
            continue          # controls must also run at install time, or this is unfair
        sl = role_file_slice(a, roles)
        if not sl:
            continue
        api = extractor.extract(sl["code"])
        if getattr(api, "error", None) or not (api.action_sequence or api.api_sequence):
            continue
        rows.append({**item, "file": sl["file"], "code": sl["code"], "role": sl["role"],
                     "api": (api.action_sequence or api.api_sequence)[:30]})
        print(f"  prepared {item['label']:8s} {item['ecosystem']}:{item['name']} "
              f"({sl['file']})", flush=True)

    print(f"\n{len(rows)} packages: "
          f"{sum(1 for r in rows if r['label'] == 'malware')} malicious, "
          f"{sum(1 for r in rows if r['label'] == 'benign')} benign controls\n", flush=True)

    results = []
    for i, r in enumerate(rows, 1):
        out = {"name": f"{r['ecosystem']}:{r['name']}", "label": r["label"], "file": r["file"]}
        for arm, role in (("A_without", None), ("B_with", r["role"])):
            ctx = {"file_path": r["file"], "package_name": r["name"]}
            if role:
                ctx["execution_role"] = role
            try:
                d = detector.detect(code_context=r["code"], action_sequence=r["api"],
                                    additional_context=ctx)
                out[arm] = bool(d.is_malicious)
                out[arm + "_why"] = str(d.explanation or d.llm_reasoning or "")[:160]
            except Exception as e:
                out[arm] = None
                out[arm + "_why"] = f"error: {str(e)[:100]}"
        flip = "->" if out.get("A_without") != out.get("B_with") else "  "
        print(f"  [{i}/{len(rows)}] {out['label']:8s} {out['name']:42s} "
              f"A={out.get('A_without')} {flip} B={out.get('B_with')}", flush=True)
        results.append(out)

    def rate(label, arm, want):
        rows_l = [r for r in results if r["label"] == label and r.get(arm) is not None]
        hit = sum(1 for r in rows_l if r[arm] is want)
        return hit, len(rows_l)

    print("\n=== judged by a model weaker than production ===")
    for arm, tag in (("A_without", "A  without execution context"),
                     ("B_with", "B  with execution context   ")):
        mc, mn = rate("malware", arm, True)
        bc, bn = rate("benign", arm, False)
        print(f"  {tag}:  caught {mc}/{mn} malicious   kept {bc}/{bn} benign clear")
    json.dump(results, open(args.out, "w"), indent=1)
    print(f"\nfull data: {args.out}")


if __name__ == "__main__":
    main()
