#!/usr/bin/env python3
"""Does the new knowledge base make tier 3 better? Measure before promoting it.

The tier-3 judge is a retrieval-augmented decision: the neighbours it pulls out of the
knowledge base are most of its opinion. So a knowledge-base change is a detector change
and has to be measured like one, on the two things that matter in opposite directions:

  catch    OSV-listed malicious packages — the judge should call these malicious
  clear    packages nobody lists and no strong rule fired on — it should clear these

Each package is reduced to its evidence-seeded static slices, modelled into an action
sequence, and handed to the judge exactly as the pipeline would. The same packages run
against the current base and the staged one, so the difference is the knowledge base and
nothing else.

Usage (inside MaliVerse-PkgGuard):
    LLM_CONTEXT=pkgguard_evolve python3 tools/kb_eval.py --n-mal 25 --n-ben 25
"""

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient

KB_DIR = "/app/pkgguard/rag/database/rag_knowledge_base"
STAGING = "/app/pkgguard/rag/database/rag_knowledge_base_staging"


def judge_with(kb_dir, samples, extractor):
    """Run the real tier-3 judge with a specific knowledge base."""
    import importlib
    import rag.query_engine as qe
    qe.QueryConfig.KB_DIR = kb_dir
    importlib.reload(qe) if False else None
    from core.malice_detector import MaliceDetector
    # MaliceDetector -> RAGBasedDetection -> RAGQueryEngine(), which reads QueryConfig.KB_DIR
    det = MaliceDetector()
    out = []
    for i, s in enumerate(samples, 1):
        api = s["api"]
        try:
            r = det.detect(code_context=s["code"], action_sequence=api,
                           additional_context={"file_path": s["file"], "package_name": s["name"]})
            out.append({"label": s["label"], "name": s["name"],
                        "is_malicious": bool(r.is_malicious), "confidence": float(r.confidence or 0),
                        "risk": r.risk_level})
        except Exception as e:
            out.append({"label": s["label"], "name": s["name"], "is_malicious": None,
                        "error": str(e)[:120]})
        if i % 10 == 0:
            print(f"    judged {i}/{len(samples)}", flush=True)
    return out


def score(rows, tag):
    mal = [r for r in rows if r["label"] == "malware" and r.get("is_malicious") is not None]
    ben = [r for r in rows if r["label"] == "benign" and r.get("is_malicious") is not None]
    caught = sum(1 for r in mal if r["is_malicious"])
    kept_clear = sum(1 for r in ben if not r["is_malicious"])
    print(f"\n  {tag}:")
    print(f"    catch on OSV-listed malicious : {caught}/{len(mal)}"
          f"  ({caught * 100 / max(len(mal), 1):.0f}%)")
    print(f"    clear on unlisted packages    : {kept_clear}/{len(ben)}"
          f"  ({kept_clear * 100 / max(len(ben), 1):.0f}%)")
    errs = sum(1 for r in rows if r.get("is_malicious") is None)
    if errs:
        print(f"    judge errors                  : {errs}")
    return {"caught": caught, "n_mal": len(mal), "clear": kept_clear, "n_ben": len(ben)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-mal", type=int, default=25)
    ap.add_argument("--n-ben", type=int, default=25)
    ap.add_argument("--out", default="/tmp/kb_eval.json")
    args = ap.parse_args()
    if os.getenv("LLM_CONTEXT") != "pkgguard_evolve":
        sys.exit("refusing to run: set LLM_CONTEXT=pkgguard_evolve")

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    from kb_update import osv_names, cases_from_reports
    extractor = None

    # Held-out packages only: anything the knowledge base was built from is excluded, and
    # the samples come from stored reports so no archive is extracted (re-slicing archives
    # starved the live pipeline for disk on 2026-09-21).
    used = set()
    staged_cases = os.path.join(STAGING, "case_knowledge.pkl")
    if os.path.isfile(staged_cases):
        # Read the exclusion set out of the staged base itself: the cases added from our
        # traffic carry `source: maliverse-reports` and a `<eco>:<name>@<version>:<file>`
        # filename. Deriving it here means the hold-out cannot silently break if the
        # builder and the evaluator are run out of order.
        import pickle
        from rag.knowledge_builder import PatternKnowledge, CaseKnowledge
        sys.modules['__main__'].PatternKnowledge = PatternKnowledge
        sys.modules['__main__'].CaseKnowledge = CaseKnowledge
        try:
            with open(staged_cases, "rb") as fh:
                for c in pickle.load(fh).values():
                    if (getattr(c, "extracted_features", {}) or {}).get("source") == "maliverse-reports":
                        fn = getattr(c, "filename", "")
                        if ":" in fn and "@" in fn:
                            used.add(fn.split(":", 1)[1].split("@")[0])
        except Exception as e:
            print(f"  warning: could not read the staged hold-out set ({e}); "
                  f"results would be contaminated", flush=True)
            sys.exit(1)
    osv = osv_names(db)
    mal_rows, ben_rows = cases_from_reports(db, osv, args.n_mal * 6, args.n_ben * 6)
    samples = []
    for rows, label, want in ((mal_rows, "malware", args.n_mal), (ben_rows, "benign", args.n_ben)):
        got = 0
        for r in rows:
            if got >= want:
                break
            if r["name"] in used:
                continue
            samples.append({"label": label, "name": f"{r['eco']}:{r['name']}@{r['version']}",
                            "file": r["file"], "code": r["code"],
                            "api": r["actions"] or r["apis"]})
            got += 1
        print(f"  prepared {got} held-out {label} samples "
              f"({len(rows)} available, {len(used)} names excluded)", flush=True)

    json.dump(samples, open("/tmp/kb_eval_samples.json", "w"), default=str)
    print(f"\nevaluating {len(samples)} samples against both knowledge bases", flush=True)

    print("\n[current knowledge base]", flush=True)
    cur = judge_with(KB_DIR, samples, extractor)
    res = {"current": score(cur, "current")}
    if os.path.isdir(STAGING):
        print("\n[staged knowledge base]", flush=True)
        new = judge_with(STAGING, samples, extractor)
        res["staged"] = score(new, "staged")
    else:
        print("\n  (no staged knowledge base found — run kb_update.py first)")
    json.dump({"summary": res, "current": cur, "staged": res.get("staged")},
              open(args.out, "w"), indent=1, default=str)
    print(f"\nfull data: {args.out}")


if __name__ == "__main__":
    main()
