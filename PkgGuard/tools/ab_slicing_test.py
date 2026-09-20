#!/usr/bin/env python3
"""A/B the static slicer against the old LLM slicer on real packages.

Runs run_pyguard twice per archive — once with PYGUARD_STATIC_SLICING=1, once with 0 —
and reports the verdict and the LLM token spend of each side, so a change in detection
quality (not just cost) is visible before the new slicer is trusted in production.

Usage: python3 tools/ab_slicing_test.py <archive> [<archive> ...]
"""

import importlib
import json
import os
import sys
import time

sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient


def _usage_snapshot(db):
    row = list(db.llm_usage.aggregate([
        {"$match": {"service": "pkgguard"}},
        {"$group": {"_id": None, "calls": {"$sum": 1},
                    "prompt": {"$sum": "$prompt_tokens"},
                    "completion": {"$sum": "$completion_tokens"}}},
    ]))
    return row[0] if row else {"calls": 0, "prompt": 0, "completion": 0}


def run_once(archive: str, eco: str, static: bool, db):
    os.environ["PYGUARD_STATIC_SLICING"] = "1" if static else "0"
    import detect.pyguard_detector as bridge
    importlib.reload(bridge)
    assert bridge._STATIC_SLICING is static, "env toggle did not take effect"

    before = _usage_snapshot(db)
    start = time.time()
    try:
        flag, report, _ = bridge.run_pyguard("", archive, eco)
    except Exception as e:                      # noqa: BLE001 - report, do not crash the run
        return {"flag": "EXC", "error": str(e)[:160], "seconds": round(time.time() - start, 1),
                "calls": 0, "prompt": 0, "completion": 0}
    elapsed = round(time.time() - start, 1)
    time.sleep(2)                                # let usage rows land
    after = _usage_snapshot(db)

    verdict = None
    try:
        parsed = json.loads(report)
        verdict = (parsed.get("static_detector") or {}).get("verdict")
    except Exception:
        pass
    return {
        "flag": flag, "verdict": verdict, "seconds": elapsed,
        "calls": after["calls"] - before["calls"],
        "prompt": after["prompt"] - before["prompt"],
        "completion": after["completion"] - before["completion"],
    }


def main(argv):
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    rows = []
    for spec in argv:
        expected, eco, name, archive = spec.split("|", 3)
        if not os.path.isfile(archive):
            print(f"SKIP (missing) {name}")
            continue
        static = run_once(archive, eco, True, db)
        llm = run_once(archive, eco, False, db)
        rows.append((name, expected, static, llm))
        agree = "SAME" if static["flag"] == llm["flag"] else "*** DIFFERS ***"
        print(f"{name[:46]:<46} expected={expected} "
              f"static=flag{static['flag']}/{static['prompt']}tok/{static['seconds']}s  "
              f"llm=flag{llm['flag']}/{llm['prompt']}tok/{llm['seconds']}s  {agree}",
              flush=True)

    if not rows:
        return
    s_tok = sum(r[2]["prompt"] + r[2]["completion"] for r in rows)
    l_tok = sum(r[3]["prompt"] + r[3]["completion"] for r in rows)
    same = sum(1 for r in rows if r[2]["flag"] == r[3]["flag"])
    match_expected = sum(1 for r in rows if str(r[2]["flag"]) == r[1])
    print("\n=== summary ===")
    print(f"packages: {len(rows)} | same verdict both ways: {same} | "
          f"static matches stored verdict: {match_expected}")
    print(f"tokens static: {s_tok} | tokens llm-slicing: {l_tok} | "
          f"saved: {l_tok - s_tok} ({(l_tok - s_tok) * 100 // max(l_tok, 1)}%)")


if __name__ == "__main__":
    main(sys.argv[1:])
