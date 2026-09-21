#!/usr/bin/env python3
"""Grow the tier-3 RAG knowledge base from what this platform has actually seen.

The shipped knowledge base was built in October 2025: 304 patterns, 1,326 cases, half
benign and half malware. Since then the pipeline has analysed tens of thousands of real
packages, and the 2026-09-21 evaluation says the analyst catches nothing the static tiers
missed while clearing 24 OSV-listed malicious packages — it is strongly biased towards
benign. The cases it retrieves are three-quarters of a year old and none of them are the
malware we are actually missing.

This adds cases drawn from our own ground truth:

  malware   OSV-listed packages, above all the ones the static tiers MISSED — the code we
            demonstrably cannot recognise is exactly what the judge should be able to
            retrieve a neighbour for.
  benign    packages that fired a detector rule and are not OSV-listed: the confusable
            ones, which is where the false positives come from.

Cases are built the same way `rag/knowledge_builder.py` builds them (same dataclass, same
embedding model, same index), so the query engine loads them without any change. Work runs
on the offline evolution profile (`LLM_CONTEXT=pkgguard_evolve`), never on the pipeline's
LLM configuration, and is written to a STAGING directory; promoting it into place is a
separate, explicit step after `tools/kb_eval.py` says the new base is better.

Usage (inside MaliVerse-PkgGuard):
    LLM_CONTEXT=pkgguard_evolve python3 tools/kb_update.py --malware 150 --benign 150
    LLM_CONTEXT=pkgguard_evolve python3 tools/kb_update.py --promote   # after kb_eval
"""

import argparse
import json
import os
import pickle
import random
import re
import shutil
import sys
import time
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
sys.path.insert(0, "/app/pkgguard")

import numpy as np
from pymongo import MongoClient

KB_DIR = "/app/pkgguard/rag/database/rag_knowledge_base"
STAGING = "/app/pkgguard/rag/database/rag_knowledge_base_staging"
BACKUP = "/app/pkgguard/rag/database/rag_knowledge_base_backup"
ARCHIVE_HOST_PREFIX = "/app/pkgmonitor/packages"
ARCHIVE_LOCAL_PREFIX = "/app/pkgguard/packages/PkgMonitor"

INSIGHT_SYSTEM = (
    "You are building a malware-detection knowledge base. Given one slice of package code "
    "and the behaviour sequence modelled from it, write the case knowledge another analyst "
    "would want retrieved when they meet similar code.\n"
    'Respond ONLY with JSON: {"case_summary":"<one sentence: what this code does>",'
    '"key_behaviors":["<behaviour>", ...],"risk_indicators":["<what makes it '
    'malicious or, for a benign case, what makes it look suspicious while being legitimate>", ...]}'
)


def norm_name(name, pm):
    n = str(name or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if pm == "pypi" else n


def local(path):
    return (path or "").replace(ARCHIVE_HOST_PREFIX, ARCHIVE_LOCAL_PREFIX)


OSV_CACHE = "/app/pkgguard/logs/osv_names.json"


def osv_names(db, cache=OSV_CACHE, max_age_h=24):
    """Malicious package names per ecosystem, cached.

    There are 1.1M OSV verify records and no index that helps this scan, so every tool
    that rebuilt the set spent minutes before its first useful call — and two of them
    running at once did it twice. The set changes slowly; a day-old cache is fine.
    """
    if cache and os.path.isfile(cache) and (time.time() - os.path.getmtime(cache)) < max_age_h * 3600:
        try:
            raw = json.load(open(cache))
            return {k: set(v) for k, v in raw.items()}
        except Exception:
            pass
    idx = defaultdict(set)
    for d in db.intelliradar_analysis.find({"source": "osv", "step": "verify"},
                                           {"result.Package Name": 1, "result.Package Manager": 1, "_id": 0}):
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm in ("pypi", "npm"):
            idx[pm].add(norm_name(r.get("Package Name"), pm))
    if cache:
        try:
            json.dump({k: sorted(v) for k, v in idx.items()}, open(cache, "w"))
        except Exception:
            pass
    return idx


def pick_archives(db, osv, n_mal, n_ben, seed=17):
    """Malware = OSV-listed archives on disk. Benign = rule-firing archives not in OSV."""
    mal, ben = [], []
    seen_mal, seen_ben = set(), set()
    cur = db.pyguard_threats.find(
        {"local_path": {"$exists": True, "$ne": ""}},
        {"local_path": 1, "package_manager": 1, "package_name": 1, "version": 1,
         "detection_results": 1, "_id": 0}).sort([("_id", -1)]).limit(25000)
    for t in cur:
        eco = t.get("package_manager")
        if eco not in ("pypi", "npm"):
            continue
        nm = norm_name(t.get("package_name"), eco)
        p = local(t.get("local_path"))
        if not os.path.isfile(p):
            continue
        if nm in osv.get(eco, ()):
            if nm not in seen_mal and len(mal) < n_mal * 3:
                seen_mal.add(nm)
                mal.append((p, eco, t.get("package_name"), t.get("version"), "malware"))
        elif (t.get("detection_results") or {}).get("pyguard") in (0, 1):
            if nm not in seen_ben and len(ben) < n_ben * 3:
                seen_ben.add(nm)
                ben.append((p, eco, t.get("package_name"), t.get("version"), "benign"))
    rnd = random.Random(seed)
    rnd.shuffle(mal); rnd.shuffle(ben)
    return mal[: n_mal * 2], ben[: n_ben * 2]


def cases_from_reports(db, osv, n_mal, n_ben, scan=3000,
                       eval_json="/app/pkgguard/logs/eval_round3.json",
                       judged_before="2026-09-21T04:50:00"):
    """Labelled slices straight out of stored reports, fetched BY NAME.

    Every analysed package already has its slices in `pyguard_details.report`:
    `code_snippet` plus the modelled `api_sequence` / `action_sequence`. Rebuilding those
    from archives means extracting tarballs, which competes with the live pipeline for
    disk. But scanning the reports is no better: they hold the slice code, so a
    twenty-five-thousand-document walk pulls gigabytes of JSON through the same MongoDB
    the pipeline writes every detection to, and live detections fell from 23 to 2 per
    three minutes while it ran.

    So choose the packages first, from `pyguard_threats` (small documents, indexed by
    name), and then fetch only those few dozen reports. Two hundred targeted reads
    instead of twenty-five thousand blobs.

    The labels are the interesting part. A malware case is a slice from a package OSV
    lists — including, above all, the ones our own judge cleared. That is the lesson the
    knowledge base is missing: this code, which we called benign, is malware. Benign cases
    come from packages nobody lists that we cleared, i.e. the confusable ones that drive
    false positives.
    """
    def rows_from(doc, label, eco, name, version):
        try:
            rep = json.loads(doc.get("report") or "{}")
        except Exception:
            return None
        for fr in rep.get("file_results") or []:
            for sa in fr.get("slice_analyses") or []:
                code = str(sa.get("code_snippet") or "")
                actions = [a for a in (sa.get("action_sequence") or []) if a]
                apis = [a for a in (sa.get("api_sequence") or []) if a]
                if len(code.strip()) < 120 or not (actions or apis):
                    continue
                return {"label": label, "eco": eco, "name": name, "version": version,
                        "file": fr.get("file_path") or "", "code": code[:6000],
                        "actions": actions[:30], "apis": apis[:30]}
        return None

    # Malware: the packages the evaluation already identified as OSV-listed and analysed,
    # fetched one by one. Only ~5% of packages ever reach the analyst, so picking names
    # from the threats collection and hoping they carry slices finds nothing — these are
    # known to carry them.
    mal = []
    if eval_json and os.path.isfile(eval_json):
        ev = json.load(open(eval_json))
        for m in (ev.get("misses") or []):
            if len(mal) >= n_mal:
                break
            if m.get("outcome") not in ("T3_CLEARED", "T3_CATCH"):
                continue
            q = {"tool_name": "pyguard", "package_name": m.get("name")}
            if m.get("version"):
                q["version"] = m["version"]
            d = db.pyguard_details.find_one(q, {"report": 1, "_id": 0})
            if not d:
                continue
            r = rows_from(d, "malware", m.get("ecosystem"), m.get("name"), m.get("version"))
            if r:
                mal.append(r)

    # Two phases, always. `report` holds the slice code, so projecting it while walking a
    # collection pulls gigabytes through the same MongoDB the pipeline writes every
    # detection to — that is what dropped live detections from 23 to 2 per three minutes.
    # Phase one selects packages with a projection that excludes `report`; phase two
    # fetches the few dozen reports actually wanted.
    def fetch_row(name, version, eco, label):
        q = {"tool_name": "pyguard", "package_name": name}
        if version:
            q["version"] = version
        d = db.pyguard_details.find_one(q, {"report": 1, "version": 1, "_id": 0})
        return rows_from(d, label, eco, name, version) if d else None

    if len(mal) < n_mal:
        seen_mal = {(r["eco"], norm_name(r["name"], r["eco"])) for r in mal}
        for d in db.pyguard_details.find(
                {"result": 1, "tool_name": "pyguard"},
                {"package_name": 1, "version": 1, "package_manager": 1, "_id": 0}
        ).sort([("_id", -1)]).limit(scan or 3000):
            if len(mal) >= n_mal:
                break
            name = d.get("package_name")
            for eco in ("npm", "pypi"):
                nm = norm_name(name, eco)
                if nm in osv.get(eco, ()) and (eco, nm) not in seen_mal:
                    seen_mal.add((eco, nm))
                    r = fetch_row(name, d.get("version"), eco, "malware")
                    if r:
                        mal.append(r)
                    break

    # Benign: packages nobody lists that we cleared, from a window when the analyst was
    # actually answering — since the relay quota ran out on 2026-09-21 04:50 nothing gets
    # judged, so recent flag-0 rows carry no slice the judge ever saw.
    ben, seen = [], set()
    q = {"tool_name": "pyguard", "result": 0}
    if judged_before:
        # Cut with _id, not detection_time: ObjectIds carry their creation time, so this
        # seeks into the index instead of walking every newer document first.
        from bson import ObjectId
        from datetime import datetime
        q["_id"] = {"$lt": ObjectId.from_datetime(datetime.fromisoformat(judged_before))}
    for d in db.pyguard_details.find(
            q, {"package_name": 1, "version": 1, "_id": 0}
    ).sort([("_id", -1)]).limit(scan or 3000):
        if len(ben) >= n_ben:
            break
        name = d.get("package_name")
        for eco in ("npm", "pypi"):
            nm = norm_name(name, eco)
            if nm in osv.get(eco, ()) or (eco, nm) in seen:
                continue
            r = fetch_row(name, d.get("version"), eco, "benign")
            if r and r["eco"] == eco:
                seen.add((eco, nm))
                ben.append(r)
            break
    return mal, ben


def build_cases_from_reports(agent, rows, label, log_every=10):
    """Turn stored slices into CaseKnowledge: one insight call and two embeddings each."""
    from rag.knowledge_builder import CaseKnowledge

    cases, tally = [], Counter()
    for i, r in enumerate(rows, 1):
        try:
            raw = agent.perform_query(
                messages=[{"role": "system", "content": INSIGHT_SYSTEM},
                          {"role": "user", "content":
                           f"label: {label}\npackage: {r['name']}@{r['version']} ({r['eco']})\n"
                           f"file: {r['file']}\nmodelled actions: {', '.join(r['actions'])}\n"
                           f"modelled APIs: {', '.join(r['apis'])}\n\ncode:\n{r['code']}"}],
                response_format={"type": "json_object"})
            ins = agent.loads_lenient(raw) or {}
        except Exception:
            tally["insight_error"] += 1
            continue
        try:
            ctx = agent.generate_embedding(r["code"])
            seq_text = " ".join(r["actions"]) or " ".join(r["apis"])
            seq = agent.generate_embedding(seq_text) if seq_text else np.zeros(agent.dimension, dtype=np.float32)
        except Exception:
            tally["embed_error"] += 1
            continue
        cases.append(CaseKnowledge(
            sequence_id=0, filename=f"{r['eco']}:{r['name']}@{r['version']}:{r['file']}",
            label=label, pattern_id=-1,
            case_action_sequence=[{"id": a, "first_id": ""} for a in r["actions"]],
            code_context=r["code"],
            extracted_features={"action_count": len(r["actions"]),
                                "unique_actions": len(set(r["actions"])),
                                "code_length": len(r["code"]),
                                "source": "maliverse-reports", "ecosystem": r["eco"]},
            similarity_embedding=np.asarray(ctx, dtype=np.float32),
            action_sequence_embedding=np.asarray(seq, dtype=np.float32),
            case_summary=str(ins.get("case_summary") or "")[:500],
            key_behaviors=list(ins.get("key_behaviors") or [])[:8],
            risk_indicators=list(ins.get("risk_indicators") or [])[:8],
        ))
        tally["built"] += 1
        if i % log_every == 0:
            print(f"  {label}: {i}/{len(rows)} -> {len(cases)} cases {dict(tally)}", flush=True)
    return cases, tally


def slices_for(archive, eco, max_files=4, max_slices=2):
    """Evidence-seeded static slices — the same view the analyst gets, without an LLM."""
    import tarfile, tempfile, zipfile
    from detector import evidence as _ev
    from core.static_slicer import StaticSlicing

    ev = _ev.collect(archive, limit_per_kind=6, max_hits=60)
    seeds = defaultdict(list)
    for e in ev:
        if isinstance(e, dict) and e.get("file") and e.get("line"):
            seeds[e["file"]].append(int(e["line"]))
    if not seeds:
        return []
    out = []
    tmp = tempfile.mkdtemp(prefix="kb_case_")
    try:
        try:
            if tarfile.is_tarfile(archive):
                with tarfile.open(archive) as t:
                    t.extractall(tmp, filter="data")
            elif zipfile.is_zipfile(archive):
                with zipfile.ZipFile(archive) as z:
                    z.extractall(tmp)
            else:
                return []
        except Exception:
            return []
        # StaticSlicing takes no constructor arguments and returns a SliceOutput; the
        # seed_map/workdir form belongs to HybridSlicing.
        slicer = StaticSlicing()
        for fname in sorted(seeds, key=lambda f: -len(seeds[f]))[:max_files]:
            full = os.path.join(tmp, fname)
            if not os.path.isfile(full):
                continue
            try:
                out = slicer.slice(full, seed_lines=sorted(set(seeds[fname])))
                frags = list(getattr(out, "slices", None) or [])
            except Exception:
                continue
            for fr in frags[:max_slices]:
                code = (fr.get("code") if isinstance(fr, dict) else str(fr)) or ""
                if len(code.strip()) > 80:
                    out.append((fname, code[:6000]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def build_cases(agent, extractor, items, label, target, log_every=10):
    """One case per slice: model the behaviour, summarise it, embed both."""
    from rag.knowledge_builder import CaseKnowledge

    cases, tally = [], Counter()
    for idx, (archive, eco, name, version, _) in enumerate(items, 1):
        if len(cases) >= target:
            break
        try:
            sl = slices_for(archive, eco)
        except Exception as e:
            tally["slice_error"] += 1
            continue
        if not sl:
            tally["no_slice"] += 1
            continue
        for fname, code in sl[:2]:
            if len(cases) >= target:
                break
            api = extractor.extract(code)
            if getattr(api, "error", None):
                tally["model_error"] += 1
                continue
            if not api.action_sequence and not api.api_sequence:
                tally["empty_sequence"] += 1
                continue
            try:
                raw = agent.perform_query(
                    messages=[{"role": "system", "content": INSIGHT_SYSTEM},
                              {"role": "user", "content":
                               f"label: {label}\npackage: {name}@{version} ({eco})\n"
                               f"file: {fname}\nmodelled actions: {', '.join(api.action_sequence[:20])}\n"
                               f"modelled APIs: {', '.join(api.api_sequence[:20])}\n\ncode:\n{code[:6000]}"}],
                    response_format={"type": "json_object"})
                ins = agent.loads_lenient(raw) or {}
            except Exception as e:
                tally["insight_error"] += 1
                continue
            try:
                ctx_emb = agent.generate_embedding(code)
                seq_text = " ".join(api.action_sequence) or " ".join(api.api_sequence)
                seq_emb = agent.generate_embedding(seq_text) if seq_text else np.zeros(agent.dimension, dtype=np.float32)
            except Exception:
                tally["embed_error"] += 1
                continue
            cases.append(CaseKnowledge(
                sequence_id=0,                       # assigned when merged
                filename=f"{eco}:{name}@{version}:{fname}",
                label=label,
                pattern_id=-1,                       # assigned when merged
                case_action_sequence=[{"id": a, "first_id": ""} for a in api.action_sequence],
                code_context=code,
                extracted_features={
                    "action_count": len(api.action_sequence),
                    "unique_actions": len(set(api.action_sequence)),
                    "code_length": len(code),
                    "source": "maliverse-traffic",
                    "ecosystem": eco,
                },
                similarity_embedding=np.asarray(ctx_emb, dtype=np.float32),
                action_sequence_embedding=np.asarray(seq_emb, dtype=np.float32),
                case_summary=str(ins.get("case_summary") or "")[:500],
                key_behaviors=list(ins.get("key_behaviors") or [])[:8],
                risk_indicators=list(ins.get("risk_indicators") or [])[:8],
            ))
            tally["built"] += 1
        if idx % log_every == 0:
            print(f"  {label}: scanned {idx}/{len(items)} archives, built {len(cases)} cases "
                  f"({dict(tally)})", flush=True)
    return cases, tally


def merge(new_cases):
    """Append to the shipped base, keeping ids stable, and rebuild the case index."""
    import faiss
    from rag.knowledge_builder import PatternKnowledge, CaseKnowledge  # for unpickling
    sys.modules['__main__'].PatternKnowledge = PatternKnowledge
    sys.modules['__main__'].CaseKnowledge = CaseKnowledge

    with open(os.path.join(KB_DIR, "pattern_knowledge.pkl"), "rb") as f:
        patterns = pickle.load(f)
    with open(os.path.join(KB_DIR, "case_knowledge.pkl"), "rb") as f:
        cases = pickle.load(f)
    with open(os.path.join(KB_DIR, "embeddings_and_mappings.pkl"), "rb") as f:
        maps = pickle.load(f)

    next_id = max(cases) + 1 if cases else 1
    pat_emb = {pid: np.asarray(p.pattern_embedding, dtype=np.float32) for pid, p in patterns.items()
               if getattr(p, "pattern_embedding", None) is not None}
    pat_norm = {pid: e / (np.linalg.norm(e) or 1.0) for pid, e in pat_emb.items()}

    added = 0
    for c in new_cases:
        # attach to the closest existing pattern so pattern-scoped retrieval still works
        best_pid, best = -1, -1.0
        if pat_norm and c.action_sequence_embedding is not None:
            a = np.asarray(c.action_sequence_embedding, dtype=np.float32)
            n = np.linalg.norm(a)
            if n:
                a = a / n
                for pid, e in pat_norm.items():
                    s = float(np.dot(a, e))
                    if s > best:
                        best, best_pid = s, pid
        c.sequence_id = next_id
        c.pattern_id = best_pid
        cases[next_id] = c
        maps.setdefault("pattern_to_cases", {})
        bucket = maps["pattern_to_cases"].setdefault(best_pid, {"benign": [], "malware": []})
        bucket[c.label].append(next_id)
        maps.setdefault("case_embeddings", {})[next_id] = np.asarray(c.similarity_embedding, dtype=np.float32)
        next_id += 1
        added += 1

    ids = list(cases)
    mat = np.vstack([np.asarray(cases[i].similarity_embedding, dtype=np.float32) for i in ids])
    faiss.normalize_L2(mat)
    index = faiss.IndexFlatIP(mat.shape[1])
    index.add(mat.astype("float32"))

    if os.path.isdir(STAGING):
        shutil.rmtree(STAGING)
    os.makedirs(STAGING, exist_ok=True)
    for fn in ("pattern_knowledge.pkl", "pattern_index.faiss"):
        shutil.copy2(os.path.join(KB_DIR, fn), os.path.join(STAGING, fn))
    with open(os.path.join(STAGING, "case_knowledge.pkl"), "wb") as f:
        pickle.dump(cases, f)
    with open(os.path.join(STAGING, "embeddings_and_mappings.pkl"), "wb") as f:
        pickle.dump(maps, f)
    import faiss as _f
    _f.write_index(index, os.path.join(STAGING, "case_index.faiss"))
    meta = json.load(open(os.path.join(KB_DIR, "metadata.json")))
    meta.update({
        "total_cases": len(cases),
        "case_labels": {"benign": sum(1 for c in cases.values() if c.label == "benign"),
                        "malware": sum(1 for c in cases.values() if c.label == "malware")},
        "added_from_traffic": added,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    json.dump(meta, open(os.path.join(STAGING, "metadata.json"), "w"), indent=2)
    return added, meta


def promote():
    """Swap staging into place, keeping the previous base as a backup."""
    if not os.path.isdir(STAGING):
        sys.exit("no staging knowledge base to promote")
    for fn in ("case_knowledge.pkl", "case_index.faiss", "embeddings_and_mappings.pkl", "metadata.json"):
        if not os.path.isfile(os.path.join(STAGING, fn)):
            sys.exit(f"staging incomplete: {fn} missing")
    if os.path.isdir(BACKUP):
        shutil.rmtree(BACKUP)
    shutil.copytree(KB_DIR, BACKUP)
    for fn in os.listdir(STAGING):
        shutil.copy2(os.path.join(STAGING, fn), os.path.join(KB_DIR, fn))
    print(f"promoted staging -> {KB_DIR} (previous base kept at {BACKUP})")
    print(json.dumps(json.load(open(os.path.join(KB_DIR, "metadata.json"))), indent=1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--malware", type=int, default=150)
    ap.add_argument("--benign", type=int, default=150)
    ap.add_argument("--promote", action="store_true")
    ap.add_argument("--from-archives", action="store_true",
                    help="re-slice archives instead of reading stored reports (heavy disk I/O; "
                         "it starved the live pipeline on 2026-09-21)")
    args = ap.parse_args()

    if args.promote:
        return promote()

    if os.getenv("LLM_CONTEXT") != "pkgguard_evolve":
        sys.exit("refusing to run: set LLM_CONTEXT=pkgguard_evolve")

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    from utils.llm_client import LLMAgent
    from core.api_extractor import APISequenceExtractor
    agent = LLMAgent()
    print(f"builder: {agent.query_type}/{agent._get_current_model()} "
          f"embeddings {agent.embedding_backend}/{agent.embedding_model}", flush=True)
    extractor = APISequenceExtractor()

    osv = osv_names(db)
    if args.from_archives:
        mal_items, ben_items = pick_archives(db, osv, args.malware, args.benign)
        print(f"candidate archives: {len(mal_items)} OSV-listed, {len(ben_items)} not listed", flush=True)
        mal_cases, mt = build_cases(agent, extractor, mal_items, "malware", args.malware)
        ben_cases, bt = build_cases(agent, extractor, ben_items, "benign", args.benign)
    else:
        mal_rows, ben_rows = cases_from_reports(db, osv, args.malware, args.benign)
        print(f"stored slices: {len(mal_rows)} OSV-listed, {len(ben_rows)} analyst-cleared", flush=True)
        mal_cases, mt = build_cases_from_reports(agent, mal_rows, "malware")
        ben_cases, bt = build_cases_from_reports(agent, ben_rows, "benign")
    print(f"built: {len(mal_cases)} malware cases {dict(mt)} | {len(ben_cases)} benign cases {dict(bt)}")

    if not mal_cases and not ben_cases:
        sys.exit("no cases built; nothing to stage")
    # Record what went in so the evaluation can hold these packages out — scoring a
    # knowledge base on the cases it was built from measures nothing.
    used = sorted({c.filename.split(":")[1].split("@")[0] for c in mal_cases + ben_cases
                   if ":" in c.filename and "@" in c.filename})
    try:
        json.dump(used, open("/app/pkgguard/logs/kb_update_used_names.json", "w"))
    except Exception:
        pass
    added, meta = merge(mal_cases + ben_cases)
    print(f"staged {added} new cases -> {STAGING}")
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
