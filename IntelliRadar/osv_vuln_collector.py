"""OSV vulnerability collector — an INDEPENDENT pipeline, separate from the
malicious-package intel.

OSV.dev publishes a full per-ecosystem dump at
  https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip
Each zip holds every advisory for that ecosystem in OSV schema JSON. Advisory
ids are prefixed: MAL-* are malicious-package reports (handled by the existing
malware pipeline and SKIPPED here); everything else (GHSA-*, PYSEC-*, CVE-*,
RUSTSEC-*, GO-*, …) is a vulnerability, which is what this collector stores.

Vulnerabilities are written to their OWN collection `vuln_advisories` (never
mixed with malware/threat data), one document per OSV id, deduped/updated by id.
An advisory that spans ecosystems appears in several zips but is the same id, so
upsert-by-id merges it.
"""

import io
import os
import json
import zipfile
from datetime import datetime

import requests
from pymongo import MongoClient, ASCENDING, DESCENDING
from loguru import logger

BULK_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"

# All ecosystems OSV exposes a bulk dump for that we care about.
ECOSYSTEMS = [
    "PyPI", "npm", "Maven", "Go", "crates.io",
    "RubyGems", "NuGet", "Packagist", "Hex", "Pub",
]

COLLECTION = "vuln_advisories"
REQUEST_TIMEOUT = 180


def _mongo():
    client = MongoClient(os.getenv("MONGODB_URL", "mongodb://localhost:27017/"))
    db_name = os.getenv("MONGO_DATABASE") or os.getenv("DATABASE_NAME") or "intelliradar"
    return client, client[db_name]


def _ensure_indexes(coll):
    # vuln_id is the unified primary key across sources (OSV id / Snyk id) so
    # OSV and Snyk advisories share this one table without colliding.
    coll.create_index([("vuln_id", ASCENDING)], unique=True)
    coll.create_index([("osv_id", ASCENDING)])
    coll.create_index([("source", ASCENDING)])
    coll.create_index([("package_names", ASCENDING)])       # multikey
    coll.create_index([("ecosystems", ASCENDING)])          # multikey
    coll.create_index([("aliases", ASCENDING)])             # multikey (CVE/GHSA lookup)
    coll.create_index([("modified", DESCENDING)])
    coll.create_index([("published", DESCENDING)])


def parse_advisory(d):
    """Map an OSV advisory JSON to our vuln_advisories doc. Returns None for
    malware (MAL-*) or records with no package info."""
    osv_id = d.get("id")
    if not osv_id or osv_id.startswith("MAL-"):
        return None

    affected = []
    names, ecos = set(), set()
    for aff in (d.get("affected") or []):
        pkg = aff.get("package") or {}
        name = pkg.get("name")
        eco = pkg.get("ecosystem")
        if name:
            names.add(name)
        if eco:
            ecos.add(eco)
        affected.append({
            "name": name,
            "ecosystem": eco,
            "purl": pkg.get("purl"),
            "ranges": aff.get("ranges") or [],       # introduced/fixed events
            "versions": aff.get("versions") or [],   # explicit affected versions
        })

    if not names:
        return None

    return {
        "vuln_id": osv_id,                           # unified key (shared with Snyk)
        "osv_id": osv_id,
        "aliases": d.get("aliases") or [],           # CVE / GHSA cross-ids
        "summary": d.get("summary"),
        "details": (d.get("details") or "")[:4000],
        "ecosystems": sorted(ecos),
        "package_names": sorted(names),
        "affected": affected,
        "severity": d.get("severity") or [],          # CVSS vectors
        "references": d.get("references") or [],
        "published": d.get("published"),
        "modified": d.get("modified"),
        "withdrawn": d.get("withdrawn"),
        "source": "osv",
        "vuln_type": "vulnerability",
        "collected_at": datetime.utcnow().isoformat(),
    }


def collect_ecosystem(coll, eco, session):
    """Download one ecosystem's bulk zip, upsert its vulnerabilities."""
    url = BULK_URL.format(eco=eco)
    try:
        resp = session.get(url, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
    except Exception as e:
        logger.error(f"[osv-vuln] {eco}: download failed: {e}")
        return {"eco": eco, "vulns": 0, "malware_skipped": 0, "error": str(e)}

    vulns = 0
    malware = 0
    ops = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(resp.content))
    except Exception as e:
        logger.error(f"[osv-vuln] {eco}: bad zip: {e}")
        return {"eco": eco, "vulns": 0, "malware_skipped": 0, "error": "bad zip"}

    from pymongo import ReplaceOne
    for entry in zf.namelist():
        if not entry.endswith(".json"):
            continue
        if entry.rsplit("/", 1)[-1].startswith("MAL-"):
            malware += 1
            continue
        try:
            d = json.load(zf.open(entry))
        except Exception:
            continue
        doc = parse_advisory(d)
        if doc is None:
            malware += 1
            continue
        ops.append(ReplaceOne({"vuln_id": doc["vuln_id"]}, doc, upsert=True))
        vulns += 1
        if len(ops) >= 1000:
            coll.bulk_write(ops, ordered=False)
            ops = []
    if ops:
        coll.bulk_write(ops, ordered=False)

    logger.info(f"[osv-vuln] {eco}: {vulns} vulns upserted, {malware} malware skipped")
    return {"eco": eco, "vulns": vulns, "malware_skipped": malware}


def run(ecosystems=None):
    """Collect vulnerabilities for the given ecosystems (default: all)."""
    ecosystems = ecosystems or ECOSYSTEMS
    client, db = _mongo()
    coll = db[COLLECTION]
    try:
        _ensure_indexes(coll)
        session = requests.Session()
        session.headers.update({"User-Agent": "MaliVerse-OSV-VulnCollector/1.0"})
        results = []
        total = 0
        for eco in ecosystems:
            r = collect_ecosystem(coll, eco, session)
            results.append(r)
            total += r.get("vulns", 0)
        logger.info(f"[osv-vuln] run complete: {total} vulns across "
                    f"{len(ecosystems)} ecosystems; collection size={coll.estimated_document_count()}")
        return {"total_vulns": total, "by_ecosystem": results}
    finally:
        client.close()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="OSV vulnerability collector")
    ap.add_argument("--ecosystems", nargs="*", help="subset (default: all)")
    args = ap.parse_args()
    out = run(args.ecosystems)
    print(json.dumps(out, indent=1))
