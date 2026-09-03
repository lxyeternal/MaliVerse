"""Snyk vulnerability collector — web-scrapes security.snyk.io into the shared
`vuln_advisories` table (source="snyk"), complementing the OSV collector.

Snyk's vuln DB is JS-rendered, so it needs Selenium (same as the malware
crawlers). It lists advisories per ecosystem at security.snyk.io/vuln/<slug>/<page>.
Each row exposes: vuln type (title), affected package, Snyk id (in the URL),
published date. Rows whose title is "Malicious Package" are SKIPPED here — those
belong to the malware pipeline; this collector keeps only vulnerabilities.

Incremental: pages are newest-first, so a full page yielding zero new Snyk ids
means we've reached already-collected territory and we stop that ecosystem.
"""

import os
import re
import time
import glob
from datetime import datetime

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from pymongo import MongoClient, ASCENDING, DESCENDING, ReplaceOne
from loguru import logger

# Snyk URL slug -> our canonical ecosystem name (aligned with OSV).
ECOSYSTEM_SLUGS = {
    "npm": "npm", "pip": "PyPI", "maven": "Maven", "composer": "Packagist",
    "rubygems": "RubyGems", "nuget": "NuGet", "golang": "Go",
    "cargo": "crates.io", "hex": "Hex", "pub": "Pub",
}
BASE = "https://security.snyk.io/vuln/{slug}/{page}"
COLLECTION = "vuln_advisories"
MAX_PAGES = 60          # hard cap per ecosystem; dup-stop usually ends far sooner
PAGE_WAIT = 6           # seconds for JS render


def _mongo():
    client = MongoClient(os.getenv("MONGODB_URL", "mongodb://localhost:27017/"))
    db_name = os.getenv("MONGO_DATABASE") or os.getenv("DATABASE_NAME") or "intelliradar"
    return client, client[db_name]


def _ensure_indexes(coll):
    coll.create_index([("vuln_id", ASCENDING)], unique=True)
    coll.create_index([("source", ASCENDING)])
    coll.create_index([("package_names", ASCENDING)])
    coll.create_index([("ecosystems", ASCENDING)])
    coll.create_index([("modified", DESCENDING)])


def _driver():
    opts = Options()
    for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
              "--disable-gpu", "--window-size=1920,1080"):
        opts.add_argument(a)
    paths = glob.glob("/app/intelliradar/drivers/linux/chromedriver") or ["chromedriver"]
    return webdriver.Chrome(service=Service(paths[0]), options=opts)


def _parse_date(text):
    """'Published 31 Aug 2024' -> ISO date, best-effort."""
    t = (text or "").replace("Published", "").strip()
    for fmt in ("%d %b %Y", "%d %B %Y"):
        try:
            return datetime.strptime(t, fmt).date().isoformat()
        except ValueError:
            continue
    return t or None


def _row_to_doc(item, ecosystem):
    """Extract one vuln-item row → doc, or None to skip (malicious / unparseable)."""
    try:
        title_el = item.find_element(By.CLASS_NAME, "vuln-item__title")
        vuln_type = title_el.text.strip()
    except Exception:
        return None
    if not vuln_type or "malicious" in vuln_type.lower():
        return None  # malware belongs to the other pipeline

    href = title_el.get_attribute("href") or ""
    snyk_id = href.rstrip("/").split("/")[-1]
    if not snyk_id.startswith("SNYK-"):
        return None

    try:
        aff = item.find_element(By.CLASS_NAME, "vuln-item__affects")
        try:
            package = aff.find_element(By.TAG_NAME, "a").text.strip()
        except Exception:
            package = aff.text.strip()
    except Exception:
        package = ""

    try:
        date_txt = item.find_element(By.CLASS_NAME, "vuln-item__published").text.strip()
    except Exception:
        date_txt = ""
    published = _parse_date(date_txt)

    # CVE, if present in the row text
    row_text = ""
    try:
        row_text = item.text
    except Exception:
        pass
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", row_text)))

    return {
        "vuln_id": snyk_id,
        "snyk_id": snyk_id,
        "aliases": cves,
        "summary": vuln_type,
        "ecosystems": [ecosystem],
        "package_names": [package] if package else [],
        "affected": [{"name": package, "ecosystem": ecosystem}] if package else [],
        "severity": [],
        "references": [{"type": "ADVISORY", "url": href if href.startswith("http")
                        else "https://security.snyk.io" + href}],
        "published": published,
        "modified": published,
        "source": "snyk",
        "vuln_type": "vulnerability",
        "collected_at": datetime.utcnow().isoformat(),
    }


def collect_ecosystem(coll, slug, ecosystem, driver, max_pages=MAX_PAGES):
    total_new = 0
    for page in range(1, max_pages + 1):
        url = BASE.format(slug=slug, page=page)
        try:
            driver.get(url)
            WebDriverWait(driver, 15).until(
                EC.presence_of_element_located((By.CLASS_NAME, "vuln-item")))
            time.sleep(PAGE_WAIT)
        except Exception as e:
            logger.warning(f"[snyk-vuln] {slug} page {page}: load failed: {e}")
            break

        rows = driver.find_elements(By.CLASS_NAME, "vuln-item")
        if not rows:
            break

        ops, ids_this_page = [], []
        for it in rows:
            doc = _row_to_doc(it, ecosystem)
            if not doc:
                continue
            ids_this_page.append(doc["vuln_id"])
            ops.append(ReplaceOne({"vuln_id": doc["vuln_id"]}, doc, upsert=True))

        # incremental dup-stop: how many of this page's ids are already stored?
        existing = 0
        if ids_this_page:
            existing = coll.count_documents({"vuln_id": {"$in": ids_this_page}})
        new_here = len(ids_this_page) - existing

        if ops:
            coll.bulk_write(ops, ordered=False)
        total_new += max(new_here, 0)
        logger.info(f"[snyk-vuln] {slug} page {page}: {len(ids_this_page)} vulns "
                    f"({new_here} new)")

        if ids_this_page and new_here == 0:
            logger.info(f"[snyk-vuln] {slug}: page all-known, stopping (incremental)")
            break
        time.sleep(1)
    return total_new


def run(slugs=None, max_pages=MAX_PAGES):
    slugs = slugs or list(ECOSYSTEM_SLUGS.keys())
    client, db = _mongo()
    coll = db[COLLECTION]
    driver = None
    try:
        _ensure_indexes(coll)
        driver = _driver()
        results = {}
        for slug in slugs:
            eco = ECOSYSTEM_SLUGS.get(slug, slug)
            try:
                n = collect_ecosystem(coll, slug, eco, driver, max_pages)
            except Exception as e:
                logger.error(f"[snyk-vuln] {slug}: {e}")
                n = 0
            results[slug] = n
        snyk_total = coll.count_documents({"source": "snyk"})
        logger.info(f"[snyk-vuln] run complete: new={results}; "
                    f"total snyk rows={snyk_total}")
        return {"new_by_slug": results, "snyk_total": snyk_total}
    finally:
        if driver:
            try:
                driver.quit()
            except Exception:
                pass
        client.close()


if __name__ == "__main__":
    import argparse, json
    ap = argparse.ArgumentParser(description="Snyk vulnerability collector")
    ap.add_argument("--slugs", nargs="*", help="subset of Snyk ecosystem slugs")
    ap.add_argument("--max-pages", type=int, default=MAX_PAGES)
    args = ap.parse_args()
    print(json.dumps(run(args.slugs, args.max_pages), indent=1))
