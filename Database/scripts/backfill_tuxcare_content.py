"""Second pass for TuxCare backfill: fetch content + analysis for link-only entries.

The first pass created link rows but its rapid sequential requests tripped
TuxCare's bot protection, so most articles have no content. Those URLs now look
like duplicates to the crawler and will never be retried, so this bypasses the
duplicate check, paces the requests, and stores content + analysis directly.

  python3 backfill_tuxcare_content.py            # show what is missing content
  python3 backfill_tuxcare_content.py --apply    # fetch with pacing
"""
import sys
import time

sys.path.insert(0, "/app/intelliradar")

from crawler.sources.tuxcare import TuxCareCrawler
from analysis.intelligence_analyzer import IntelligenceAnalyzer

APPLY = "--apply" in sys.argv
DELAY = 25          # seconds between articles — the first pass was rate-limited

# eclipse-jetty-eol is intentionally absent: that URL now serves TuxCare's 404
# page, so the article no longer exists upstream and cannot be recovered.
SLUGS = [
    "dirtyclone-and-the-shared-frag-marker-bug-that-keeps-coming-back",
    "ghostlock-cve",
    "lodash-4-17-21-the-hidden-cost-of-running-legacy-javascript-dependencies",
    "mastra-npm-attack",
    "new-linux-kernel-flaw-pintheft-grants-local-root-where-rds-and-io",
    "tuxcare-announces-endless-lifecycle-support-for-angular-19",
]

crawler = TuxCareCrawler()
storage = crawler.storage
db = storage.db if hasattr(storage, "db") else None

todo = []
for slug in SLUGS:
    url = f"https://tuxcare.com/blog/{slug}/"
    has_content = db.intelliradar_content.count_documents({"url": url}) > 0 if db is not None else False
    if not has_content:
        todo.append(url)

print(f"缺正文的文章: {len(todo)}")
for u in todo:
    print("  -", u)

if not APPLY:
    print("\n[DRY-RUN] 未抓取。加 --apply 执行。")
    sys.exit(0)

analyzer = IntelligenceAnalyzer()
ok = failed = 0
for index, url in enumerate(todo, 1):
    if index > 1:
        print(f"    (等待 {DELAY}s 避免触发限流)", flush=True)
        time.sleep(DELAY)
    print(f"\n>>> [{index}/{len(todo)}] {url}", flush=True)
    try:
        content = crawler.extract_content(url)
        if not content:
            failed += 1
            print("    ⚠️ 仍未取到正文", flush=True)
            continue
        analysis_result = analyzer.analyze_content(content)
        ts = storage.save_link_with_analysis(
            crawler.name, url, None, content, analysis_result)
        ok += 1
        print(f"    ✅ 正文 {len(content)} 字符,分析已保存 (ts={ts})", flush=True)
    except Exception as e:
        failed += 1
        print(f"    ❌ {str(e)[:160]}", flush=True)

print(f"\n完成: 成功 {ok} | 失败 {failed}")
