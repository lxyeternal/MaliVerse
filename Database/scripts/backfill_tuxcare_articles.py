"""Re-ingest TuxCare articles that were lost while post_date validation blocked writes.

The incremental crawler stops at the first already-known post on page 1, so these
articles — which sit below it — can never be reached again. They are fed straight
into the crawler's own processing path so content, LLM analysis and storage stay
identical to a normal crawl.

  python3 backfill_tuxcare_articles.py            # list what would be fetched
  python3 backfill_tuxcare_articles.py --apply    # fetch + analyse + store
"""
import sys

sys.path.insert(0, "/app/intelliradar")

from crawler.sources.tuxcare import TuxCareCrawler
from analysis.intelligence_analyzer import IntelligenceAnalyzer

APPLY = "--apply" in sys.argv

SLUGS = [
    "amazon-linux-2-eol-what-you-need-to-do-before-june-30-2026",
    "dirtyclone-and-the-shared-frag-marker-bug-that-keeps-coming-back",
    "eclipse-jetty-eol",
    "ghostlock-cve",
    "lodash-4-17-21-the-hidden-cost-of-running-legacy-javascript-dependencies",
    "mastra-npm-attack",
    "new-linux-kernel-flaw-pintheft-grants-local-root-where-rds-and-io",
    "tuxcare-announces-endless-lifecycle-support-for-angular-19",
]

crawler = TuxCareCrawler()
urls = [f"https://tuxcare.com/blog/{s}/" for s in SLUGS]

pending = [u for u in urls if not crawler.storage.is_duplicate(u)]
print(f"目标 {len(urls)} 篇,其中未入库 {len(pending)} 篇")
for u in pending:
    print("  -", u)

if not APPLY:
    print("\n[DRY-RUN] 未做任何抓取。加 --apply 执行。")
    sys.exit(0)

analyzer = IntelligenceAnalyzer()
ok = failed = 0
for url in pending:
    print(f"\n>>> {url}", flush=True)
    try:
        # post_date=None is fine now that the validator accepts it; the crawler
        # fetches, analyses and stores exactly as it does during a normal run.
        if crawler.process_discovered_link_with_analysis(None, url, analyzer):
            ok += 1
            print("    ✅ 已入库", flush=True)
        else:
            failed += 1
            print("    ⚠️ 处理返回 False(重复或无内容)", flush=True)
    except Exception as e:
        failed += 1
        print(f"    ❌ 失败: {str(e)[:200]}", flush=True)

print(f"\n补抓完成: 成功 {ok} | 失败 {failed}")
print("接下来 IntelliRadar 的定时合并会把它们聚合进 intelliradar_threat。")
