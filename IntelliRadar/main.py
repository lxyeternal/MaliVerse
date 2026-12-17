"""
Main entry point for IntelliRadar crawler and intelligence merger
"""

import argparse
import os
import subprocess
import time
from datetime import datetime

# The container has no IPv6 route; on dual-stack hosts urllib3 may pick the AAAA record first and
# fail with "Network is unreachable" (seen sporadically on koi.ai / socket.dev / medium.com).
# Force IPv4 for every requests/urllib3 call in this process.
try:
    import urllib3.util.connection as _urllib3_conn
    _urllib3_conn.HAS_IPV6 = False
except Exception:
    pass
from crawler.pipeline import CrawlerPipeline
from analysis.intelligence_merger import IntelligenceMerger
from analysis.source_code_collector import SourceCodeCollector
from database.mongodb_manager import MongoDBStorageManager
from database.task_logger import TaskLogger


def run_crawler(args, task_logger=None, task_id=None):
    pipeline = CrawlerPipeline(task_id=task_id)

    if args.sources:
        results = pipeline.run_sources(args.sources, args.workers)
    else:
        results = pipeline.run_all(args.workers)

    if task_logger and task_id:
        task_logger.update_crawler_results(task_id, results)

    print("\n" + "="*50)
    print("CRAWLER SUMMARY")
    print("="*50)

    for result in results:
        status_icon = "+" if result.get('status') == 'success' else "x"
        source = result.get('source', 'unknown')

        if result.get('status') == 'success':
            links = result.get('links_found', 0)
            duration = result.get('duration', 0)
            print(f"{status_icon} {source:<15} {links:>3} links ({duration:.1f}s)")
        else:
            error = result.get('error', 'unknown error')
            print(f"{status_icon} {source:<15} Error: {error}")

    print("="*50)

    if args.auto_merge:
        print("\nAuto-merging threat intelligence...")
        run_merger(task_logger=task_logger, task_id=task_id)

    return results


def run_merger(task_logger=None, task_id=None):
    try:
        db_manager = MongoDBStorageManager()
        merger = IntelligenceMerger(db_manager)
        merged_results = merger.merge_intelligence_data()
        saved_count = merger.save_merged_results(merged_results)

        print("\n" + "="*60)
        print("Confidence Distribution")
        print("="*60)

        confidence_stats = {}
        for result in merged_results:
            level = result['metadata']['confidence_level']
            confidence_stats[level] = confidence_stats.get(level, 0) + 1

        for level, count in confidence_stats.items():
            print(f"  {level.upper()} confidence: {count} packages")

        print("="*60)
        print("Threat intelligence aggregation completed!")

        if task_logger and task_id:
            task_logger.update_merger_result(task_id, saved_count, confidence_stats)

    except Exception as e:
        print(f"Error during merge: {e}")
        if task_logger and task_id:
            task_logger.update_merger_result(task_id, 0, {}, error=str(e))
        raise


def run_collector(show_status=True, auto_confirm=False, task_logger=None, task_id=None):
    collector = None

    try:
        collector = SourceCodeCollector(task_logger=task_logger, task_id=task_id)

        if show_status:
            print("\nCollection status:")
            status = collector.get_collection_status()

            if status:
                print(f"  Total packages: {status['total_packages']}")
                print(f"  PyPI: {status['pypi']['collected']}/{status['pypi']['total']} collected, "
                      f"{status['pypi']['pending']} pending")
                print(f"  npm:  {status['npm']['collected']}/{status['npm']['total']} collected, "
                      f"{status['npm']['pending']} pending")

        if not auto_confirm:
            input("\nPress Enter to start collection, or Ctrl+C to cancel...")

        print("\nStarting source code collection...")
        result = collector.collect_all()

        print("\nSource code collection completed!")
        return result

    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user")
        return None
    except Exception as e:
        print(f"\nError during collection: {e}")
        import traceback
        traceback.print_exc()
        if task_logger and task_id:
            task_logger.update_collector_result(task_id, {}, error=str(e))
        raise
    finally:
        if collector:
            collector.close()


def run_scheduled_task():
    print(f"\n{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Starting scheduled task")
    print("="*60)

    task_logger = TaskLogger()
    task_id = None

    try:
        task_id = task_logger.create_task(
            task_type="scheduled",
            trigger_source="cron",
            sources=None,
            workers=3
        )

        class Args:
            def __init__(self):
                self.sources = None
                self.workers = 3
                self.auto_merge = False

        args = Args()

        print("\nStep 1/3: Running crawler")
        print("="*60)
        run_crawler(args, task_logger=task_logger, task_id=task_id)

        # Safety net (2026-09-10): links whose content/analysis failed are saved as
        # status=pending and, being deduped by URL, were never revisited — thousands
        # accumulated silently. Retry a bounded batch of recent ones every cycle.
        print("\nStep 2/3: Retrying pending links")
        print("="*60)
        try:
            from backfill_pending_links import retry_pending
            retry_stats = retry_pending(limit=int(os.getenv("PENDING_RETRY_PER_CYCLE", "50")))
            print(f"  pending retry: {retry_stats}")
            MongoDBStorageManager().db["intelliradar_tasks"].update_one(
                {"task_id": task_id}, {"$set": {"pending_retry": retry_stats}})
        except Exception as e:
            print(f"  pending retry failed: {e}")

        print("\nStep 3/3: Running merger")
        print("="*60)
        run_merger(task_logger=task_logger, task_id=task_id)

        task_logger.complete_task(task_id, status="completed")
        print("\n" + "="*60)
        print(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Scheduled task completed")
        print("  - Crawler: done")
        print("  - Merger: done")
        print("="*60)

    except Exception as e:
        print(f"\n{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Scheduled task failed: {e}")
        import traceback
        traceback.print_exc()

        if task_id:
            task_logger.fail_task(task_id, str(e))
    finally:
        task_logger.close()


def reap_stale_chrome(max_age_sec=1800):
    """Kill Selenium Chrome/chromedriver processes older than max_age_sec.

    The Selenium sources quit their drivers in run()'s finally, but a fraction of
    sessions leak the chrome process tree (quit() timing out, chromedriver dying
    without reaping chrome, orphaned renderers), which piled up to hundreds of
    processes / >10GB RAM over days. A normal crawl session lives seconds-to-
    minutes, so anything older than 30 min (3× the default cycle) is definitively
    leaked and safe to kill — it can never be the currently-running cycle.
    Runs once per scheduler cycle, before the crawl starts.
    """
    try:
        out = subprocess.run(
            ["ps", "-eo", "pid,etimes,comm"],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except Exception as e:
        print(f"[reaper] ps failed: {e}")
        return
    killed = 0
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[1].isdigit():
            continue
        pid, age, comm = parts[0], int(parts[1]), parts[2].lower()
        if age > max_age_sec and ("chrome" in comm):
            try:
                subprocess.run(["kill", "-9", pid], timeout=5)
                killed += 1
            except Exception:
                pass
    if killed:
        print(f"[reaper] killed {killed} stale chrome process(es) (>{max_age_sec}s)")


def _vuln_collector_loop():
    """Independent daily OSV vulnerability collection (separate pipeline, separate
    `vuln_advisories` collection). Runs in its own thread so it never blocks or
    couples with the malware crawl+merge loop. Controlled by
    settings.scheduler.vuln_osv (enabled, interval_sec; default daily)."""
    import time as _time
    from runtime_config import get_service_schedule
    from osv_vuln_collector import run as run_osv_vuln
    from snyk_vuln_collector import run as run_snyk_vuln
    from vuln_task_logger import VulnTaskLogger
    default_interval = 86400  # daily
    print("[vuln] collector thread started (OSV + Snyk → vuln_advisories)")
    while True:
        try:
            enabled, interval = get_service_schedule("vuln_osv", default_interval)
        except Exception:
            enabled, interval = True, default_interval
        if enabled:
            logger = None
            task_id = None
            try:
                logger = VulnTaskLogger()
                task_id = logger.create_task(trigger_source="cron")
            except Exception as e:
                print(f"[vuln] task log create failed (continuing): {e}")

            try:
                print("[vuln-osv] collecting OSV vulnerabilities (all ecosystems)...")
                t0 = _time.time()
                stats = run_osv_vuln()
                print(f"[vuln-osv] done: {stats.get('total_vulns')} vulns")
                if logger and task_id:
                    logger.set_osv_result(task_id, stats, _time.time() - t0)
            except Exception as e:
                print(f"[vuln-osv] error: {e}")
                if logger and task_id:
                    logger.set_osv_result(task_id, {}, 0, error=str(e))
            try:
                print("[vuln-snyk] collecting Snyk vulnerabilities (web)...")
                t1 = _time.time()
                s = run_snyk_vuln()
                print(f"[vuln-snyk] done: total snyk rows={s.get('snyk_total')}")
                if logger and task_id:
                    logger.set_snyk_result(task_id, s, _time.time() - t1)
            except Exception as e:
                print(f"[vuln-snyk] error: {e}")
                if logger and task_id:
                    logger.set_snyk_result(task_id, {}, 0, error=str(e))

            if logger and task_id:
                try:
                    size = logger.db["vuln_advisories"].estimated_document_count()
                    logger.complete_task(task_id, collection_size=size)
                except Exception as e:
                    print(f"[vuln] task complete failed: {e}")
        else:
            print("[vuln] disabled via config")
        slept = 0
        while slept < interval:
            _time.sleep(min(60, interval - slept))
            slept += 60


def _fail_orphaned_tasks():
    msg = "Interrupted: process restarted before the task finished"
    try:
        db = MongoDBStorageManager().db
        cutoff = datetime.now()
        for col in ("intelliradar_tasks", "vuln_tasks"):
            n = db[col].update_many(
                {"status": "running", "start_time": {"$lt": cutoff}},
                {"$set": {"status": "failed", "end_time": cutoff, "error": msg, "message": msg}}).modified_count
            if n:
                print(f"[startup] {col}: {n} tasks left 'running' by a previous run marked failed")
    except Exception as e:
        print(f"[startup] orphaned task reset failed: {e}")


def start_scheduler():
    import threading
    from runtime_config import get_service_schedule
    default_interval = 10 * 60  # current behavior: 10 minutes
    print("Starting task scheduler...")
    print(f"Default frequency: {default_interval // 60} minutes (overridable via admin config)")
    print("First execution: immediate")
    print("="*50)

    # Tasks left 'running' by a previous process (container/server restart) can never finish:
    # mark them failed so the pipeline page does not count them as running. Runs before this
    # process starts any task of its own.
    _fail_orphaned_tasks()

    # Independent daily vulnerability collector (own thread, own collection).
    threading.Thread(target=_vuln_collector_loop, name="vuln-osv", daemon=True).start()

    while True:
        # Runtime scheduler control (admin config; no rebuild). Defaults = current behavior.
        enabled, interval = get_service_schedule("intelliradar", default_interval)
        if not enabled:
            print("[scheduler] intelliradar paused via config; re-checking in 60s")
            time.sleep(60)
            continue

        reap_stale_chrome()  # clean up any leaked chrome from prior cycles
        run_scheduled_task()
        next_start = datetime.now()
        print("\n" + "="*60)
        print(f"{next_start.strftime('%Y-%m-%d %H:%M:%S')} - "
              f"Task done. Sleeping {interval // 60} minutes before next run.")
        print("="*60)

        # Sleep in slices, re-reading config so pause / interval changes take
        # effect within ~30s instead of a full cycle.
        slept = 0
        while slept < interval:
            time.sleep(min(30, interval - slept))
            slept += 30
            still_enabled, interval = get_service_schedule("intelliradar", default_interval)
            if not still_enabled:
                break


def main():
    parser = argparse.ArgumentParser(description='IntelliRadar Threat Intelligence Crawler and Merger')

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    crawler_parser = subparsers.add_parser('crawl', help='Run threat intelligence crawler')
    crawler_parser.add_argument(
        '--sources',
        nargs='+',
        help='Specific sources to crawl',
        default=None
    )
    crawler_parser.add_argument(
        '--workers',
        type=int,
        default=3,
        help='Number of concurrent workers (default: 3)'
    )
    crawler_parser.add_argument(
        '--auto-merge',
        action='store_true',
        help='Automatically run intelligence merger after crawling'
    )

    subparsers.add_parser('merge', help='Run intelligence merger only')

    full_parser = subparsers.add_parser('full', help='Run complete pipeline (crawl + merge + collect)')
    full_parser.add_argument(
        '--sources',
        nargs='+',
        help='Specific sources to crawl',
        default=None
    )
    full_parser.add_argument(
        '--workers',
        type=int,
        default=3,
        help='Number of concurrent workers (default: 3)'
    )

    subparsers.add_parser('schedule', help='Run scheduled tasks (crawl + merge, every 6 hours)')

    collect_parser = subparsers.add_parser('collect', help='Collect source code for PyPI and npm packages')
    collect_parser.add_argument(
        '--auto-confirm',
        action='store_true',
        help='Skip confirmation prompt and start immediately'
    )
    collect_parser.add_argument(
        '--no-status',
        action='store_true',
        help='Skip showing collection status before starting'
    )

    args = parser.parse_args()

    if not args.command:
        args.command = 'crawl'
        args.sources = None
        args.workers = 3
        args.auto_merge = False

    if args.command == 'crawl':
        task_logger = TaskLogger()
        try:
            task_id = task_logger.create_task(
                task_type="manual",
                trigger_source="cli",
                sources=args.sources,
                workers=args.workers
            )
            run_crawler(args, task_logger=task_logger, task_id=task_id)
            task_logger.complete_task(task_id, status="completed")
        except Exception as e:
            if task_id:
                task_logger.fail_task(task_id, str(e))
            raise
        finally:
            task_logger.close()

    elif args.command == 'merge':
        run_merger()

    elif args.command == 'full':
        task_logger = TaskLogger()
        task_id = None
        try:
            task_id = task_logger.create_task(
                task_type="full",
                trigger_source="cli",
                sources=args.sources,
                workers=args.workers
            )
            print("\nStep 1/3: Running crawler")
            print("="*60)
            args.auto_merge = False
            run_crawler(args, task_logger=task_logger, task_id=task_id)

            print("\nStep 2/3: Running merger")
            print("="*60)
            run_merger(task_logger=task_logger, task_id=task_id)

            print("\nStep 3/3: Running source code collector")
            print("="*60)
            run_collector(
                show_status=True,
                auto_confirm=True,
                task_logger=task_logger,
                task_id=task_id
            )

            task_logger.complete_task(task_id, status="completed")
        except Exception as e:
            if task_id:
                task_logger.fail_task(task_id, str(e))
            raise
        finally:
            task_logger.close()

    elif args.command == 'collect':
        task_logger = TaskLogger()
        task_id = None
        try:
            task_id = task_logger.create_task(
                task_type="source_collection",
                trigger_source="cli",
                sources=None,
                workers=1
            )
            show_status = not args.no_status
            run_collector(
                show_status=show_status,
                auto_confirm=args.auto_confirm,
                task_logger=task_logger,
                task_id=task_id
            )
            task_logger.complete_task(task_id, status="completed")
        except Exception as e:
            if task_id:
                task_logger.fail_task(task_id, str(e))
            raise
        finally:
            task_logger.close()

    elif args.command == 'schedule':
        start_scheduler()
        return


if __name__ == '__main__':
    main()
