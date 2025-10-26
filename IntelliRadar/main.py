"""
Main entry point for IntelliRadar crawler and intelligence merger
"""

import argparse
import time
import schedule
import threading
from datetime import datetime
from crawler.pipeline import CrawlerPipeline
from analysis.intelligence_merger import IntelligenceMerger
from analysis.source_code_collector import SourceCodeCollector
from database.mongodb_manager import MongoDBStorageManager
from database.task_logger import TaskLogger


def run_crawler(args, task_logger=None, task_id=None):
    """Run threat intelligence crawler"""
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
        status_icon = "✓" if result.get('status') == 'success' else "✗"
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
        print("\n🔄 Auto-merging threat intelligence...")
        run_merger(task_logger=task_logger, task_id=task_id)
    
    return results


def run_merger(task_logger=None, task_id=None):
    """Run threat intelligence merger"""
    try:
        db_manager = MongoDBStorageManager()
        merger = IntelligenceMerger(db_manager)
        merged_results = merger.merge_intelligence_data()
        saved_count = merger.save_merged_results(merged_results)
        
        print("\n" + "="*60)
        print("📈 Confidence Distribution")
        print("="*60)
        
        confidence_stats = {}
        for result in merged_results:
            level = result['metadata']['confidence_level']
            confidence_stats[level] = confidence_stats.get(level, 0) + 1
        
        for level, count in confidence_stats.items():
            print(f"📊 {level.upper()} confidence: {count} packages")
        
        print("="*60)
        print(f"🎉 Threat intelligence aggregation completed!")
        
        if task_logger and task_id:
            task_logger.update_merger_result(task_id, saved_count, confidence_stats)
        
    except Exception as e:
        print(f"❌ Error during merge: {e}")
        if task_logger and task_id:
            task_logger.update_merger_result(task_id, 0, {}, error=str(e))
        raise


def run_collector(show_status=True, auto_confirm=False, task_logger=None, task_id=None):
    """Run source code collector"""
    collector = None
    
    try:
        collector = SourceCodeCollector(task_logger=task_logger, task_id=task_id)
        
        if show_status:
            print("\n📊 Collection status:")
            status = collector.get_collection_status()
            
            if status:
                print(f"  Total packages: {status['total_packages']}")
                print(f"  PyPI: {status['pypi']['collected']}/{status['pypi']['total']} collected, "
                      f"{status['pypi']['pending']} pending")
                print(f"  npm:  {status['npm']['collected']}/{status['npm']['total']} collected, "
                      f"{status['npm']['pending']} pending")
        
        if not auto_confirm:
            input("\n⚠️  Press Enter to start collection, or Ctrl+C to cancel...")
        
        print("\n🚀 Starting source code collection...")
        result = collector.collect_all()
        
        print("\n🎉 Source code collection completed!")
        return result
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Operation cancelled by user")
        return None
    except Exception as e:
        print(f"\n❌ Error during collection: {e}")
        import traceback
        traceback.print_exc()
        if task_logger and task_id:
            task_logger.update_collector_result(task_id, {}, error=str(e))
        raise
    finally:
        if collector:
            collector.close()


def run_scheduled_task():
    """Scheduled task: run complete collection and analysis pipeline"""
    print(f"\n🕷️  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Starting scheduled task")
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
        
        print("\n📍 Step 1/3: Running crawler")
        print("="*60)
        run_crawler(args, task_logger=task_logger, task_id=task_id)
        
        print("\n📍 Step 2/3: Running merger")
        print("="*60)
        run_merger(task_logger=task_logger, task_id=task_id)
        
        print("\n📍 Step 3/3: Running source code collector")
        print("="*60)
        run_collector(
            show_status=True, 
            auto_confirm=True,
            task_logger=task_logger, 
            task_id=task_id
        )
        
        task_logger.complete_task(task_id, status="completed")
        print("\n" + "="*60)
        print(f"✅ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Scheduled task completed")
        print(f"   - Crawler: ✓")
        print(f"   - Merger: ✓")
        print(f"   - Collector: ✓")
        print("="*60)
        
    except Exception as e:
        print(f"\n❌ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Scheduled task failed: {e}")
        import traceback
        traceback.print_exc()
        
        if task_id:
            task_logger.fail_task(task_id, str(e))
    finally:
        task_logger.close()


def start_scheduler():
    """Start task scheduler"""
    print("🕐 Starting task scheduler...")
    print("⏰ Frequency: every 12 hours")
    print("🔄 First execution: immediate")
    print("="*50)
    
    schedule.every(12).hours.do(run_scheduled_task)
    
    print("🚀 Running first collection task...")
    run_scheduled_task()
    
    while True:
        schedule.run_pending()
        time.sleep(60)


def main():
    """Main function with command line interface"""
    parser = argparse.ArgumentParser(description='IntelliRadar Threat Intelligence Crawler and Merger')
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    crawler_parser = subparsers.add_parser('crawl', help='Run threat intelligence crawler')
    crawler_parser.add_argument(
        '--sources', 
        nargs='+', 
        help='Specific sources to crawl. Available: qianxin, datadoghq, rhisac, checkpoint, phylum, securityaffairs',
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
    
    merge_parser = subparsers.add_parser('merge', help='Run intelligence merger only')
    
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
    
    scheduler_parser = subparsers.add_parser('schedule', help='Run scheduled tasks (crawl + merge + collect, every 12 hours)')
    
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
            print("\n📍 Step 1/3: Running crawler")
            print("="*60)
            args.auto_merge = False
            run_crawler(args, task_logger=task_logger, task_id=task_id)
            
            print("\n📍 Step 2/3: Running merger")
            print("="*60)
            run_merger(task_logger=task_logger, task_id=task_id)
            
            print("\n📍 Step 3/3: Running source code collector")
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
