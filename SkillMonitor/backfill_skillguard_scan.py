#!/usr/bin/env python3
"""
Back-fill skillguard_scan results by content hash dedup — no API calls.

Many ClawHub skills have multiple "versions" that contain identical files
(ingested with different timestamp-based version numbers). Running the LLM
scanner on each of them is wasted work: if any sibling version with the
same content hash already has a skillguard_scan result stored, we copy it.

Run this BEFORE the sharded rescan. After it finishes, whatever remains
missing skillguard_scan is genuinely new content that must actually be
scanned — the regular skillguard_rescan.py picks those up automatically.

Usage:
  python backfill_skillguard_scan.py [--dry-run]
"""

import argparse
import hashlib
import os
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional

from loguru import logger

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager

SkillMonitorConfig.ensure_dirs()

logger.add(
    SkillMonitorConfig.LOGS_DIR / "backfill_skillguard_scan.log",
    rotation="500 MB",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

SHUTDOWN = False


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received, exiting after current batch...")
    SHUTDOWN = True


signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


# ─────────────────── helpers ───────────────────

def _canonical_local_path(db_path: str) -> Optional[Path]:
    """Normalise a DB-stored path so it resolves inside this container."""
    if not db_path:
        return None
    if db_path.startswith("/app/skillmonitor/packages/"):
        p = Path(db_path)
    elif db_path.startswith("/app/skillguard/packages/SkillMonitor/"):
        p = Path(db_path.replace(
            "/app/skillguard/packages/SkillMonitor/",
            "/app/skillmonitor/packages/",
        ))
    elif db_path.startswith("/app/skillguard/packages/"):
        p = Path(db_path.replace(
            "/app/skillguard/packages/",
            "/app/skillmonitor/packages/",
        ))
    else:
        p = Path(db_path)
    return p if p.exists() else None


def content_hash(local_path: Optional[Path]) -> Optional[str]:
    """Stable SHA-256 of a skill directory's file tree (names + contents)."""
    if not local_path or not local_path.is_dir():
        return None
    h = hashlib.sha256()
    try:
        files = sorted(f for f in local_path.rglob("*") if f.is_file())
        for f in files:
            rel = f.relative_to(local_path).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            with open(f, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            h.update(b"\x00")
        return h.hexdigest()
    except Exception as e:
        logger.warning(f"hash failed for {local_path}: {e}")
        return None


def _aggregate_and_update_threat(db, sg_id: str, flag: int, execution_time: float):
    current = db.threats.find_one(
        {"sg_id": sg_id},
        {"detection_results": 1, "execution_times": 1, "_id": 0},
    )
    if not current:
        return False

    detection_results = current.get("detection_results", {}) or {}
    execution_times = current.get("execution_times", {}) or {}

    detection_results["skillguard_scan"] = flag
    execution_times["skillguard_scan"] = execution_time

    malicious = sum(1 for v in detection_results.values() if v == 1)
    benign = sum(1 for v in detection_results.values() if v == 0)
    timeout = sum(1 for v in detection_results.values() if v == 2)
    error = sum(1 for v in detection_results.values() if v == 3)
    total = len(detection_results)

    if malicious > 0:
        detection_flag = "malicious"
    elif error > 0:
        detection_flag = "error"
    elif timeout > 0:
        detection_flag = "timeout"
    else:
        detection_flag = "benign"

    risk_score = int((malicious / total) * 100) if total > 0 else 0

    db.update_threat(sg_id, {
        "detection_flag": detection_flag,
        "detection_results": detection_results,
        "execution_times": execution_times,
        "malicious_tool_count": malicious,
        "benign_tool_count": benign,
        "timeout_tool_count": timeout,
        "error_tool_count": error,
        "total_tool_count": total,
        "risk_score": risk_score,
    })
    return True


# ─────────────────── worker ───────────────────

class BackfillStats:
    def __init__(self):
        self.copied = 0
        self.skipped_no_donor = 0
        self.skipped_unreadable = 0
        self._lock = threading.Lock()
        self.start_time = time.time()

    def inc(self, name: str):
        with self._lock:
            setattr(self, name, getattr(self, name) + 1)

    def total_done(self) -> int:
        with self._lock:
            return self.copied + self.skipped_no_donor + self.skipped_unreadable


def process_pending_version(db, pending: Dict, stats: BackfillStats, dry_run: bool):
    """Try to back-fill one pending version from any sibling hash match."""
    if SHUTDOWN:
        return

    skill_id = pending["id"]
    sg_id = pending["sg_id"]

    pending_hash = content_hash(_canonical_local_path(pending.get("local_path", "")))
    if pending_hash is None:
        stats.inc("skipped_unreadable")
        return

    # Look up any sibling version of this skill id that already has skillguard_scan
    donors = list(db.threats.find(
        {
            "id": skill_id,
            "detection_results.skillguard_scan": {"$exists": True},
        },
        {
            "sg_id": 1, "local_path": 1,
            "detection_results": 1, "execution_times": 1, "_id": 0,
        },
    ))

    for donor in donors:
        donor_hash = content_hash(_canonical_local_path(donor.get("local_path", "")))
        if donor_hash != pending_hash:
            continue

        donor_flag = donor["detection_results"]["skillguard_scan"]
        donor_exec = (donor.get("execution_times") or {}).get("skillguard_scan", 0.0)

        # Fetch donor report from details collection
        donor_detail = db.details.find_one(
            {"sg_id": donor["sg_id"], "tool_name": "skillguard_scan"},
            {"report": 1, "_id": 0},
        )
        donor_report = (donor_detail or {}).get("report", "") if donor_detail else ""

        if dry_run:
            logger.info(
                f"[dry] {sg_id} <= {donor['sg_id']} flag={donor_flag}"
            )
        else:
            _aggregate_and_update_threat(db, sg_id, donor_flag, donor_exec)
            db.insert_detail(
                sg_id=sg_id,
                skill_id=skill_id,
                updated_at_version=pending.get("updated_at_version"),
                tool_name="skillguard_scan",
                result=donor_flag,
                report=donor_report,
                execution_time=donor_exec,
            )
        stats.inc("copied")
        logger.info(
            f"[{stats.total_done()}] {sg_id}: copied (donor={donor['sg_id']} flag={donor_flag})"
        )
        return

    # No donor with matching content
    stats.inc("skipped_no_donor")


# ─────────────────── main ───────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Back-fill skillguard_scan from same-hash siblings"
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    db = get_db_manager()

    logger.info("Loading pending versions...")
    pending_versions = list(db.threats.find(
        {
            "platform": "ClawHub",
            "detection_status": "completed",
            "detection_results.skillguard_scan": {"$exists": False},
        },
        {
            "sg_id": 1, "id": 1, "updated_at_version": 1,
            "local_path": 1, "_id": 0,
        },
    ))

    logger.info("=" * 60)
    logger.info("Back-fill skillguard_scan")
    logger.info(f"  Pending versions: {len(pending_versions)}")
    logger.info(f"  Workers:          {args.workers}")
    logger.info(f"  Dry run:          {args.dry_run}")
    logger.info("=" * 60)

    stats = BackfillStats()

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = []
        for pending in pending_versions:
            if SHUTDOWN:
                break
            futures.append(pool.submit(process_pending_version, db, pending, stats, args.dry_run))

        done = 0
        for fut in as_completed(futures):
            if SHUTDOWN:
                pool.shutdown(wait=False, cancel_futures=True)
                break
            try:
                fut.result()
            except Exception as e:
                logger.error(f"worker error: {e}")
            done += 1
            if done % 200 == 0:
                elapsed = time.time() - stats.start_time
                rate = done / elapsed if elapsed > 0 else 0
                logger.info(
                    f"Progress: {done}/{len(pending_versions)} | "
                    f"copied:{stats.copied} no-donor:{stats.skipped_no_donor} "
                    f"unreadable:{stats.skipped_unreadable} | {rate:.1f}/s"
                )

    elapsed = time.time() - stats.start_time
    logger.info("=" * 60)
    logger.info("Back-fill complete")
    logger.info(f"  Duration:           {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"  Copied:             {stats.copied}")
    logger.info(f"  Skipped (no donor): {stats.skipped_no_donor}")
    logger.info(f"  Skipped (unread):   {stats.skipped_unreadable}")
    logger.info("=" * 60)
    logger.info("")
    logger.info("Next step: run skillguard_rescan.py to scan the remaining items.")


if __name__ == "__main__":
    main()
