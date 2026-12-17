"""Detection pipeline, independent of collection.

Collectors (ClawHub / SkillsMP incremental, SkillsMP fullscan) only insert the
threat record and download the files, leaving ``detection_status=pending``.
This module runs DETECTION_WORKERS threads that claim pending, downloaded skills
straight from MongoDB (newest first), send them to SkillGuard and write the
results back. Collection never waits for detection and vice versa.

Claiming is atomic (find_one_and_update pending → running), so workers never
double-process a row. A row left in ``running`` by a crash or restart is put
back to pending once its claim is older than STALE_CLAIM_MIN.

Before a skill is sent to SkillGuard it goes through the archive (archive.py):
its content is fingerprinted and its files are stored once. If the same content
was already judged by the same tools, that verdict is copied instead of scanning
again (``verdict_reused_from`` names the row it came from).

A skill that cannot be finished is not retried for ever. SkillGuard giving no
answer (busy, restarting, unreachable) and a lost database connection say nothing
about the skill: the row goes back to pending and nothing is counted. Any other
failure is counted in ``detection_attempts``; after MAX_DETECTION_ATTEMPTS the row
ends as ``detection_status=failed`` with the reason in ``detection_error`` and is
not claimed again. To have such rows tried again, set them back by hand:

    db.skillguard_threats.updateMany({detection_status: "failed", detection_error: {$exists: true}},
        {$set: {detection_status: "pending", detection_attempts: 0}})
"""

import os
import threading
import time
from datetime import datetime, timedelta

from loguru import logger as _logger
from pymongo import DESCENDING, ReturnDocument
from pymongo.errors import ConnectionFailure

import archive
from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager
from detection_tools import DetectionTools

logger = _logger.bind(detection=True)

IDLE_SLEEP_SEC = 15
API_DOWN_SLEEP_SEC = 60
STALE_CLAIM_MIN = 30
MAX_DETECTION_ATTEMPTS = 3
STALE_DOWNLOAD_MIN = 120         # the slowest download gives up after 30 min
# One tool's report as stored. MongoDB refuses a document over 16 MB; SkillGuard
# keeps its own reports far below this, so this only catches a tool that does not.
MAX_REPORT_BYTES = 2_000_000

_PENDING = {"download_status": "completed", "detection_status": "pending"}


class SkillGuardUnavailable(Exception):
    """SkillGuard gave no answer for the skill. Says nothing about the skill."""


def storable(report):
    """The report, cut to its first MAX_REPORT_BYTES when it is larger."""
    if not isinstance(report, str):
        return report
    raw = report.encode("utf-8", "replace")
    if len(raw) <= MAX_REPORT_BYTES:
        return report
    return (raw[:MAX_REPORT_BYTES].decode("utf-8", "ignore")
            + f"\n… [report shortened: first {MAX_REPORT_BYTES} of {len(raw)} bytes kept]")


def profile_for(doc: dict) -> str:
    """settings.detection_tools profile the skill is detected with."""
    if doc.get("detect_profile"):
        return doc["detect_profile"]
    if doc.get("platform") == "ClawHub":
        return "skillguard_clawhub"
    if doc.get("platform") == "SkillHub":
        return "skillguard_skillhub"
    if doc.get("platform") == "skills.sh":
        return "skillguard_skillssh"
    return "skillguard_skillsmp_inc"


class DetectionPipeline:

    def __init__(self, workers: int = None):
        self.workers = workers or SkillMonitorConfig.DETECTION_WORKERS
        self.db = get_db_manager()
        self.detection_tools = DetectionTools()
        self.running = False
        self._threads = []
        self._lock = threading.Lock()
        self._done = 0
        self._malicious = 0
        self._failed = 0
        self._given_up = 0
        self._reused = 0
        self._window_start = time.time()

    # ─────────────────────────── lifecycle ───────────────────────────

    def start(self):
        self.running = True
        self.requeue_stale(on_startup=True)
        for i in range(self.workers):
            t = threading.Thread(target=self._worker, daemon=True, name=f"detect-{i}")
            t.start()
            self._threads.append(t)
        threading.Thread(target=self._housekeeping, daemon=True, name="detect-housekeeping").start()
        logger.info(f"Detection pipeline started: {self.workers} workers")

    def stop(self):
        self.running = False

    def requeue_stale(self, on_startup: bool = False):
        """Put rows stuck in ``running`` back to pending.

        On startup every ``running`` row is orphaned (this process is the only
        detector), including rows from the old collector-embedded consumers that
        carry no claim timestamp. Later, only claims older than STALE_CLAIM_MIN.
        """
        query = {"detection_status": "running"}
        if not on_startup:
            cutoff = (datetime.utcnow() - timedelta(minutes=STALE_CLAIM_MIN)).isoformat()
            query["detection_claimed_at"] = {"$lt": cutoff}
        res = self.db.threats.update_many(query, {"$set": {"detection_status": "pending"}})
        if res.modified_count:
            logger.info(f"Re-queued {res.modified_count} stale running detections")

    # ─────────────────────────── workers ───────────────────────────

    def _claim(self):
        return self.db.threats.find_one_and_update(
            _PENDING,
            {"$set": {
                "detection_status": "running",
                "detection_claimed_at": datetime.utcnow().isoformat(),
            }},
            sort=[("_id", DESCENDING)],
            projection={"_id": 0, "sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1,
                        "local_path": 1, "platform": 1, "detect_profile": 1,
                        "content_hash": 1, "detection_attempts": 1, "detection_flag": 1},
            return_document=ReturnDocument.AFTER,
        )

    def _worker(self):
        while self.running:
            if not self.run_once():
                time.sleep(IDLE_SLEEP_SEC)

    def run_once(self) -> bool:
        """Claim one waiting skill and detect it. False = nothing was waiting.

        Never raises: an exception here would end the worker thread."""
        try:
            doc = self._claim()
        except Exception as e:
            logger.error(f"Claim failed: {e}")
            time.sleep(API_DOWN_SLEEP_SEC)
            return True

        if not doc:
            return False

        try:
            self._detect(doc)
        except Exception as e:
            try:
                self._after_failure(doc, e)
            except Exception as e2:
                # The row stays `running`; requeue_stale puts it back after STALE_CLAIM_MIN.
                logger.error(f"Could not record the failure of {doc.get('id')}: {e2}")
            # Also after a failure that is the skill's own: if the cause turns out to
            # be on our side, this is what keeps rows from being given up in bulk.
            time.sleep(API_DOWN_SLEEP_SEC)
        return True

    def _after_failure(self, doc: dict, error: Exception):
        """Leave nothing in `running`: back to pending, or given up."""
        with self._lock:
            self._failed += 1
        if isinstance(error, (SkillGuardUnavailable, ConnectionFailure)):
            logger.error(f"Detection failed {doc.get('id')}: {error}")
            self.db.update_threat(doc["sg_id"], {"detection_status": "pending"})
            return

        attempts = int(doc.get("detection_attempts") or 0) + 1
        reason = f"{type(error).__name__}: {error}"[:500]
        fields = {"detection_status": "pending", "detection_attempts": attempts,
                  "detection_error": reason}
        if attempts >= MAX_DETECTION_ATTEMPTS:
            fields["detection_status"] = "failed"
            if doc.get("detection_flag") is None:
                fields["detection_flag"] = "error"
            with self._lock:
                self._given_up += 1
            logger.error(f"Detection given up {doc.get('id')} after {attempts} attempts: {reason}")
        else:
            logger.error(f"Detection failed {doc.get('id')} "
                         f"(attempt {attempts}/{MAX_DETECTION_ATTEMPTS}): {reason}")
        self.db.update_threat(doc["sg_id"], fields)

    def _detect(self, doc: dict):
        sg_id = doc["sg_id"]
        skill_id = doc["id"]
        profile = profile_for(doc)

        if not os.path.isdir(doc.get("local_path") or ""):
            raise FileNotFoundError(f"downloaded files are missing: {doc.get('local_path')!r}")

        content = None
        try:
            content = archive.ingest(self.db, doc)
        except Exception as e:
            # The archive is an optimisation; it must never keep a skill from being scanned.
            logger.warning(f"Archive step failed for {skill_id}: {e}")
        if content and self._reuse_verdict(doc, content, profile):
            return

        result = self.detection_tools.detect(
            doc["local_path"], skill_id, tool_profile=profile)

        if result["total_tool_count"] == 0:
            # SkillGuard unreachable / no tool ran: not a verdict, retry later.
            raise SkillGuardUnavailable("SkillGuard returned no tool results")

        # Details first: a verdict is never shown without the report behind it.
        for tool_name, detail in result["details"].items():
            self.db.insert_detail(
                sg_id=sg_id,
                skill_id=skill_id,
                updated_at_version=doc.get("updated_at_version"),
                tool_name=tool_name,
                result=detail["flag"],
                report=storable(detail["report"]),
                execution_time=detail["execution_time"],
            )
        self.db.update_threat(sg_id, {
            "detection_status": "completed",
            "detection_flag": result["detection_flag"],
            "detection_results": result["detection_results"],
            "malicious_tool_count": result["malicious_tool_count"],
            "benign_tool_count": result["benign_tool_count"],
            "timeout_tool_count": result["timeout_tool_count"],
            "error_tool_count": result["error_tool_count"],
            "total_tool_count": result["total_tool_count"],
            "risk_score": result["risk_score"],
            "execution_times": result["execution_times"],
            "detected_at": datetime.utcnow().isoformat(),
            "detection_error": None,
        })

        if content and result["detection_flag"] in ("malicious", "benign"):
            # timeout / error is not a verdict and is never handed to another row
            try:
                archive.save_verdict(self.db, content["_id"], sg_id,
                                     list(result["detection_results"]), result["detection_flag"])
            except Exception as e:
                logger.warning(f"Could not record verdict for content of {skill_id}: {e}")

        with self._lock:
            self._done += 1
            if result["detection_flag"] == "malicious":
                self._malicious += 1
        logger.info(f"Detected {skill_id}: flag={result['detection_flag']}")

    def _reuse_verdict(self, doc: dict, content: dict, profile: str) -> bool:
        """Copy the verdict of an identical, already-judged skill. False = scan it."""
        verdict = archive.reusable_verdict(content, doc["sg_id"], profile)
        if not verdict:
            return False
        src = self.db.get_threat(verdict["sg_id"])
        if (not src or src.get("detection_status") != "completed"
                or src.get("detection_flag") != verdict["flag"]
                or sorted(src.get("detection_results") or {}) != verdict["tools"]):
            return False
        details = {}
        for d in self.db.get_details_by_sg_id(verdict["sg_id"]):   # oldest first: last one wins
            details[d["tool_name"]] = d
        if sorted(details) != verdict["tools"]:
            return False

        sg_id = doc["sg_id"]
        for tool_name, d in details.items():
            self.db.insert_detail(
                sg_id=sg_id,
                skill_id=doc["id"],
                updated_at_version=doc.get("updated_at_version"),
                tool_name=tool_name,
                result=d["result"],
                report=d["report"],
                execution_time=0.0,
            )
        self.db.update_threat(sg_id, {
            "detection_status": "completed",
            "detection_flag": src["detection_flag"],
            "detection_results": src["detection_results"],
            "malicious_tool_count": src.get("malicious_tool_count", 0),
            "benign_tool_count": src.get("benign_tool_count", 0),
            "timeout_tool_count": 0,
            "error_tool_count": 0,
            "total_tool_count": src.get("total_tool_count", len(details)),
            "risk_score": src.get("risk_score", 0),
            "execution_times": {t: 0.0 for t in details},
            "detected_at": datetime.utcnow().isoformat(),
            "verdict_reused_from": verdict["sg_id"],
            "detection_error": None,
        })
        with self._lock:
            self._done += 1
            self._reused += 1
            if src["detection_flag"] == "malicious":
                self._malicious += 1
        logger.info(f"Reused verdict for {doc['id']}: flag={src['detection_flag']} "
                    f"(same content as {verdict['sg_id']})")
        return True

    # ─────────────────────────── reporting ───────────────────────────

    def _housekeeping(self):
        while self.running:
            time.sleep(600)
            try:
                self.housekeep_once()
            except Exception as e:
                logger.error(f"Detection housekeeping error: {e}")

    def housekeep_once(self):
        self.requeue_stale()
        interrupted = self.db.fail_stale_downloads(STALE_DOWNLOAD_MIN)
        if interrupted:
            logger.info(f"Marked {interrupted} downloads with no result for "
                        f"{STALE_DOWNLOAD_MIN} min as failed (interrupted)")
        backlog = self.db.threats.count_documents(_PENDING)
        with self._lock:
            elapsed_h = (time.time() - self._window_start) / 3600
            logger.info(
                f"Detection report: {self._done} done "
                f"({self._done / elapsed_h:.0f}/h), {self._malicious} malicious, "
                f"{self._reused} reused, {self._failed} failed, "
                f"{self._given_up} given up, backlog {backlog}"
            )
            self._done = self._malicious = self._failed = self._reused = self._given_up = 0
            self._window_start = time.time()
