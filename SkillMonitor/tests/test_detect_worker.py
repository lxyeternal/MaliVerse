"""The detection worker when a skill cannot be finished.

These tests write to MongoDB. Run them in the image against a throwaway database:

    docker network create sgtest
    docker run -d --rm --name sgtest-mongo --network sgtest -m 1g mongo:7.0 --wiredTigerCacheSizeGB 0.25
    docker run --rm --network sgtest -v "$PWD/SkillMonitor":/src:ro -w /src -e PYTHONPATH=/src \
        -e MONGODB_URL=mongodb://sgtest-mongo:27017 -e MONGO_DATABASE=skillmonitor_test \
        maliverse_skillmonitor:latest python -m unittest discover -s tests -t .
    docker rm -f sgtest-mongo; docker network rm sgtest
"""
import json
import os
import shutil
import tempfile
import threading
import unittest
import uuid
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from pymongo.errors import AutoReconnect, OperationFailure

if not os.environ.get("MONGO_DATABASE", "").endswith("_test"):
    raise RuntimeError("these tests write to MongoDB: MONGO_DATABASE must name a throwaway "
                       "database ending in _test (see the docstring)")

import detect_worker
import retry_failed_downloads
from configs.config import SkillMonitorConfig
from database.mongo_client import SkillGuardDBManager

TOOL = "cisco_skill_scanner"


def verdict(flag, report="{}"):
    return 200, {"success": True, "skill_id": "x",
                 "results": {TOOL: {"flag": flag, "report": report, "execution_time": 0.2}}}


BUSY = (503, {"detail": "All scan workers are busy, retry later"})
UNUSABLE = (200, {"success": True, "skill_id": "x", "results": {TOOL: {"report": "no flag in here"}}})


class FakeSkillGuard:
    """A SkillGuard service on localhost that answers each /detect with the next
    scripted reply for that skill (the last one repeats)."""

    def __init__(self, replies):
        self.replies = {k: list(v) for k, v in replies.items()}
        self.scanned = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.answer(200, {"status": "healthy"})

            def do_POST(self):
                skill_id = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["skill_id"]
                fake.scanned.append(skill_id)
                queue = fake.replies[skill_id]
                reply = queue.pop(0) if len(queue) > 1 else queue[0]
                if callable(reply):
                    reply = reply()
                self.answer(*reply)

            def answer(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class WorkerCase(unittest.TestCase):

    def setUp(self):
        self.db = SkillGuardDBManager()
        for name in ("skillguard_threats", "skillguard_details", "skill_contents"):
            self.db.db[name].delete_many({})
        self.tmp = tempfile.mkdtemp(prefix="smtest-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        p = patch.object(detect_worker, "API_DOWN_SLEEP_SEC", 0)
        p.start()
        self.addCleanup(p.stop)

    def skill(self, skill_id, downloaded=True, files=True):
        """A collected skill waiting for detection. Later calls are newer rows."""
        sg_id = self.db.insert_threat({"id": skill_id, "updatedAt": "1.0.0", "name": skill_id,
                                       "platform": "SkillHub"})[0]
        path = os.path.join(self.tmp, skill_id)
        if files:
            os.makedirs(path)
            with open(os.path.join(path, "SKILL.md"), "w") as f:
                f.write(f"---\nname: {skill_id}\ndescription: {uuid.uuid4()}\n---\n")
        if downloaded:
            self.db.update_threat(sg_id, {"download_status": "completed", "local_path": path})
        return sg_id

    def pipeline(self, replies):
        """The real worker, client and database; only the SkillGuard service is scripted."""
        self.guard = FakeSkillGuard(replies)
        self.addCleanup(self.guard.close)
        with patch.object(SkillMonitorConfig, "SKILLGUARD_API_URL", self.guard.url), \
                patch.object(detect_worker, "get_db_manager", return_value=self.db):
            return detect_worker.DetectionPipeline(workers=1)

    def row(self, sg_id):
        return self.db.threats.find_one({"sg_id": sg_id})

    def details(self, sg_id):
        return list(self.db.details.find({"sg_id": sg_id}))


class GivingUpTest(WorkerCase):

    def test_skill_that_fails_every_time_is_given_up_after_three_attempts(self):
        older = self.skill("fine")
        poison = self.skill("poison")
        pipeline = self.pipeline({"poison": [UNUSABLE], "fine": [verdict(0)]})

        for _ in range(4):
            pipeline.run_once()

        self.assertEqual(self.guard.scanned, ["poison", "poison", "poison", "fine"])
        row = self.row(poison)
        self.assertEqual(row["detection_status"], "failed")
        self.assertEqual(row["detection_attempts"], 3)
        self.assertIn("KeyError", row["detection_error"])
        self.assertEqual(row["detection_flag"], "error")
        self.assertEqual(self.row(older)["detection_flag"], "benign")

    def test_skill_that_fails_once_is_detected_on_the_next_attempt(self):
        sg_id = self.skill("flaky")
        pipeline = self.pipeline({"flaky": [UNUSABLE, verdict(1)]})

        pipeline.run_once()
        self.assertEqual(self.row(sg_id)["detection_status"], "pending")
        pipeline.run_once()

        row = self.row(sg_id)
        self.assertEqual((row["detection_status"], row["detection_flag"]), ("completed", "malicious"))
        self.assertIsNone(row["detection_error"])

    def test_skill_whose_files_are_gone_is_given_up_without_asking_skillguard(self):
        sg_id = self.skill("vanished", files=False)
        pipeline = self.pipeline({"vanished": [verdict(0)]})

        for _ in range(4):
            pipeline.run_once()

        row = self.row(sg_id)
        self.assertEqual(row["detection_status"], "failed")
        self.assertIn("missing", row["detection_error"])
        self.assertEqual(self.guard.scanned, [])


class NotTheSkillsFaultTest(WorkerCase):

    def test_no_answer_from_skillguard_never_counts_against_the_skill(self):
        sg_id = self.skill("waiting")
        pipeline = self.pipeline({"waiting": [BUSY] * 5 + [verdict(0)]})

        for _ in range(5):
            pipeline.run_once()
        row = self.row(sg_id)
        self.assertEqual(row["detection_status"], "pending")
        self.assertFalse(row.get("detection_attempts"))

        pipeline.run_once()
        self.assertEqual(self.row(sg_id)["detection_flag"], "benign")

    def test_database_hiccup_while_storing_never_counts_against_the_skill(self):
        sg_id = self.skill("unlucky")
        pipeline = self.pipeline({"unlucky": [verdict(0)]})

        with patch.object(self.db, "insert_detail", side_effect=AutoReconnect("connection reset")):
            for _ in range(5):
                pipeline.run_once()
        row = self.row(sg_id)
        self.assertEqual(row["detection_status"], "pending")
        self.assertFalse(row.get("detection_attempts"))

        pipeline.run_once()
        self.assertEqual(self.row(sg_id)["detection_status"], "completed")

    def test_worker_survives_when_the_failure_itself_cannot_be_recorded(self):
        self.skill("poison")
        client = self.db.client

        def database_goes_away():
            client.close()
            return UNUSABLE

        pipeline = self.pipeline({"poison": [database_goes_away]})

        pipeline.run_once()          # must not raise: an exception here ends the worker thread

    def test_skillguard_being_down_never_counts_against_the_skill(self):
        sg_id = self.skill("waiting")
        pipeline = self.pipeline({"waiting": [verdict(0)]})
        self.guard.close()

        for _ in range(5):
            pipeline.run_once()

        row = self.row(sg_id)
        self.assertEqual(row["detection_status"], "pending")
        self.assertFalse(row.get("detection_attempts"))


class StoringTest(WorkerCase):

    def test_report_too_large_for_the_database_is_stored_shortened_with_its_verdict(self):
        sg_id = self.skill("huge")
        pipeline = self.pipeline({"huge": [verdict(1, report="A" * 20_000_000)]})

        pipeline.run_once()
        pipeline.run_once()

        self.assertEqual(self.guard.scanned, ["huge"])
        row = self.row(sg_id)
        self.assertEqual((row["detection_status"], row["detection_flag"]), ("completed", "malicious"))
        (detail,) = self.details(sg_id)
        self.assertEqual(detail["result"], 1)
        self.assertLess(len(detail["report"]), 2_100_000)
        self.assertTrue(detail["report"].startswith("AAAA"))
        self.assertIn("20000000", detail["report"])

    def test_ordinary_report_is_stored_as_it_is(self):
        sg_id = self.skill("normal")
        self.pipeline({"normal": [verdict(0, report='{"is_safe": true}')]}).run_once()

        self.assertEqual(self.details(sg_id)[0]["report"], '{"is_safe": true}')

    def test_no_verdict_is_shown_while_its_detail_could_not_be_stored(self):
        sg_id = self.skill("half")
        pipeline = self.pipeline({"half": [verdict(1)]})

        with patch.object(self.db, "insert_detail", side_effect=OperationFailure("no space left")):
            pipeline.run_once()

        row = self.row(sg_id)
        self.assertIsNone(row["detection_flag"])
        self.assertEqual((row["detection_status"], row["detection_attempts"]), ("pending", 1))


class StaleDownloadTest(WorkerCase):

    def downloading_since(self, skill_id, minutes_ago):
        sg_id = self.skill(skill_id, downloaded=False)
        stamp = (datetime.utcnow() - timedelta(minutes=minutes_ago)).isoformat()
        self.db.threats.update_one({"sg_id": sg_id},
                                   {"$set": {"download_status": "downloading", "updated_at": stamp}})
        return sg_id

    def test_download_with_no_result_for_hours_is_marked_failed(self):
        stuck = self.downloading_since("stuck", 300)

        self.assertEqual(self.db.fail_stale_downloads(max_age_min=120), 1)

        row = self.row(stuck)
        self.assertEqual(row["download_status"], "failed")
        self.assertTrue(row["download_error"].startswith("interrupted"))

    def test_download_still_in_progress_is_left_alone(self):
        busy = self.downloading_since("busy", 20)

        self.assertEqual(self.db.fail_stale_downloads(max_age_min=120), 0)

        self.assertEqual(self.row(busy)["download_status"], "downloading")

    def test_interrupted_downloads_are_ones_the_retry_script_picks_up(self):
        stuck = self.downloading_since("stuck", 300)
        self.db.fail_stale_downloads(max_age_min=120)

        self.assertTrue(retry_failed_downloads.RECOVERABLE.match(self.row(stuck)["download_error"]))

    def test_housekeeping_marks_them(self):
        stuck = self.downloading_since("stuck", 300)

        self.pipeline({}).housekeep_once()

        self.assertEqual(self.row(stuck)["download_status"], "failed")


if __name__ == "__main__":
    unittest.main()
