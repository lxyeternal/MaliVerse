"""/detect when a scanner never returns.

    cd SkillGuard && python -m unittest tests.test_detect_api -v
"""
import asyncio
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException

import api_server
import runtime_config
from configs.config import SkillGuardConfig
from tests import fake_tools

TOOL = "cisco_skill_scanner"


class DetectApiTest(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.skill_dir = tmp.name
        for target, name, value in [
            (api_server, "run_tool_in_process", fake_tools.run),
            (runtime_config, "get_section", lambda key, default=None: default),   # no DB here
            (SkillGuardConfig, "MAX_WORKERS", 1),
            (SkillGuardConfig, "DETECTION_TIMEOUT", 2),
            (SkillGuardConfig, "DETECTION_QUEUE_TIMEOUT", 30),
            (SkillGuardConfig, "WORKER_MAX_RSS_MB", 300),
        ]:
            p = patch.object(target, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(api_server._shutdown_executor)

    def detect(self, skill_id):
        return api_server.detect_skill(api_server.DetectionRequest(
            skill_path=self.skill_dir, skill_id=skill_id, detect_tools=[TOOL]))

    async def test_after_a_scan_that_never_returns_the_next_skill_is_still_scanned(self):
        hung = await self.detect("spin")
        self.assertEqual(hung.results[TOOL].flag, 2)

        nxt = await self.detect("fine")
        self.assertEqual(nxt.results[TOOL].flag, 0)
        self.assertEqual((await api_server.health_check())["pool"]["killed"], 1)

    async def test_skill_queued_behind_a_hung_scan_gets_its_own_verdict(self):
        hung, queued = await asyncio.gather(self.detect("spin"), self.detect("fine"))
        self.assertEqual(hung.results[TOOL].flag, 2)
        self.assertEqual(queued.results[TOOL].flag, 0)

    async def test_scan_that_eats_memory_is_an_error_and_the_next_skill_is_still_scanned(self):
        SkillGuardConfig.DETECTION_TIMEOUT = 120
        eaten = await self.detect("balloon")
        self.assertEqual(eaten.results[TOOL].flag, 3)
        self.assertIn("memory", eaten.results[TOOL].report)

        self.assertEqual((await self.detect("fine")).results[TOOL].flag, 0)

    async def test_no_free_worker_is_answered_503_not_with_a_verdict(self):
        SkillGuardConfig.DETECTION_TIMEOUT = 3
        SkillGuardConfig.DETECTION_QUEUE_TIMEOUT = 0.5
        hung = asyncio.create_task(self.detect("spin"))
        await asyncio.sleep(0.3)

        with self.assertRaises(HTTPException) as caught:
            await self.detect("fine")
        self.assertEqual(caught.exception.status_code, 503)
        self.assertEqual((await hung).results[TOOL].flag, 2)


if __name__ == "__main__":
    unittest.main()
