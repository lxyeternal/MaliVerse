"""worker_pool.KillablePool — a scan that never returns must cost one timeout, not a worker.

    cd SkillGuard && python -m unittest tests.test_worker_pool -v

Background (2026-12-10): cisco_skill_scanner spins forever on some skills. The old
ProcessPoolExecutor could not stop a running task, so every such skill kept its
worker for good; with 9 of 10 gone, every other request waited out the timeout
in the queue and was stored as a "timeout" verdict.
"""
import asyncio
import os
import subprocess
import tempfile
import time
import unittest

from worker_pool import KillablePool, MemoryLimitExceeded, PoolBusy, ScanTimeout, WorkerDied


def task(kind, arg=None):
    """Runs inside a pool worker."""
    if kind == "echo":
        return arg
    if kind == "pid":
        return os.getpid()
    if kind == "spin":                      # what the scanner does: busy, never returns
        while True:
            pass
    if kind == "spin_with_child":           # a tool that started a subprocess, then hung
        child = subprocess.Popen(["sleep", "300"])
        with open(arg, "w") as f:
            f.write(str(child.pid))
        while True:
            pass
    if kind == "balloon":                   # the other way a scan runs away: memory
        hoard = []
        while True:
            hoard.append(bytearray(b"\1") * (20 << 20))
            time.sleep(0.1)
    if kind == "crash":
        os._exit(7)
    if kind == "raise":
        raise ValueError("boom")
    raise AssertionError(kind)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie still answers signal 0
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def gone(pid: int, within: float = 5.0) -> bool:
    end = time.time() + within
    while time.time() < end:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


class KillablePoolTest(unittest.IsolatedAsyncioTestCase):

    def make(self, size=1, max_tasks=50, max_rss_mb=0):
        pool = KillablePool(task, size=size, max_tasks_per_child=max_tasks, max_rss_mb=max_rss_mb)
        self.addCleanup(pool.shutdown)
        return pool

    async def test_returns_the_task_result(self):
        pool = self.make()
        self.assertEqual(await pool.run(("echo", {"a": 1}), timeout=30), {"a": 1})

    async def test_hung_task_is_killed_and_its_slot_serves_again(self):
        pool = self.make(size=1)
        first = await pool.run(("pid",), timeout=30)

        with self.assertRaises(ScanTimeout):
            await pool.run(("spin",), timeout=1)

        self.assertTrue(gone(first), "the spinning worker is still running")
        second = await pool.run(("pid",), timeout=30)
        self.assertNotEqual(first, second)

    async def test_hung_task_does_not_fail_the_others(self):
        pool = self.make(size=2)
        results = await asyncio.gather(
            pool.run(("spin",), timeout=2),
            *[pool.run(("echo", i), timeout=30) for i in range(6)],
            return_exceptions=True,
        )
        self.assertIsInstance(results[0], ScanTimeout)
        self.assertEqual(results[1:], list(range(6)))

    async def test_subprocesses_of_a_killed_worker_die_with_it(self):
        pool = self.make()
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = os.path.join(tmp, "child.pid")
            with self.assertRaises(ScanTimeout):
                await pool.run(("spin_with_child", pidfile), timeout=3)
            with open(pidfile) as f:
                child = int(f.read())
        self.assertTrue(gone(child), "the tool's subprocess outlived its worker")

    async def test_task_that_outgrows_the_memory_limit_is_killed_long_before_the_timeout(self):
        pool = self.make(max_rss_mb=300)
        before = await pool.run(("pid",), timeout=30)
        started = time.time()

        with self.assertRaises(MemoryLimitExceeded):
            await pool.run(("balloon",), timeout=120)

        self.assertLess(time.time() - started, 30)
        self.assertTrue(gone(before), "the ballooning worker is still running")
        self.assertEqual(await pool.run(("echo", "ok"), timeout=30), "ok")
        self.assertEqual(pool.stats()["killed"], 1)

    async def test_time_spent_waiting_for_a_worker_is_not_a_timeout(self):
        pool = self.make(size=1)
        hung = asyncio.create_task(pool.run(("spin",), timeout=3))
        await asyncio.sleep(0.5)

        # 1 s limit, ~2.5 s in the queue behind the hung scan: still a real result.
        self.assertEqual(await pool.run(("echo", "ok"), timeout=1, queue_timeout=30), "ok")
        with self.assertRaises(ScanTimeout):
            await hung

    async def test_no_free_worker_in_time_is_busy_not_timeout(self):
        pool = self.make(size=1)
        hung = asyncio.create_task(pool.run(("spin",), timeout=3))
        await asyncio.sleep(0.5)

        with self.assertRaises(PoolBusy):
            await pool.run(("echo", "x"), timeout=30, queue_timeout=0.5)
        with self.assertRaises(ScanTimeout):
            await hung
        self.assertEqual(await pool.run(("echo", "after"), timeout=30), "after")

    async def test_crashed_worker_is_reported_and_replaced(self):
        pool = self.make()
        with self.assertRaises(WorkerDied):
            await pool.run(("crash",), timeout=30)
        self.assertEqual(await pool.run(("echo", 1), timeout=30), 1)

    async def test_exception_in_the_task_reaches_the_caller_and_keeps_the_worker(self):
        pool = self.make()
        before = await pool.run(("pid",), timeout=30)
        with self.assertRaises(ValueError):
            await pool.run(("raise",), timeout=30)
        self.assertEqual(await pool.run(("pid",), timeout=30), before)

    async def test_worker_is_recycled_after_max_tasks(self):
        pool = self.make(max_tasks=2)
        pids = [await pool.run(("pid",), timeout=30) for _ in range(3)]
        self.assertEqual(pids[0], pids[1])
        self.assertNotEqual(pids[1], pids[2])
        self.assertTrue(gone(pids[0]))

    async def test_cancelled_caller_does_not_leak_the_worker(self):
        pool = self.make(size=1)
        caller = asyncio.create_task(pool.run(("spin",), timeout=2))
        await asyncio.sleep(0.5)
        caller.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await caller
        # the scan is still bounded by its own timeout and the slot comes back
        self.assertEqual(await pool.run(("echo", "ok"), timeout=30, queue_timeout=30), "ok")

    async def test_shutdown_stops_every_worker(self):
        pool = KillablePool(task, size=2, max_tasks_per_child=50)
        pids = await asyncio.gather(pool.run(("pid",), timeout=30), pool.run(("pid",), timeout=30))
        pool.shutdown()
        for pid in pids:
            self.assertTrue(gone(pid))


if __name__ == "__main__":
    unittest.main()
