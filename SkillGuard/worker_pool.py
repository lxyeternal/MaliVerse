"""Process pool whose workers can be stopped.

concurrent.futures.ProcessPoolExecutor cannot stop a task once it runs: a scan
that never returns keeps its worker for good, the pool shrinks by one each time,
and the requests queued behind it wait out *their* timeout without ever having
been looked at. Here every worker has its own pipe, so a scan that passes its
limit is killed together with whatever it started, and the slot gets a fresh
process on its next task. The same goes for a scan whose memory runs away: left
alone it takes the host down with it (the kernel picks the largest process,
which is the database).

Two different clocks, on purpose:
    timeout        how long the task may RUN on a worker  -> ScanTimeout
    queue_timeout  how long it may wait for a free worker -> PoolBusy
Only the first says anything about the input.
"""

import asyncio
import multiprocessing
import os
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional

from loguru import logger

_RETIRE_GRACE_SEC = 5
_WATCH_INTERVAL_SEC = 1.0
_PAGE_MB = os.sysconf("SC_PAGE_SIZE") / (1 << 20)


class ScanTimeout(Exception):
    """The task ran longer than its limit; its worker was killed."""


class MemoryLimitExceeded(Exception):
    """The worker grew past its memory limit while running the task; it was killed."""


class WorkerDied(Exception):
    """The worker process went away while running the task."""


class PoolBusy(Exception):
    """No worker became free in time; the task never started."""


def _worker_main(conn, fn):
    # Own session: the tools start subprocesses (semgrep, CLIs) and a kill has to
    # reach those too.
    try:
        os.setsid()
    except OSError:
        pass
    while True:
        try:
            task = conn.recv()
        except (EOFError, OSError):
            break                      # parent is gone
        if task is None:
            break                      # retired
        try:
            reply = ("ok", fn(*task))
        except Exception as e:
            reply = ("err", e)
        try:
            conn.send(reply)
        except Exception as e:         # result or exception that cannot be pickled
            conn.send(("err", RuntimeError(f"{type(e).__name__}: {e}")))
    # Returning lets multiprocessing run the finalizers the tools registered.


class _Worker:
    def __init__(self, ctx, fn):
        self.conn, child_conn = ctx.Pipe()
        self.proc = ctx.Process(target=_worker_main, args=(child_conn, fn), name="scan-worker")
        self.proc.start()
        child_conn.close()
        self.tasks = 0


    def rss_mb(self) -> float:
        try:
            with open(f"/proc/{self.proc.pid}/statm") as f:
                return int(f.read().split()[1]) * _PAGE_MB
        except (OSError, ValueError, IndexError):
            return 0.0


class _Slot:
    worker: Optional[_Worker] = None


class KillablePool:
    def __init__(self, fn: Callable, size: int, max_tasks_per_child: int = 0, max_rss_mb: int = 0):
        self._fn = fn
        self._size = size
        self._max_tasks = max_tasks_per_child
        self._max_rss_mb = max_rss_mb      # 0 = no memory limit
        # 'spawn': a worker must not inherit the server's sockets and pipes.
        self._ctx = multiprocessing.get_context("spawn")
        self._threads = ThreadPoolExecutor(max_workers=size, thread_name_prefix="scan-wait")
        self._slots = [_Slot() for _ in range(size)]
        # LIFO: under light load the same few warm workers are reused.
        self._idle: asyncio.LifoQueue = asyncio.LifoQueue()
        for slot in self._slots:
            self._idle.put_nowait(slot)
        self._lock = threading.Lock()
        self._closed = False
        self._killed = 0

    async def run(self, args: tuple, timeout: float, queue_timeout: Optional[float] = None):
        """Run ``fn(*args)`` on a worker and return its result."""
        try:
            slot = await asyncio.wait_for(self._idle.get(), queue_timeout)
        except asyncio.TimeoutError:
            raise PoolBusy(f"no free worker within {queue_timeout}s") from None

        def release(done):
            done.cancelled() or done.exception()   # mark retrieved for abandoned callers
            self._idle.put_nowait(slot)

        try:
            running = asyncio.get_running_loop().run_in_executor(
                self._threads, self._call, slot, args, timeout)
        except BaseException:
            self._idle.put_nowait(slot)
            raise
        running.add_done_callback(release)
        # Shielded: a caller that goes away must not hand the slot to the next
        # task while the worker is still busy with this one.
        return await asyncio.shield(running)

    def stats(self) -> dict:
        return {
            "size": self._size,
            "busy": self._size - self._idle.qsize(),
            "workers": sum(1 for s in self._slots if s.worker is not None),
            "killed": self._killed,
        }

    def shutdown(self):
        with self._lock:
            self._closed = True
            workers = [s.worker for s in self._slots if s.worker is not None]
            for slot in self._slots:
                slot.worker = None
        for worker in workers:
            self._kill(worker)
        self._threads.shutdown(wait=False, cancel_futures=True)

    # ── runs in a waiter thread; a slot is only ever used by one at a time ──

    def _call(self, slot: _Slot, args: tuple, timeout: float):
        worker = slot.worker
        if worker is None or not worker.proc.is_alive():
            if worker is not None:
                self._kill(worker)
            worker = self._start(slot)
        try:
            worker.conn.send(args)
            deadline = time.monotonic() + timeout
            while not worker.conn.poll(min(_WATCH_INTERVAL_SEC, max(0.0, deadline - time.monotonic()))):
                if time.monotonic() >= deadline:
                    self._stop(slot, worker, f"no result after {timeout}s")
                    raise ScanTimeout(f"no result after {timeout}s")
                rss = worker.rss_mb()
                if self._max_rss_mb and rss > self._max_rss_mb:
                    why = f"used {rss:.0f} MB of memory (limit {self._max_rss_mb} MB)"
                    self._stop(slot, worker, why)
                    raise MemoryLimitExceeded(f"scan {why}")
            status, value = worker.conn.recv()
        except (EOFError, OSError):
            slot.worker = None
            self._kill(worker)
            raise WorkerDied(f"worker exited with code {worker.proc.exitcode}") from None

        worker.tasks += 1
        if self._max_tasks and worker.tasks >= self._max_tasks:
            slot.worker = None
            self._retire(worker)
        if status == "err":
            raise value
        return value

    def _start(self, slot: _Slot) -> _Worker:
        with self._lock:
            if self._closed:
                raise RuntimeError("pool is shut down")
            slot.worker = _Worker(self._ctx, self._fn)
            return slot.worker

    def _stop(self, slot: _Slot, worker: _Worker, why: str):
        slot.worker = None
        self._kill(worker)
        self._killed += 1
        logger.warning(f"Killed scan worker pid={worker.proc.pid}: {why}")

    def _retire(self, worker: _Worker):
        try:
            worker.conn.send(None)
        except OSError:
            pass
        worker.proc.join(_RETIRE_GRACE_SEC)
        self._kill(worker)

    @staticmethod
    def _kill(worker: _Worker):
        try:
            os.killpg(worker.proc.pid, signal.SIGKILL)   # the worker leads its own group
        except (ProcessLookupError, PermissionError):
            pass
        if worker.proc.is_alive():
            worker.proc.kill()
        worker.proc.join(5)
        worker.conn.close()
