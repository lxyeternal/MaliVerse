"""
Log management for the admin console.

The host `./Logs` tree (per-service log dirs) is bind-mounted into the backend at
HOST_LOGS_DIR. This module lets admins see per-service log usage and clear it, and
provides a retention cleanup (delete files older than N days) for the scheduled task.

Safe-clear semantics: clearing a service keeps that service's CURRENTLY-ACTIVE log
(newest *.log) so live logging isn't disrupted, and removes everything else
(rotated logs, archives, and per-scan report files which are also stored in Mongo).
"""

import os
import time
from pathlib import Path
from typing import Dict, List

# Where the host ./Logs tree is mounted inside the backend container.
LOGS_ROOT = Path(os.getenv("HOST_LOGS_DIR", "/app/backend/host_logs"))


_WALK_BUDGET_SEC = 4.0  # never let a single service's walk hang the API


def _dir_stats(d: Path):
    total = 0
    count = 0
    newest = 0.0
    partial = False
    deadline = time.time() + _WALK_BUDGET_SEC
    for root, _dirs, files in os.walk(d):
        for i, f in enumerate(files):
            try:
                st = os.stat(os.path.join(root, f))
                total += st.st_size
                count += 1
                if st.st_mtime > newest:
                    newest = st.st_mtime
            except OSError:
                pass
            # Check the budget WITHIN the file loop (every 2048 files) — a single
            # flat dir with 100k+ files (SkillGuard reports/) would otherwise block
            # for tens of seconds and starve the whole backend event loop.
            if (i & 0x7FF) == 0 and time.time() > deadline:
                partial = True
                break
        if partial or time.time() > deadline:
            partial = True
            break
    return total, count, newest, partial


def list_services() -> List[Dict]:
    """Per-service log dir stats (size, file count, newest mtime)."""
    out: List[Dict] = []
    if not LOGS_ROOT.exists():
        return out
    for d in sorted(LOGS_ROOT.iterdir()):
        if not d.is_dir():
            continue
        size, count, newest, partial = _dir_stats(d)
        out.append({
            "service": d.name,
            "size_bytes": size,
            "file_count": count,
            "newest_mtime": newest or None,
            "partial": partial,  # true if the dir is too large to fully walk in time
        })
    return out


def clear_service(service: str, keep_active: bool = True) -> Dict:
    """Delete a service's log files (keeping its active newest *.log by default).
    Empty directories (e.g. emptied reports/ subdirs) are pruned too."""
    # Guard against path traversal — service must be a direct child dir name.
    d = (LOGS_ROOT / service).resolve()
    if LOGS_ROOT.resolve() not in d.parents or not d.is_dir():
        return {"service": service, "deleted_files": 0, "freed_bytes": 0, "error": "not found"}

    active = None
    if keep_active:
        logs = list(d.rglob("*.log"))
        if logs:
            active = max(logs, key=lambda p: p.stat().st_mtime if p.exists() else 0)

    deleted = 0
    freed = 0
    for root, dirs, files in os.walk(d, topdown=False):
        for f in files:
            p = Path(root) / f
            if active is not None and p == active:
                continue
            try:
                sz = p.stat().st_size
                p.unlink()
                deleted += 1
                freed += sz
            except OSError:
                pass
        # prune now-empty subdirs (but never the service root)
        for sub in dirs:
            sp = Path(root) / sub
            try:
                sp.rmdir()
            except OSError:
                pass
    return {"service": service, "deleted_files": deleted, "freed_bytes": freed}


def cleanup_old(days: int) -> Dict:
    """Delete log files older than `days` across all services (retention)."""
    if not LOGS_ROOT.exists() or days <= 0:
        return {"deleted_files": 0, "freed_bytes": 0, "days": days}
    cutoff = time.time() - days * 86400
    deleted = 0
    freed = 0
    for d in LOGS_ROOT.iterdir():
        if not d.is_dir():
            continue
        for root, _dirs, files in os.walk(d):
            for f in files:
                p = Path(root) / f
                try:
                    st = p.stat()
                    if st.st_mtime < cutoff:
                        freed += st.st_size
                        p.unlink()
                        deleted += 1
                except OSError:
                    pass
    return {"deleted_files": deleted, "freed_bytes": freed, "days": days}
