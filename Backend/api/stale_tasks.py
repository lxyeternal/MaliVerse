"""Mark pipeline tasks that can no longer be running as failed.

A task stays 'running'/'started' forever when its process dies before writing the final
status: a container or server restart (each service also clears its own leftovers at
startup), or MongoDB going down mid-cycle while the process keeps running. The pipeline
page counts those as running tasks.

Here: any task still open long after the longest normal run of its kind is marked failed.
Limits are generous multiples of the longest completed run measured on 2026-12-16
(60 days of history): PkgMonitor cycles <= 111 min, IntelliRadar <= 6.4 h, vulnerability
feed <= 28 min, skill collection <= 45 h (SkillHub sweep).
"""
from datetime import datetime, timedelta
from typing import Dict

MESSAGE = "Interrupted: no result after {hours} h (process restarted or database unavailable)"

# collection -> (open status, start-time field, end-time field, max hours)
RULES = {
    "pyguard_tasks": ("started", "metadata.start_time", "metadata.end_time", 6),
    "intelliradar_tasks": ("running", "start_time", "end_time", 24),
    "vuln_tasks": ("running", "start_time", "end_time", 6),
    "skillguard_tasks": ("running", "metadata.start_time", "metadata.end_time", 96),
}


async def fail_stale_tasks(db) -> Dict[str, int]:
    """One pass over every task collection; returns {collection: tasks marked failed}.

    Task start times are naive local times written by the services (containers run on UTC,
    like this one), so the cutoff is naive local time too."""
    now = datetime.now()
    done = {}
    for col, (status, start_f, end_f, hours) in RULES.items():
        msg = MESSAGE.format(hours=hours)
        res = await db[col].update_many(
            {"status": status, start_f: {"$lt": now - timedelta(hours=hours)}},
            {"$set": {"status": "failed", end_f: now, "message": msg,
                      **({"error": msg} if col in ("intelliradar_tasks", "vuln_tasks") else {})}})
        if res.modified_count:
            done[col] = res.modified_count
    return done
