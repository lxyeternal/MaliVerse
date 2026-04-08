"""ClawHub collector - git clone/pull openclaw/skills repo, detect changes, process new skills"""

import json
import os
import queue
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Tuple
from pathlib import Path
from loguru import logger

from configs.config import SkillMonitorConfig
from database import get_db_manager, SkillGuardTaskLogger
from detection_tools import DetectionTools

_SENTINEL = object()

CLAWHUB_REPO_URL = "https://github.com/openclaw/skills.git"


class ClawHubCollector:

    def __init__(self, task_logger: SkillGuardTaskLogger = None):
        self.packages_dir = SkillMonitorConfig.PACKAGES_DIR
        # Local clone lives next to packages
        self.repo_dir = self.packages_dir.parent / "clawhub_repo"

        self.task_logger = task_logger
        self.current_task_id = None
        self.detection_tools = DetectionTools()

    # ─────────────────── Git operations ───────────────────

    def _git_run(self, *args, cwd=None) -> str:
        """Run a git command, return stdout."""
        cmd = ["git"] + list(args)
        result = subprocess.run(
            cmd,
            cwd=cwd or str(self.repo_dir),
            capture_output=True,
            text=True,
            timeout=1800,
        )
        if result.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def _ensure_repo(self) -> bool:
        """
        Clone repo if not exists, pull if exists.
        Returns True if this is the first clone (need full scan).
        """
        if not (self.repo_dir / ".git").exists():
            logger.info(f"Cloning ClawHub repo to {self.repo_dir} ...")
            self.repo_dir.mkdir(parents=True, exist_ok=True)
            self._git_run("clone", "--depth=1", CLAWHUB_REPO_URL, str(self.repo_dir), cwd="/tmp")
            logger.info("ClawHub repo cloned")
            return True
        return False

    def _pull_and_diff(self) -> List[str]:
        """
        Pull latest changes and return list of changed paths (A/M only).
        Paths are relative to repo root, e.g. 'skills/owner/slug/SKILL.md'
        """
        # Record current HEAD
        old_head = self._git_run("rev-parse", "HEAD")

        # Fetch + reset to match remote (shallow repo)
        self._git_run("fetch", "origin", "main")
        self._git_run("reset", "--hard", "origin/main")

        new_head = self._git_run("rev-parse", "HEAD")

        if old_head == new_head:
            logger.info("ClawHub repo: no new commits")
            return []

        # Get changed files between old and new HEAD
        diff_output = self._git_run("diff", "--name-status", old_head, new_head)
        changed = []
        for line in diff_output.splitlines():
            if not line:
                continue
            parts = line.split("\t", 1)
            if len(parts) != 2:
                continue
            status, path = parts
            # Only care about Added/Modified files under skills/
            if status in ("A", "M") and path.startswith("skills/"):
                changed.append(path)

        logger.info(f"ClawHub repo: {len(changed)} files changed ({old_head[:8]}..{new_head[:8]})")
        return changed

    def _full_scan_skills(self) -> List[Tuple[str, str]]:
        """
        First-time clone: scan all skills/{owner}/{slug}/ directories.
        Returns list of (owner, slug) tuples.
        """
        skills_dir = self.repo_dir / "skills"
        if not skills_dir.exists():
            return []

        pairs = []
        for owner_dir in skills_dir.iterdir():
            if not owner_dir.is_dir():
                continue
            for slug_dir in owner_dir.iterdir():
                if not slug_dir.is_dir():
                    continue
                pairs.append((owner_dir.name, slug_dir.name))

        logger.info(f"ClawHub full scan: {len(pairs)} skills found")
        return pairs

    def _changed_paths_to_skills(self, changed_paths: List[str]) -> List[Tuple[str, str]]:
        """
        Extract unique (owner, slug) pairs from changed file paths.
        Path format: skills/{owner}/{slug}/...
        """
        seen = set()
        for path in changed_paths:
            parts = path.split("/")
            if len(parts) >= 3 and parts[0] == "skills":
                pair = (parts[1], parts[2])
                seen.add(pair)
        return list(seen)

    # ─────────────────── Build skill dicts ───────────────────

    def _build_skill_data(self, owner: str, slug: str) -> Dict:
        """
        Build a normalized skill dict from the local repo files.
        Reads _meta.json for version info and metadata.
        """
        skill_dir = self.repo_dir / "skills" / owner / slug
        meta_path = skill_dir / "_meta.json"

        display_name = slug
        version = "1.0.0"
        version_ts = int(datetime.utcnow().timestamp() * 1000)
        version_history = []

        if meta_path.exists():
            try:
                with open(meta_path, "r") as f:
                    meta = json.load(f)
                display_name = meta.get("displayName", slug)
                latest = meta.get("latest", {})
                if latest.get("version"):
                    version = latest["version"]
                if latest.get("publishedAt"):
                    version_ts = int(latest["publishedAt"])
                version_history = meta.get("history", [])
            except (json.JSONDecodeError, KeyError):
                pass

        skill_id = f"clawhub-{owner}-{slug}"

        return {
            "id": skill_id,
            "updatedAt": version_ts,
            "version": version,
            "version_history": version_history,
            "name": slug,
            "author": owner,
            "authorAvatar": "",
            "description": display_name,
            "githubUrl": f"https://github.com/openclaw/skills/tree/main/skills/{owner}/{slug}",
            "path": "SKILL.md",
            "branch": "main",
            "stars": 0,
            "forks": 0,
            "platform": "ClawHub",
            "category": "",
            "_local_src": str(skill_dir),
        }

    # ─────────────────── Fetch new skills ───────────────────

    def fetch_recent(self) -> List[Dict]:
        """
        Clone or pull ClawHub repo, find new/updated skills,
        filter against DB, return list of skill dicts.
        """
        db = get_db_manager()
        is_first_clone = self._ensure_repo()

        if is_first_clone:
            skill_pairs = self._full_scan_skills()
        else:
            changed_paths = self._pull_and_diff()
            if not changed_paths:
                return []
            skill_pairs = self._changed_paths_to_skills(changed_paths)

        logger.info(f"ClawHub: {len(skill_pairs)} skills to check")

        new_skills = []
        updated_skills = []
        for owner, slug in skill_pairs:
            skill_id = f"clawhub-{owner}-{slug}"
            skill_data = self._build_skill_data(owner, slug)
            current_version = skill_data["version"]

            # Check if skill exists in DB
            existing = db.threats.find_one(
                {"id": skill_id},
                {"_id": 1, "updated_at_version": 1}
            )

            if not existing:
                # Also check legacy ID format
                legacy_id = f"openclaw-skills-skills-{owner}-{slug}-skill-md"
                existing = db.threats.find_one(
                    {"id": legacy_id},
                    {"_id": 1, "updated_at_version": 1}
                )

            if not existing:
                # Also check by githubUrl
                github_url = f"https://github.com/openclaw/skills/tree/main/skills/{owner}/{slug}"
                existing = db.threats.find_one(
                    {"github_url": github_url},
                    {"_id": 1, "updated_at_version": 1}
                )

            if not existing:
                new_skills.append(skill_data)
            else:
                # Skill exists — check if version changed
                db_version = str(existing.get("updated_at_version", ""))
                if db_version != current_version and db_version != str(skill_data["updatedAt"]):
                    updated_skills.append(skill_data)

        all_skills = new_skills + updated_skills
        logger.info(
            f"ClawHub: {len(new_skills)} new, {len(updated_skills)} updated, "
            f"{len(all_skills)} total to process"
        )
        return all_skills

    # ─────────────────── Pipeline: Copy → Detect ───────────────────

    def parse_data(self, skills: List[Dict], task_id: str = None):
        """
        Pipeline: copy files from local repo → detect via SkillGuard API.
        No network download needed — files are already local from git clone.
        """
        if not skills:
            logger.info("ClawHub: no skills to process")
            return

        self.current_task_id = task_id
        db = get_db_manager()
        download_workers = SkillMonitorConfig.DOWNLOAD_WORKERS

        if self.task_logger and self.current_task_id:
            self.task_logger.update_total_skills(self.current_task_id, len(skills))

        logger.info(f"ClawHub pipeline: {len(skills)} skills, {download_workers} workers")

        detect_queue = queue.Queue()

        consumer = threading.Thread(
            target=self._detection_consumer,
            args=(db, detect_queue),
            daemon=True,
        )
        consumer.start()

        with ThreadPoolExecutor(max_workers=download_workers) as pool:
            future_to_skill = {}
            for skill in skills:
                future = pool.submit(self._insert_and_copy, db, skill)
                future_to_skill[future] = skill

            for future in as_completed(future_to_skill):
                skill = future_to_skill[future]
                try:
                    sg_id, save_dir = future.result()
                    detect_queue.put((skill, sg_id, save_dir))
                except Exception as e:
                    skill_id = skill.get("id", "")
                    name = skill.get("name", "")
                    logger.error(f"ClawHub copy failed {name} ({skill_id}): {e}")

                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_skill_result(
                            self.current_task_id,
                            skill_id=skill_id,
                            name=name,
                            version=skill.get("updatedAt", 0),
                            status="failed",
                            error=str(e),
                        )

        detect_queue.put(_SENTINEL)
        consumer.join()
        logger.info("ClawHub pipeline complete")

    def _detection_consumer(self, db, detect_queue: queue.Queue):
        """Pull skills from queue, run detection."""
        while True:
            item = detect_queue.get()
            if item is _SENTINEL:
                break

            skill, sg_id, save_dir = item
            skill_id = skill.get("id", "")
            name = skill.get("name", "")
            version = skill.get("version", str(skill.get("updatedAt", 0)))
            detect_start = datetime.now()

            try:
                self._run_detection(db, skill, sg_id, save_dir)

                detect_end = datetime.now()
                duration = (detect_end - detect_start).total_seconds()

                record = db.get_threat(sg_id)
                detection_results = record.get("detection_results", {}) if record else {}

                if self.task_logger and self.current_task_id:
                    self.task_logger.add_skill_result(
                        self.current_task_id,
                        skill_id=skill_id,
                        name=name,
                        version=version,
                        status="success",
                        detection_results=detection_results,
                        start_time=detect_start,
                        end_time=detect_end,
                        duration=duration,
                    )

            except Exception as e:
                logger.error(f"ClawHub detection failed {name} ({skill_id}): {e}")
                import traceback
                logger.error(traceback.format_exc())

                if self.task_logger and self.current_task_id:
                    self.task_logger.add_skill_result(
                        self.current_task_id,
                        skill_id=skill_id,
                        name=name,
                        version=version,
                        status="failed",
                        error=str(e),
                    )

    # ─────────────────── Atomic operations ───────────────────

    def _insert_and_copy(self, db, skill: Dict) -> Tuple[str, str]:
        """Insert threat record + copy files from local repo clone.
        Saves to {skill_id}/v{version}/ directory."""
        skill_id = skill["id"]
        updated_at = skill["updatedAt"]
        version = skill.get("version", str(updated_at))
        version_dir = f"v{version}"
        local_src = skill.get("_local_src", "")

        sg_id, doc_id = db.insert_threat(skill)

        # Store version string instead of timestamp for new records
        db.update_threat(sg_id, {
            "updated_at_version": version,
            "version_history": skill.get("version_history", []),
        })

        save_dir = str(self.packages_dir / skill_id / version_dir)
        host_path = f"Packages/SkillMonitor/{skill_id}/{version_dir}"

        try:
            db.update_threat(sg_id, {"download_status": "downloading"})

            # Copy from local repo clone to packages dir
            save_path = Path(save_dir)
            if save_path.exists():
                shutil.rmtree(save_path)
            shutil.copytree(local_src, save_dir)

            # Count files and size
            file_count = 0
            total_size = 0
            for root, _, files in os.walk(save_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    file_count += 1
                    total_size += os.path.getsize(fpath)

            db.update_threat(sg_id, {
                "download_status": "completed",
                "local_path": save_dir,
                "host_path": host_path,
                "file_count": file_count,
                "total_size": total_size,
                "downloaded_at": datetime.utcnow().isoformat(),
            })
            logger.info(f"ClawHub copied {skill_id}: {file_count} files, {total_size} bytes")
            return sg_id, save_dir

        except Exception as e:
            logger.error(f"ClawHub copy failed {skill_id}: {e}")
            db.update_threat(sg_id, {
                "download_status": "failed",
                "download_error": str(e),
            })
            raise

    def _run_detection(self, db, skill: Dict, sg_id: str, save_dir: str):
        """Run detection via SkillGuard API."""
        skill_id = skill["id"]
        version = skill.get("version", str(skill.get("updatedAt", 0)))

        logger.info(f"ClawHub detecting {skill_id}")
        db.update_threat(sg_id, {"detection_status": "running"})

        detect_result = self.detection_tools.detect(save_dir, skill_id)

        db.update_threat(sg_id, {
            "detection_status": "completed",
            "detection_flag": detect_result["detection_flag"],
            "detection_results": detect_result["detection_results"],
            "malicious_tool_count": detect_result["malicious_tool_count"],
            "benign_tool_count": detect_result["benign_tool_count"],
            "timeout_tool_count": detect_result["timeout_tool_count"],
            "error_tool_count": detect_result["error_tool_count"],
            "total_tool_count": detect_result["total_tool_count"],
            "risk_score": detect_result["risk_score"],
            "execution_times": detect_result["execution_times"],
            "detected_at": datetime.utcnow().isoformat(),
        })

        for tool_name, tool_detail in detect_result["details"].items():
            db.insert_detail(
                sg_id=sg_id,
                skill_id=skill_id,
                updated_at_version=version,
                tool_name=tool_name,
                result=tool_detail["flag"],
                report=tool_detail["report"],
                execution_time=tool_detail["execution_time"],
            )

        logger.info(
            f"ClawHub detected {skill_id}: "
            f"flag={detect_result['detection_flag']}, "
            f"risk={detect_result['risk_score']}"
        )
