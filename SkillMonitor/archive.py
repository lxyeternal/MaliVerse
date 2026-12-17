"""Content-addressed archive for downloaded skills.

A skill reaches us as (platform, author, name, version), but the same bytes come
back many times: a new version that only bumps registry metadata, a mirror of
another registry, a re-upload under another account. Identity is therefore kept
on two levels:

  listing   one row in ``skillguard_threats`` per (platform id, version) — unchanged
  content   one document in ``skill_contents`` per content fingerprint

The fingerprint is a hash over every file's path + content, EXCLUDING the stamp a
registry adds on its own (``_meta.json`` carries the version and publish time, so
with it no two versions would ever compare equal). Only the stamp is left out: the
same file name written by the author, or any extra field in it, is content like
everything else (see ``_stamp_remainder``). Two rows with the same fingerprint are
the same skill content, whatever their name, author or platform; rows with the same
name but different fingerprints are never merged.

On top of that, identical FILES are stored once: every file is hard-linked into
``packages/.blobs/<sha256>``, and later copies of the same file become links to
it. Version directories keep their layout, so scanners and the UI see no change.
Hard links share one inode, so nothing may write into an archived file in place —
downloaders write to a temp name and rename (see crawler/utils/download.py).
"""

import errno
import hashlib
import json
import os
from datetime import datetime
from typing import Dict, List, Optional

from loguru import logger
from pymongo import ReturnDocument

from configs.config import SkillMonitorConfig
from runtime_config import get_section

# Written by the registries into every download, not part of the skill itself.
PLATFORM_FILES = {"_meta.json", "_skillhub_meta.json", ".clawhub/origin.json"}

# Fields of those files that only say which listing / release this copy is.
STAMP_KEYS = {"ownerId", "slug", "version", "publishedAt", "installedAt", "skillId"}
_STAMP_FILE_MAX = 64 * 1024
_STAMP_VALUE_MAX = 128

BLOB_DIR = SkillMonitorConfig.PACKAGES_DIR / ".blobs"

_CANON_TOOLS = ["skill_security_scan", "cisco_skill_scanner", "skillguard_scan", "clawdex"]


def _opt(name: str, default):
    """settings.skill_archive.<name> (optional section) → env → default."""
    section = get_section("skill_archive", None)
    if isinstance(section, dict) and name in section:
        return section[name]
    return default


def link_files_enabled() -> bool:
    return bool(_opt("link_files", SkillMonitorConfig.ARCHIVE_LINK_FILES))


def reuse_verdict_enabled() -> bool:
    return bool(_opt("reuse_verdict", SkillMonitorConfig.ARCHIVE_REUSE_VERDICT))


def verdict_epoch() -> int:
    """Bump to stop reusing verdicts produced before a scanner / rule change."""
    try:
        return int(_opt("verdict_epoch", SkillMonitorConfig.ARCHIVE_VERDICT_EPOCH))
    except (TypeError, ValueError):
        return SkillMonitorConfig.ARCHIVE_VERDICT_EPOCH


def free_gb() -> float:
    import shutil
    return shutil.disk_usage(str(SkillMonitorConfig.PACKAGES_DIR)).free / (1 << 30)


def disk_ok() -> bool:
    """False while the packages volume is below the free-space floor for sweeps."""
    try:
        floor = float(_opt("min_free_gb", SkillMonitorConfig.COLLECT_MIN_FREE_GB))
    except (TypeError, ValueError):
        floor = SkillMonitorConfig.COLLECT_MIN_FREE_GB
    return free_gb() >= floor


def enabled_tools(profile: str) -> List[str]:
    """Tools SkillGuard will run for this profile (mirrors its /detect resolution)."""
    prof = (get_section("detection_tools", {}) or {}).get(profile)
    if isinstance(prof, dict):
        return sorted(t for t in _CANON_TOOLS if prof.get(t, False))
    return sorted(SkillMonitorConfig.DETECT_TOOLS or [])


# ─────────────────────────── fingerprint ───────────────────────────

def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_stamp_value(value) -> bool:
    if isinstance(value, str):
        return len(value) <= _STAMP_VALUE_MAX and not any(c.isspace() for c in value)
    return value is None or isinstance(value, (int, float))


def _stamp_remainder(path: str, size: int) -> Optional[str]:
    """What a registry metadata file holds BESIDES the registry's own stamp.

    ""   → nothing but the stamp: the file does not count towards the fingerprint
    str  → canonical JSON of the other fields; hashed in place of the raw file
    None → not a small JSON object: treat it as ordinary content

    ~0.4% of ClawHub skills ship a hand-written ``_meta.json`` (description,
    scripts, …) and SkillHub's carries examples, so the file name alone decides
    nothing — and a stamp field only counts as one while its value looks like an
    identifier, so text cannot ride along under a stamp key.
    """
    if size > _STAMP_FILE_MAX:
        return None
    try:
        with open(path, "rb") as f:
            data = json.loads(f.read().decode("utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    rest = {k: v for k, v in data.items()
            if not (k in STAMP_KEYS and _is_stamp_value(v))}
    return json.dumps(rest, sort_keys=True, ensure_ascii=False) if rest else ""


def scan(skill_dir: str) -> Optional[Dict]:
    """Hash every regular file under ``skill_dir``.

    Returns {"hash", "files": [(abs_path, sha256, size)], "file_count", "total_size"}
    or None when the directory holds no skill content.
    """
    entries = []
    lines = []
    for root, dirs, files in os.walk(skill_dir):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(root, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            rel = os.path.relpath(path, skill_dir).replace(os.sep, "/")
            sha = _sha256_file(path)
            size = os.path.getsize(path)
            entries.append((path, sha, size))
            if rel in PLATFORM_FILES:
                rest = _stamp_remainder(path, size)
                if rest == "":
                    continue
                if rest is not None:
                    sha = hashlib.sha256(rest.encode("utf-8", "surrogatepass")).hexdigest()
            lines.append(f"{rel}\0{sha}")
    if not lines:
        return None
    lines.sort()
    return {
        "hash": hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest(),
        "files": entries,
        "file_count": len(lines),
        "total_size": sum(e[2] for e in entries),
    }


# ─────────────────────────── file store ───────────────────────────

def _blob_path(sha: str) -> str:
    return os.path.join(str(BLOB_DIR), sha[:2], sha[2:4], sha)


def link_files(entries) -> int:
    """Store each file once. Returns the bytes saved by linking to existing blobs.

    Never raises: a file that cannot be linked simply stays an ordinary copy.
    """
    saved = 0
    for path, sha, size in entries:
        if size == 0:
            continue
        blob = _blob_path(sha)
        try:
            try:
                os.link(path, blob)          # first copy: it becomes the blob
                continue
            except FileNotFoundError:
                os.makedirs(os.path.dirname(blob), exist_ok=True)
                try:
                    os.link(path, blob)
                    continue
                except FileExistsError:
                    pass
            except FileExistsError:
                pass

            if os.path.samefile(path, blob):
                continue
            if os.path.getsize(blob) != size:
                # A blob that no longer matches its name was written in place.
                logger.warning(f"archive: blob {sha[:12]} has the wrong size; not linking {path}")
                continue
            tmp = f"{path}.lnk~{os.getpid()}"
            try:
                os.link(blob, tmp)
                os.replace(tmp, path)
                saved += size
            except OSError as e:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                if e.errno != errno.EMLINK:   # EMLINK: inode link limit, keep the copy
                    raise
        except Exception as e:
            logger.warning(f"archive: could not link {path}: {e}")
    return saved


# ─────────────────────────── content registry ───────────────────────────

def ingest(db, doc: Dict) -> Optional[Dict]:
    """Fingerprint a downloaded skill, store its files once and register the content.

    ``doc`` is a ``skillguard_threats`` row (sg_id, id, platform, local_path).
    Returns the ``skill_contents`` document, or None when there is nothing to hash.
    """
    contents = db.db["skill_contents"]
    if doc.get("content_hash"):
        return contents.find_one({"_id": doc["content_hash"]})

    info = scan(doc["local_path"])
    if info is None:
        return None

    saved = link_files(info["files"]) if link_files_enabled() else 0
    now = datetime.utcnow().isoformat()
    content = contents.find_one_and_update(
        {"_id": info["hash"]},
        {"$setOnInsert": {
            "first_sg_id": doc["sg_id"],
            "first_id": doc.get("id"),
            "first_platform": doc.get("platform"),
            "first_seen": now,
            "file_count": info["file_count"],
            "total_size": info["total_size"],
        }, "$inc": {"rows": 1}, "$set": {"last_seen": now}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    fields = {"content_hash": info["hash"], "dedup_saved_bytes": saved}
    if content["first_sg_id"] != doc["sg_id"]:
        fields["duplicate_of"] = content["first_sg_id"]
    db.update_threat(doc["sg_id"], fields)
    return content


def save_verdict(db, content_hash: str, sg_id: str, tools: List[str], flag: str) -> None:
    """Remember which row holds the verdict for this content (clean verdicts only)."""
    db.db["skill_contents"].update_one(
        {"_id": content_hash},
        {"$set": {"verdict": {
            "sg_id": sg_id,
            "tools": sorted(tools),
            "flag": flag,
            "epoch": verdict_epoch(),
            "at": datetime.utcnow().isoformat(),
        }}},
    )


def reusable_verdict(content: Dict, sg_id: str, profile: str) -> Optional[Dict]:
    """The stored verdict, if it answers exactly what ``profile`` would ask."""
    if not reuse_verdict_enabled():
        return None
    verdict = (content or {}).get("verdict")
    if not verdict or verdict.get("sg_id") == sg_id:
        return None
    if verdict.get("epoch") != verdict_epoch():
        return None
    tools = enabled_tools(profile)
    if not tools or tools != verdict.get("tools"):
        return None
    return verdict
