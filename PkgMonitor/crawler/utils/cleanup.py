import os
import shutil

from loguru import logger


def _prune_empty_parents(leaf_dir, stop_dir):
    """Remove now-empty ancestor dirs of leaf_dir, walking up to (but never
    including) stop_dir. os.rmdir only succeeds on empty dirs, so a non-empty
    ancestor stops the walk naturally. Handles npm @scope/name nesting too."""
    stop = os.path.abspath(str(stop_dir))
    cur = os.path.abspath(str(leaf_dir))
    while cur.startswith(stop + os.sep) and cur != stop:
        try:
            os.rmdir(cur)
        except OSError:
            break
        cur = os.path.dirname(cur)


def cleanup_package_files(detection_record, download_dir, unzip_dir, pkgname, version):
    """Reclaim disk after detection — unzip tree only.

    Archives are NO LONGER deleted here. Every archive is retained for a grace
    window so OSV can catch up, then the daily osv_retention job decides whether
    to keep it (our pyguard verdict != benign, OR OSV lists it as malicious) or
    remove it. See PkgMonitor/osv_retention.py.

    At detection time we only remove the unzipped tree — it is large and always
    re-extractable from the retained archive.

    detection_record is accepted for signature compatibility but no longer gates
    archive deletion.
    """
    # unzipped tree: always reclaim (re-extractable); archive: kept for the
    # grace/OSV job.
    path = os.path.join(str(unzip_dir), pkgname, version)
    if os.path.isdir(path):
        try:
            shutil.rmtree(path)
            logger.info(f"Cleaned unzip tree: {path}")
        except Exception as e:
            logger.error(f"Failed to remove {path}: {e}")
    _prune_empty_parents(os.path.dirname(path), unzip_dir)


# Old name kept for any external callers; behavior is the unified cleanup above.
cleanup_benign_package = cleanup_package_files
