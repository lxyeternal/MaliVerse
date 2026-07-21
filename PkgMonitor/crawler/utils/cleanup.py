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
    """Reclaim disk after detection, driven solely by the pyguard tool's flag.

    - pyguard == 0 (benign): remove BOTH the compressed archive dir and the
      unzipped tree for this version.
    - pyguard 1/2/3 (malicious/timeout/error): keep the compressed archive as
      evidence; remove only the unzipped tree (re-extractable from the archive).
    - No verdict recorded: leave everything alone.

    Afterwards prune package-level dirs left empty so shell folders never
    accumulate.

    detection_record shape (subset used here):
        {
          "detection_flag": "...",
          "detection_results": {"pyguard": 0|1|2|3, ...},
          ...
        }
    """
    if not isinstance(detection_record, dict):
        return

    results = detection_record.get("detection_results") or {}
    pyguard_flag = results.get("pyguard")

    if pyguard_flag is None:
        return

    targets = [
        (unzip_dir, True),                      # unzipped tree: always reclaim
        (download_dir, pyguard_flag == 0),      # archive: only when benign
    ]

    for base, should_delete in targets:
        path = os.path.join(str(base), pkgname, version)
        if should_delete and os.path.isdir(path):
            try:
                shutil.rmtree(path)
                logger.info(f"Cleaned package files (pyguard={pyguard_flag}): {path}")
            except Exception as e:
                logger.error(f"Failed to remove {path}: {e}")
        _prune_empty_parents(os.path.dirname(path), base)


# Old name kept for any external callers; behavior is the unified cleanup above.
cleanup_benign_package = cleanup_package_files
