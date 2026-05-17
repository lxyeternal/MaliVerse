import os
import shutil

from loguru import logger


def cleanup_benign_package(detection_record, download_dir, unzip_dir, pkgname, version):
    """Drop on-disk samples when the pyguard tool reports benign.

    Trigger: pyguard tool's individual flag == 0 (benign).
        - We trust pyguard as the authoritative "deep" verdict.
        - Independent of the package's overall detection_flag — even if some
          other tool reported malicious/error/timeout, once pyguard says
          benign we can safely reclaim disk.
        - Drops both the compressed archive and the unzipped tree.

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

    if pyguard_flag != 0:
        return

    targets = [
        os.path.join(str(unzip_dir), pkgname, version),
        os.path.join(str(download_dir), pkgname, version),
    ]

    for path in targets:
        if not os.path.isdir(path):
            continue
        try:
            shutil.rmtree(path)
            logger.info(f"Cleaned pyguard-benign package files: {path}")
        except Exception as e:
            logger.error(f"Failed to remove {path}: {e}")
