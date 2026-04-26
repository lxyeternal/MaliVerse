import os
import shutil

from loguru import logger


def cleanup_benign_package(detection_flag, download_dir, unzip_dir, pkgname, version):
    """Drop on-disk samples for benign-detected packages.

    Non-benign verdicts (malicious / timeout / error) leave files in place so
    rescan pipelines can re-run pyguard against the existing unzip + archive.
    """
    if detection_flag != "benign":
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
            logger.info(f"Cleaned benign package files: {path}")
        except Exception as e:
            logger.error(f"Failed to remove {path}: {e}")
