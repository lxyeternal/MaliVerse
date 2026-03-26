"""
File Handler for UserDetect Service
Handles file upload, hash calculation, and extraction
"""

import os
import hashlib
import tarfile
import zipfile
import shutil
import re
from pathlib import Path
from typing import Tuple, Optional
from loguru import logger

from configs.config import UserDetectConfig


class FileHandler:
    """Handle file operations for user uploads"""

    ALLOWED_EXTENSIONS = {'.tar.gz', '.tgz', '.zip', '.whl', '.py'}

    @staticmethod
    def calculate_hash(file_content: bytes) -> str:
        """Calculate SHA256 hash of file content"""
        return hashlib.sha256(file_content).hexdigest()

    @staticmethod
    def get_file_type(filename: str) -> Optional[str]:
        """Get file type from filename"""
        filename_lower = filename.lower()
        if filename_lower.endswith('.tar.gz'):
            return 'tar.gz'
        elif filename_lower.endswith('.tgz'):
            return 'tgz'
        elif filename_lower.endswith('.zip'):
            return 'zip'
        elif filename_lower.endswith('.whl'):
            return 'whl'
        elif filename_lower.endswith('.py'):
            return 'py'
        return None

    @staticmethod
    def is_allowed_file(filename: str) -> bool:
        """Check if file extension is allowed"""
        filename_lower = filename.lower()
        return any(filename_lower.endswith(ext) for ext in FileHandler.ALLOWED_EXTENSIONS)

    @staticmethod
    def parse_package_info(filename: str) -> Tuple[str, str]:
        """
        Parse package name and version from filename
        Returns (package_name, version)
        """
        filename_lower = filename.lower()

        # Remove extension
        base_name = filename
        for ext in ['.tar.gz', '.tgz', '.zip', '.whl', '.py']:
            if filename_lower.endswith(ext):
                base_name = filename[:-len(ext)]
                break

        # Try to parse name-version pattern
        # Common patterns: package-1.0.0, package_name-1.0.0, package-1.0.0rc1
        version_pattern = r'^(.+?)[-_](\d+\.\d+.*?)$'
        match = re.match(version_pattern, base_name)

        if match:
            package_name = match.group(1).replace('_', '-').lower()
            version = match.group(2)
            return package_name, version

        # If no version found, use filename as package name and 'unknown' as version
        package_name = base_name.replace('_', '-').lower()
        return package_name, 'unknown'

    @staticmethod
    def save_file(
        file_content: bytes,
        filename: str,
        package_name: str,
        package_version: str,
        package_manager: str
    ) -> str:
        """
        Save uploaded file to storage
        Returns the saved file path
        """
        uploads_dir = UserDetectConfig.get_uploads_dir(package_manager)
        save_dir = uploads_dir / package_name / package_version
        save_dir.mkdir(parents=True, exist_ok=True)

        save_path = save_dir / filename
        with open(save_path, 'wb') as f:
            f.write(file_content)

        logger.info(f"File saved to: {save_path}")
        return str(save_path)

    @staticmethod
    def extract_file(
        compressed_path: str,
        package_name: str,
        package_version: str,
        package_manager: str
    ) -> str:
        """
        Extract compressed file to unzip directory
        Returns the extracted directory path
        """
        unzip_dir = UserDetectConfig.get_unzip_dir(package_manager)
        output_dir = unzip_dir / package_name / package_version
        output_dir.mkdir(parents=True, exist_ok=True)

        compressed_path = Path(compressed_path)
        filename_lower = compressed_path.name.lower()

        try:
            if filename_lower.endswith('.tar.gz') or filename_lower.endswith('.tgz'):
                FileHandler._extract_tar(compressed_path, output_dir)
            elif filename_lower.endswith('.zip') or filename_lower.endswith('.whl'):
                FileHandler._extract_zip(compressed_path, output_dir)
            elif filename_lower.endswith('.py'):
                # Single .py file - copy to output directory
                FileHandler._copy_single_file(compressed_path, output_dir)
            else:
                raise ValueError(f"Unsupported file type: {compressed_path.name}")

            logger.info(f"File extracted to: {output_dir}")
            return str(output_dir)

        except Exception as e:
            logger.error(f"Failed to extract {compressed_path}: {e}")
            raise

    @staticmethod
    def _extract_tar(tar_path: Path, output_dir: Path):
        """Extract tar.gz or tgz file"""
        with tarfile.open(tar_path) as tf:
            # Security check - prevent path traversal
            for member in tf.getmembers():
                if member.name.startswith('/') or '..' in member.name:
                    raise ValueError(f"Unsafe tar member: {member.name}")
            tf.extractall(output_dir)

    @staticmethod
    def _extract_zip(zip_path: Path, output_dir: Path):
        """Extract zip or whl file"""
        with zipfile.ZipFile(zip_path, 'r') as zf:
            # Security check - prevent path traversal
            for name in zf.namelist():
                if name.startswith('/') or '..' in name:
                    raise ValueError(f"Unsafe zip member: {name}")
            zf.extractall(output_dir)

    @staticmethod
    def _copy_single_file(file_path: Path, output_dir: Path):
        """Copy single file to output directory"""
        dest_path = output_dir / file_path.name
        shutil.copy2(file_path, dest_path)

    @staticmethod
    def delete_package_files(
        package_name: str,
        package_version: str,
        package_manager: str
    ) -> bool:
        """Delete package files from storage"""
        try:
            uploads_dir = UserDetectConfig.get_uploads_dir(package_manager)
            unzip_dir = UserDetectConfig.get_unzip_dir(package_manager)

            upload_path = uploads_dir / package_name / package_version
            unzip_path = unzip_dir / package_name / package_version

            if upload_path.exists():
                shutil.rmtree(upload_path)
                logger.info(f"Deleted upload directory: {upload_path}")

            if unzip_path.exists():
                shutil.rmtree(unzip_path)
                logger.info(f"Deleted unzip directory: {unzip_path}")

            return True
        except Exception as e:
            logger.error(f"Failed to delete package files: {e}")
            return False

    @staticmethod
    def convert_path_for_pyguard(path: str) -> str:
        """
        Convert UserDetect container path to PkgGuard container path

        UserDetect uses: /app/userdetect/packages/...
        PkgGuard uses:   /app/pkgguard/packages/UserDetect/...
        """
        return path.replace("/app/userdetect/packages", "/app/pkgguard/packages/UserDetect")

    @staticmethod
    def convert_path_for_skillguard(path: str) -> str:
        """
        Convert UserDetect container path to SkillGuard container path

        UserDetect uses: /app/userdetect/packages/...
        SkillGuard uses:  /app/skillguard/packages/UserDetect/...
        """
        return path.replace("/app/userdetect/packages", "/app/skillguard/packages/UserDetect")

    @staticmethod
    def get_file_size_mb(size_bytes: int) -> float:
        """Convert bytes to MB"""
        return round(size_bytes / (1024 * 1024), 2)
