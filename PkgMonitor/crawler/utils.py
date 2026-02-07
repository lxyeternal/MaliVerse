"""
Utility functions for package downloading and decompression
"""

import os
import tarfile
import zipfile
import shutil
import requests
from pathlib import Path
from loguru import logger


def download_pkg(download_dir: str, pkgname: str, version: str, filename: str, url: str) -> str:
    """
    Download package from URL
    
    Args:
        download_dir: Directory to save downloaded package
        pkgname: Package name
        version: Package version
        filename: Filename to save as
        url: Download URL
        
    Returns:
        Path to downloaded file
    """
    os.makedirs(download_dir, exist_ok=True)
    
    save_path = os.path.join(download_dir, filename)
    
    logger.info(f"Downloading {filename} from {url}")
    
    try:
        response = requests.get(url, stream=True, timeout=60)
        response.raise_for_status()
        
        with open(save_path, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
        
        logger.info(f"Downloaded successfully: {save_path}")
        return save_path
        
    except Exception as e:
        logger.error(f"Failed to download {filename}: {e}")
        raise


def depresspkg(filepath: str, pkgname: str, version: str, unzip_dir: str) -> str:
    """
    Decompress package (tar.gz, zip, or whl)
    
    Args:
        filepath: Path to compressed file
        pkgname: Package name
        version: Package version
        unzip_dir: Directory to extract to
        
    Returns:
        Path to extracted directory
    """
    os.makedirs(unzip_dir, exist_ok=True)
    
    # Create unique extract directory
    extract_dir = os.path.join(unzip_dir, f"{pkgname}-{version}")
    
    # Remove existing directory if it exists
    if os.path.exists(extract_dir):
        shutil.rmtree(extract_dir)
    
    os.makedirs(extract_dir, exist_ok=True)
    
    logger.info(f"Extracting {filepath} to {extract_dir}")
    
    try:
        if filepath.endswith('.tar.gz') or filepath.endswith('.tgz'):
            with tarfile.open(filepath, 'r:gz') as tar:
                tar.extractall(path=extract_dir)
        
        elif filepath.endswith('.zip') or filepath.endswith('.whl'):
            with zipfile.ZipFile(filepath, 'r') as zip_ref:
                zip_ref.extractall(extract_dir)
        
        else:
            raise ValueError(f"Unsupported file format: {filepath}")
        
        logger.info(f"Extracted successfully to: {extract_dir}")
        return extract_dir
        
    except Exception as e:
        logger.error(f"Failed to extract {filepath}: {e}")
        raise

