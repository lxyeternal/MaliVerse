# !/usr/bin/env python
# -*-coding:utf-8 -*-

"""
# @File     : npm_clean.py
# @Project  : MalDataCollect
# Time      : 23/8/24 4:24 pm
# Author    : honywen
# version   : python 3.8
# Description：Clean up security placeholder versions from downloaded NPM packages
"""

import os
import re
import shutil

# Pattern to match security placeholder versions (e.g., 0.0.1-security, 0.0.2-security.1)
SECURITY_VERSION_PATTERN = re.compile(r'-security(\.\d+)?$')


def is_security_version(version: str) -> bool:
    """Check if a version is a security placeholder"""
    return bool(SECURITY_VERSION_PATTERN.search(version))


def clean_package_folders(base_folder):
    # Traverse package directories
    for package_name in os.listdir(base_folder):
        package_path = os.path.join(base_folder, package_name)

        # Ensure the current path is a directory
        if os.path.isdir(package_path):
            # Get a list of version folders
            versions = [v for v in os.listdir(package_path) if os.path.isdir(os.path.join(package_path, v))]
            # Filter versions that match security pattern (e.g., -security, -security.1)
            security_versions = [v for v in versions if is_security_version(v)]

            # If there's only one version and it's a security version, delete the entire package directory
            if len(versions) == 1 and security_versions:
                print(f"Deleting package folder: {package_path}")
                shutil.rmtree(package_path)
            # If there are multiple versions and any version is a security version, delete those version folders
            elif security_versions:
                for version in security_versions:
                    version_path = os.path.join(package_path, version)
                    print(f"Deleting version folder: {version_path}")
                    shutil.rmtree(version_path)
            else:
                print(f"Skipping package: {package_name}, versions: {versions}")
