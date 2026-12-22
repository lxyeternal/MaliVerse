# -*- coding: UTF-8 -*-
"""
@Project ：Malicious 
@File    ：depressfile.py
@Author  ：honywen
@Date    ：2023/4/10 20:35 
@Software: PyCharm
"""


import os
import tarfile
import zipfile

from loguru import logger


def mkdir(new_filepath, pkgname) -> None:
    dirpath = os.path.join(new_filepath, pkgname)
    if not os.path.exists(dirpath):
        os.makedirs(dirpath)


def _inside_only(member, path):
    """Skip members that would be written, or link, outside the target directory.

    The packages are hostile by assumption. Skipping (not raising) keeps the rest of
    such a package extracted, so it is still scanned.
    """
    try:
        return tarfile.data_filter(member, path)
    except tarfile.FilterError as e:
        logger.warning(f"Skipped unsafe archive member: {e}")
        return None


def untar_file(raw_filepath, new_filepath, pkgname, version):
    '''Extract tar.gz package'''
    output_path = os.path.join(new_filepath, pkgname, version)
    with tarfile.open(raw_filepath) as tf:
        tf.extractall(output_path, filter=_inside_only)
    return output_path


def unzip_file(raw_filepath, new_filepath, pkgname, version):
    '''Extract zip package'''
    output_path = os.path.join(new_filepath, pkgname, version)
    with zipfile.ZipFile(raw_filepath, "r") as zFile:
        for fileM in zFile.namelist():
            zFile.extract(fileM, output_path)
    return output_path


def unzip_whl_file(raw_filepath, new_filepath, pkgname, version):
    '''Extract whl package'''
    output_path = os.path.join(new_filepath, pkgname, version)
    with zipfile.ZipFile(raw_filepath, "r") as zFile:
        for fileM in zFile.namelist():
            zFile.extract(fileM, output_path)
    return output_path


def depresspkg(filepath, pkgname, version, new_filepath):
    tar_suffix = ".tar.gz"
    tgz_suffix = ".tgz"
    zip_suffix = ".zip"
    whl_suffix = ".whl"

    mkdir(new_filepath, pkgname)
    
    version_path = os.path.join(new_filepath, pkgname, version)
    if os.path.exists(version_path) and os.listdir(version_path):
        return version_path
    
    output_path = filepath
    if filepath.endswith(tar_suffix) or filepath.endswith(tgz_suffix):
        output_path = untar_file(filepath, new_filepath, pkgname, version)
    elif filepath.endswith(zip_suffix) or filepath.endswith(whl_suffix):
        output_path = unzip_file(filepath, new_filepath, pkgname, version)
    return output_path
