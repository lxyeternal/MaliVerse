import os
import requests


def download_pkg(savepath, pkgname, version, filename, download_link):
    mkdir(savepath, pkgname, version)
    save_path = os.path.join(savepath, pkgname, version, filename)
    file_response = requests.get(download_link)
    with open(save_path, "wb") as f:
        f.write(file_response.content)
    return save_path


def mkdir(savepath, pkgname, version):
    dirpath = os.path.join(savepath, pkgname, version)
    if not os.path.exists(dirpath):
        os.makedirs(dirpath)