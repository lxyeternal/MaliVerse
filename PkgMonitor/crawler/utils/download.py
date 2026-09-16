import os
import requests

# Registry downloads had NO timeout: a stalled connection blocked a worker forever, and
# because the batch waits for every future, one stalled download froze the whole feed's
# processing thread (npm silently stopped for 36 h on 2026-09-11). (connect, read) seconds.
DOWNLOAD_TIMEOUT = (
    int(os.getenv("PKG_DOWNLOAD_CONNECT_TIMEOUT", "10")),
    int(os.getenv("PKG_DOWNLOAD_READ_TIMEOUT", "120")),
)


def download_pkg(savepath, pkgname, version, filename, download_link):
    mkdir(savepath, pkgname, version)
    save_path = os.path.join(savepath, pkgname, version, filename)
    with requests.get(download_link, timeout=DOWNLOAD_TIMEOUT, stream=True) as file_response:
        file_response.raise_for_status()
        with open(save_path, "wb") as f:
            for chunk in file_response.iter_content(chunk_size=1 << 16):
                if chunk:
                    f.write(chunk)
    return save_path


def mkdir(savepath, pkgname, version):
    dirpath = os.path.join(savepath, pkgname, version)
    if not os.path.exists(dirpath):
        os.makedirs(dirpath)