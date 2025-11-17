import os
import shutil
import tarfile
import zipfile

import feedparser
import requests
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional


def _safe_pkg_name(pkgname: str) -> str:
    return pkgname.replace("/", "-").replace("@", "")


def download_pkg(download_dir: str, pkgname: str, version: str, filename: str, url: str) -> str:
    safe_name = _safe_pkg_name(pkgname)
    version_dir = os.path.join(download_dir, safe_name, version)
    os.makedirs(version_dir, exist_ok=True)
    save_path = os.path.join(version_dir, filename)
    print(f"[download] {pkgname}@{version} -> {save_path}")

    response = requests.get(url, stream=True, timeout=60)
    response.raise_for_status()

    with open(save_path, "wb") as fh:
        for chunk in response.iter_content(chunk_size=8192):
            if chunk:
                fh.write(chunk)

    print(f"[download] success: {save_path}")
    return save_path


def depresspkg(filepath: str, pkgname: str, version: str, unzip_dir: str) -> str:
    safe_name = _safe_pkg_name(pkgname)
    version_dir = os.path.join(unzip_dir, safe_name, version)

    if os.path.exists(version_dir):
        shutil.rmtree(version_dir)
    os.makedirs(version_dir, exist_ok=True)

    print(f"[extract] {filepath} -> {version_dir}")

    if filepath.endswith(".tar.gz") or filepath.endswith(".tgz"):
        with tarfile.open(filepath, "r:gz") as tar:
            tar.extractall(path=version_dir)
    elif filepath.endswith(".zip") or filepath.endswith(".whl"):
        with zipfile.ZipFile(filepath, "r") as zip_ref:
            zip_ref.extractall(version_dir)
    else:
        raise ValueError(f"Unsupported file format: {filepath}")

    print(f"[extract] success: {version_dir}")
    return version_dir


class NPMDownloadTester:
    """
    只测试 NPM 包的下载和解压是否正常，不做检测和数据库记录。
    下载和解压目录固定到 /home/dev/MaliVerse/npm 下。
    """

    def __init__(
        self,
        rss_url: str = "https://registry.npmjs.org/-/rss",
        registry_url: str = "https://registry.npmjs.org",
        base_dir: str = "/home/dev/MaliVerse/npm",
        max_packages: int = 5,
    ):
        self.rss_url = rss_url
        self.registry_url = registry_url.rstrip("/")
        self.extension_tgz = ".tgz"
        self.max_packages = max_packages

        self.base_dir = Path(base_dir)
        self.download_dir = self.base_dir / "downloads"
        self.unzip_dir = self.base_dir / "unzip"
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self.unzip_dir.mkdir(parents=True, exist_ok=True)

        self.processed_packages = set()

    def fetch_feed(self):
        try:
            feed = feedparser.parse(self.rss_url)
            if feed.bozo == 0:
                return feed
            print("[NPM] RSS 解析失败")
            return None
        except Exception as exc:
            print(f"[NPM] 获取 RSS 出错: {exc}")
            return None

    def get_package_info(self, package_name: str) -> Optional[Dict]:
        try:
            encoded_name = requests.utils.quote(package_name, safe="/")
            response = requests.get(f"{self.registry_url}/{encoded_name}", timeout=15)
            if response.status_code == 200:
                return response.json()
            print(f"[NPM] 拉取 {package_name} 失败: HTTP {response.status_code}")
            return None
        except Exception as exc:
            print(f"[NPM] 获取 {package_name} 信息异常: {exc}")
            return None

    def _select_tarball(self, package_name: str, package_info: Dict) -> Optional[Dict]:
        dist_tags = package_info.get("dist-tags", {})
        versions = package_info.get("versions", {})
        latest_version = dist_tags.get("latest")

        if not latest_version or latest_version not in versions:
            return None

        version_data = versions.get(latest_version, {})
        tarball_url = version_data.get("dist", {}).get("tarball")
        if not tarball_url:
            return None

        filename = self._build_filename(package_name, latest_version)

        return {
            "version": latest_version,
            "filename": filename,
            "url": tarball_url,
        }

    def _build_filename(self, package_name: str, version: str) -> str:
        safe_name = _safe_pkg_name(package_name)
        return f"{safe_name}-{version}{self.extension_tgz}"

    def _download_package(self, package_name: str, version: str, filename: str, url: str) -> str:
        print(f"[NPM] 开始下载 {package_name}@{version}")
        return download_pkg(str(self.download_dir), package_name, version, filename, url)

    def _extract_package(self, filepath: str, package_name: str, version: str) -> str:
        print(f"[NPM] 开始解压 {package_name}@{version}")
        return depresspkg(filepath, package_name, version, str(self.unzip_dir))

    def process_feed(self):
        feed = self.fetch_feed()
        if not feed:
            return

        items = feed.entries[: self.max_packages]
        if not items:
            print("[NPM] RSS 没有内容")
            return

        for item in items:
            package_name = (item.get("title") or "").strip()
            if not package_name or package_name in self.processed_packages:
                continue

            package_info = self.get_package_info(package_name)
            if not package_info:
                continue

            tarball_info = self._select_tarball(package_name, package_info)
            if not tarball_info:
                print(f"[NPM] {package_name} 没有可下载版本")
                continue

            version = tarball_info["version"]
            process_key = f"{package_name}@{version}"
            if process_key in self.processed_packages:
                continue

            download_url = tarball_info["url"]
            filename = tarball_info["filename"]

            start_time = datetime.now()
            try:
                file_path = self._download_package(package_name, version, filename, download_url)
                extract_dir = self._extract_package(file_path, package_name, version)
                duration = (datetime.now() - start_time).total_seconds()
                print(f"[NPM] {process_key} 下载+解压成功，耗时 {duration:.2f} 秒")
                print(f"       下载路径: {file_path}")
                print(f"       解压目录: {extract_dir}")
                self.processed_packages.add(process_key)
            except Exception as exc:
                print(f"[NPM] {process_key} 失败: {exc}")


if __name__ == "__main__":
    tester = NPMDownloadTester()
    tester.process_feed()

