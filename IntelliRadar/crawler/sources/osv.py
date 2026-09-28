import os
import git
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set
from ..content_extractor import ContentExtractor


class OSVCrawler(ContentExtractor):
    """
    OSV Malicious Packages Crawler
    专门用于从OSV仓库收集恶意包信息，不下载包本身
    """
    
    def __init__(self, source_config: dict, storage_manager=None):
        super().__init__()
        self.source_config = source_config
        self.repo_url = source_config.get("osv_repo_url", "https://github.com/ossf/malicious-packages.git")
        
        # MongoDB storage manager
        self.storage = storage_manager
        
        # 设置OSV仓库克隆路径（临时工作目录）
        self.content_dir = os.path.join(os.path.dirname(__file__), "..", "..", "temp", "osv_content")
        self.osv_repo_path = os.path.join(self.content_dir, "osv_repo")
        
        # 确保目录存在
        self._ensure_directories()

        # 仅在没有同步水位（首次运行）时才加载全部已存 ID，见 run()
        self.processed_ids: Set[str] = set()
        
    def _ensure_directories(self):
        """确保OSV仓库克隆目录存在"""
        Path(self.content_dir).mkdir(parents=True, exist_ok=True)
        
    def clone_or_pull_repo(self):
        """克隆或更新OSV仓库"""
        try:
            if not os.path.exists(self.osv_repo_path):
                print(f"🔄 正在克隆OSV仓库到: {self.osv_repo_path}")
                git.Repo.clone_from(self.repo_url, self.osv_repo_path)
                print("✅ OSV仓库克隆完成")
            else:
                print("🔄 正在更新OSV仓库")
                repo = git.Repo(self.osv_repo_path)
                repo.remotes.origin.pull()
                print("✅ OSV仓库更新完成")
        except Exception as e:
            print(f"❌ OSV仓库操作失败: {e}")
            raise
    
    def _get_json_files(self, directory: str) -> List[str]:
        """获取目录下所有JSON文件"""
        json_files = []
        if os.path.exists(directory):
            for root, _, files in os.walk(directory):
                for file in files:
                    if file.endswith('.json'):
                        json_files.append(os.path.join(root, file))
        return json_files
    
    def _extract_package_info(self, osv_data: dict, package_manager: str) -> Optional[dict]:
        """从OSV数据中提取包信息，生成简化的JSON结构"""
        try:
            # 获取受影响的包信息
            affected_list = osv_data.get("affected", [])
            if not isinstance(affected_list, list) or not affected_list:
                return None
            
            # 提取包名和版本信息
            package_names = []
            package_versions = []
            
            for affected in affected_list:
                if isinstance(affected, dict):
                    package_info = affected.get("package", {})
                    if isinstance(package_info, dict):
                        pkg_name = package_info.get("name")
                        if pkg_name:
                            package_names.append(pkg_name)
                            
                        # 提取版本信息
                        versions = affected.get("versions", [])
                        ranges = affected.get("ranges", [])
                        
                        if versions:
                            package_versions.extend(versions)
                        elif ranges:
                            # 如果有ranges但没有specific versions，标记为"*"
                            for range_info in ranges:
                                events = range_info.get("events", [])
                                for event in events:
                                    if event.get("introduced") == "0":
                                        package_versions.append("*")
                                        break
            
            if not package_names:
                return None
            
            # 构建简化的数据结构
            simplified_data = {
                "id": osv_data.get("id", ""),
                "aliases": osv_data.get("aliases", []),
                "summary": osv_data.get("summary", ""),
                "package_manager": package_manager,
                "package_name": package_names[0] if package_names else "",  # 使用第一个包名
                "package_versions": sorted(set(package_versions)) if package_versions else ["*"],
                "references": osv_data.get("references", []),
                "credits": osv_data.get("credits", []),
                "published": osv_data.get("published", ""),
                "modified": osv_data.get("modified", "")
            }
            
            return simplified_data
            
        except Exception as e:
            print(f"❌ 提取包信息失败: {e}")
            return None
    
    ECOSYSTEMS = ('npm', 'pypi', 'nuget', 'rubygems')

    def _ecosystem_of(self, rel_path: str) -> Optional[str]:
        """osv/malicious/<eco>/<pkg>/<ID>.json -> eco, else None."""
        parts = rel_path.split('/')
        if len(parts) >= 4 and parts[0] == 'osv' and parts[1] == 'malicious' \
                and parts[2] in self.ECOSYSTEMS and rel_path.endswith('.json'):
            return parts[2]
        return None

    def _changed_files(self, repo, since: str, head: str) -> List[str]:
        """Files added / modified / renamed-into osv/malicious between two commits."""
        out = repo.git.diff('--name-only', '--diff-filter=AMR', f'{since}..{head}',
                            '--', *[f'osv/malicious/{e}' for e in self.ECOSYSTEMS])
        return [p for p in out.splitlines() if self._ecosystem_of(p)]

    def _all_files(self, repo) -> List[str]:
        out = repo.git.ls_files('--', *[f'osv/malicious/{e}' for e in self.ECOSYSTEMS])
        return [p for p in out.splitlines() if self._ecosystem_of(p)]

    def _process_files(self, rel_paths: List[str], skip_known: bool) -> Dict[str, int]:
        """Upsert every file; return counters. Database errors propagate so the
        caller does not advance the sync watermark past unsaved changes."""
        stats = {"inserted": 0, "updated": 0, "unchanged": 0, "skipped_known": 0,
                 "pending_id": 0, "unparseable": 0}
        for eco in self.ECOSYSTEMS:
            stats[f"{eco}_new"] = 0
        for rel in rel_paths:
            eco = self._ecosystem_of(rel)
            expected_id = os.path.basename(rel)[:-len('.json')]
            if skip_known and expected_id in self.processed_ids:
                stats["skipped_known"] += 1
                continue
            try:
                with open(os.path.join(self.osv_repo_path, rel), 'r', encoding='utf-8') as f:
                    osv_data = json.load(f)
            except (OSError, ValueError) as e:
                print(f"❌ 无法解析 {rel}: {e}")
                stats["unparseable"] += 1
                continue
            # ossf commits new reports with an empty id and assigns MAL-* in a later
            # commit; that commit renames/modifies the file, so it is picked up then.
            if not osv_data.get("id"):
                stats["pending_id"] += 1
                continue
            if skip_known and osv_data["id"] in self.processed_ids:
                stats["skipped_known"] += 1
                continue
            package_info = self._extract_package_info(osv_data, eco)
            if not package_info:
                stats["unparseable"] += 1
                continue
            outcome = self.storage.upsert_osv_record(package_info)
            stats[outcome] += 1
            if outcome == "inserted":
                stats[f"{eco}_new"] += 1
                self.processed_ids.add(osv_data["id"])
        return stats

    def run(self) -> dict:
        """增量同步 OSV 恶意包：只处理上次同步 commit 之后新增/修改的文件。"""
        print("🚀 启动OSV恶意包爬虫...")

        if not self.storage:
            error_msg = "未提供storage_manager，无法保存数据"
            print(f"❌ {error_msg}")
            return {
                "source": "osv",
                "status": "error",
                "error": error_msg,
                "total_new_packages": 0
            }

        start_time = time.time()
        try:
            self.clone_or_pull_repo()
            repo = git.Repo(self.osv_repo_path)
            head = repo.head.commit.hexsha
            since = self.storage.get_osv_sync_commit()

            if since == head:
                mode, files = "incremental", []
            elif since and self._is_ancestor(repo, since, head):
                mode, files = "incremental", self._changed_files(repo, since, head)
            else:
                # First run (or history rewritten): walk every file, skipping IDs
                # already stored. Fails loudly if the ID set cannot be loaded.
                mode, files = "full", self._all_files(repo)
                self.processed_ids = self.storage.get_existing_osv_ids()

            print(f"📁 模式={mode} since={since[:10] if since else None} head={head[:10]} 文件={len(files)}")
            stats = self._process_files(files, skip_known=(mode == "full"))
            self.storage.set_osv_sync_commit(head, {"mode": mode, "files": len(files), **stats})

            new_total = stats["inserted"]
            elapsed_time = time.time() - start_time
            result = {
                "source": "osv",
                "status": "success",
                "mode": mode,
                "commit": head,
                "files_considered": len(files),
                "links_discovered": new_total + stats["updated"],
                "total_new_packages": new_total,
                "updated_packages": stats["updated"],
                "pending_id": stats["pending_id"],
                "npm_packages": stats["npm_new"],
                "pypi_packages": stats["pypi_new"],
                "nuget_packages": stats["nuget_new"],
                "rubygems_packages": stats["rubygems_new"],
                "execution_time": round(elapsed_time, 2),
                "storage_location": "MongoDB Analysis Collection"
            }
            print(f"✅ OSV同步完成: 新增={new_total} 更新={stats['updated']} 未变={stats['unchanged']} "
                  f"待分配ID={stats['pending_id']} 耗时={elapsed_time:.1f}s")
            return result

        except Exception as e:
            error_msg = f"OSV爬虫执行失败: {e}"
            print(f"❌ {error_msg}")
            return {
                "source": "osv",
                "status": "error",
                "error": error_msg,
                "total_new_packages": 0
            }

    @staticmethod
    def _is_ancestor(repo, commit: str, head: str) -> bool:
        try:
            repo.git.merge_base('--is-ancestor', commit, head)
            return True
        except git.GitCommandError:
            return False


def create_osv_crawler(storage_manager=None) -> OSVCrawler:
    """创建OSV爬虫实例"""
    config = {
        "osv_repo_url": "https://github.com/ossf/malicious-packages.git"
    }
    return OSVCrawler(config, storage_manager)