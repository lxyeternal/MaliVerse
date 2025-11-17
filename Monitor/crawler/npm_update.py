import feedparser
import requests
from datetime import datetime, timedelta, timezone
from pathlib import Path

class NPMCollector:
    def __init__(self, data_dir=None, task_logger=None):
        # ... 初始化代码保持不变
        self.rss_url = "https://registry.npmjs.org/-/rss"
        self.registry_url = "https://registry.npmjs.org"
        self.last_check_time = None
        self.known_packages = {}  # {package_name: latest_version}
    
    def fetch_data(self):
        """获取RSS feed"""
        try:
            feed = feedparser.parse(self.rss_url)
            if feed.bozo == 0:
                return feed
            else:
                print("[NPM] Failed to parse RSS feed")
                return None
        except Exception as e:
            print(f"[NPM] Error fetching RSS: {e}")
            return None
    
    def get_package_info(self, package_name):
        """获取包的完整信息"""
        try:
            # URL encode for scoped packages
            encoded_name = requests.utils.quote(package_name, safe='')
            url = f"{self.registry_url}/{encoded_name}"
            
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                return response.json()
            return None
        except Exception as e:
            print(f"[NPM] Error getting info for {package_name}: {e}")
            return None
    
    def parse_data(self, feed):
        """解析RSS并找出新包和新版本"""
        try:
            db = get_db_manager()
            items = feed.entries
            
            # 设置时间过滤器
            if self.last_check_time is None:
                # 首次运行,只看最近1小时
                cutoff_time = datetime.now(timezone.utc) - timedelta(hours=1)
            else:
                # 使用上次检查时间
                cutoff_time = self.last_check_time
            
            print(f"[NPM] Checking packages published after: {cutoff_time}")
            
            new_packages = []
            updated_packages = []
            
            for item in items:
                package_name = item.title
                publish_time_str = item.get('published', '')
                
                # 解析发布时间
                try:
                    pub_date = datetime.strptime(
                        publish_time_str, 
                        '%a, %d %b %Y %H:%M:%S %Z'
                    ).replace(tzinfo=timezone.utc)
                except:
                    continue
                
                # 只处理最近的包
                if pub_date < cutoff_time:
                    continue
                
                print(f"[NPM] Checking: {package_name} (published: {publish_time_str})")
                
                # 获取包的完整信息
                package_info = self.get_package_info(package_name)
                if not package_info:
                    continue
                
                # 检查是否是新包 vs 版本更新
                if package_name not in self.known_packages:
                    # 这是一个我们之前没见过的包
                    # 检查包的创建时间来判断是否真的是新包
                    time_info = package_info.get('time', {})
                    created_time_str = time_info.get('created', '')
                    
                    if created_time_str:
                        try:
                            created_time = datetime.fromisoformat(
                                created_time_str.replace('Z', '+00:00')
                            )
                            
                            # 如果创建时间在cutoff之后,这是新包
                            if created_time >= cutoff_time:
                                new_packages.append({
                                    'name': package_name,
                                    'info': package_info,
                                    'created_time': created_time_str,
                                    'publish_time': publish_time_str
                                })
                                print(f"  ✨ NEW PACKAGE: {package_name}")
                            else:
                                # 旧包,可能是版本更新
                                updated_packages.append({
                                    'name': package_name,
                                    'info': package_info,
                                    'publish_time': publish_time_str
                                })
                                print(f"  🔄 UPDATED PACKAGE: {package_name}")
                        except:
                            pass
                    
                    # 记录这个包
                    dist_tags = package_info.get('dist-tags', {})
                    latest_version = dist_tags.get('latest', '')
                    if latest_version:
                        self.known_packages[package_name] = latest_version
                
                else:
                    # 这是已知的包,检查是否有新版本
                    dist_tags = package_info.get('dist-tags', {})
                    latest_version = dist_tags.get('latest', '')
                    
                    if latest_version and latest_version != self.known_packages[package_name]:
                        updated_packages.append({
                            'name': package_name,
                            'info': package_info,
                            'old_version': self.known_packages[package_name],
                            'new_version': latest_version,
                            'publish_time': publish_time_str
                        })
                        print(f"  🔄 VERSION UPDATE: {package_name} " +
                              f"{self.known_packages[package_name]} -> {latest_version}")
                        
                        # 更新已知版本
                        self.known_packages[package_name] = latest_version
            
            # 处理新包
            print(f"\n[NPM] Found {len(new_packages)} new packages")
            for pkg in new_packages:
                self.process_new_package(pkg)
            
            # 处理更新包
            print(f"[NPM] Found {len(updated_packages)} updated packages")
            for pkg in updated_packages:
                self.process_updated_package(pkg)
            
            # 更新最后检查时间
            self.last_check_time = datetime.now(timezone.utc)
            
        except Exception as e:
            print(f"[NPM] Error in parse_data: {e}")
    
    def process_new_package(self, pkg_data):
        """处理新发布的包"""
        package_name = pkg_data['name']
        package_info = pkg_data['info']
        
        # 获取第一个版本(通常就是当前最新版本)
        dist_tags = package_info.get('dist-tags', {})
        version = dist_tags.get('latest', '')
        
        if not version:
            return
        
        print(f"[NPM] Processing NEW package: {package_name}@{version}")
        
        # 下载并检测
        self._download_and_detect(package_name, version, package_info, pkg_data)
    
    def process_updated_package(self, pkg_data):
        """处理包的版本更新"""
        package_name = pkg_data['name']
        package_info = pkg_data['info']
        
        # 获取所有新版本
        versions = package_info.get('versions', {})
        time_info = package_info.get('time', {})
        
        # 找出所有在cutoff之后发布的版本
        if self.last_check_time:
            cutoff = self.last_check_time
        else:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        
        new_versions = []
        for version, version_data in versions.items():
            version_time_str = time_info.get(version, '')
            if version_time_str:
                try:
                    version_time = datetime.fromisoformat(
                        version_time_str.replace('Z', '+00:00')
                    )
                    if version_time >= cutoff:
                        new_versions.append((version, version_time))
                except:
                    pass
        
        # 按时间排序
        new_versions.sort(key=lambda x: x[1])
        
        print(f"[NPM] Processing {len(new_versions)} new versions of {package_name}")
        
        for version, version_time in new_versions:
            print(f"  - {package_name}@{version} (published: {version_time})")
            self._download_and_detect(package_name, version, package_info, pkg_data)
    
    def _download_and_detect(self, package_name, version, package_info, pkg_data):
        """下载并检测包"""
        db = get_db_manager()
        
        # 检查数据库中是否已分析
        existing_record = db.get_package_record(package_name, version, "npm")
        if existing_record:
            print(f"[NPM] Already analyzed: {package_name}@{version}")
            return
        
        # 获取下载链接
        filename, download_link = self.get_download_link(package_info, version)
        
        if not filename or not download_link:
            print(f"[NPM] No download link for {package_name}@{version}")
            return
        
        try:
            # 下载包
            download_time = datetime.now().isoformat()
            
            save_path = download_pkg(
                str(self.download_dir),
                package_name,
                version,
                filename,
                download_link
            )
            print(f"[NPM] Downloaded: {save_path}")
            
            # 构建元数据
            package_metadata = {
                "download_link": download_link,
                "author": pkg_data.get('creator', ''),
                "description": package_info.get('description', ''),
                "publish_time": pkg_data.get('publish_time', ''),
                "download_time": download_time,
                "platform": "npm"
            }
            
            # 检测
            pkg_start_time = datetime.now()
            self.detectpkg(save_path, package_name, version, package_metadata)
            pkg_end_time = datetime.now()
            
            print(f"[NPM] ✅ Detected: {package_name}@{version}")
            
        except Exception as e:
            print(f"[NPM] ❌ Error processing {package_name}@{version}: {e}")
    
    def get_download_link(self, package_info, version):
        """提取下载链接"""
        try:
            if 'versions' not in package_info or version not in package_info['versions']:
                return None, None
            
            version_data = package_info['versions'][version]
            
            if 'dist' in version_data and 'tarball' in version_data['dist']:
                tarball_url = version_data['dist']['tarball']
                package_name = package_info.get('name', '')
                
                # 处理scoped packages
                if package_name.startswith('@'):
                    safe_name = package_name.replace('@', '').replace('/', '-')
                else:
                    safe_name = package_name
                
                filename = f"{safe_name}-{version}.tgz"
                return filename, tarball_url
            
            return None, None
        except Exception as e:
            print(f"[NPM] Error getting download link: {e}")
            return None, None