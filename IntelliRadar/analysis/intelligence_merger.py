"""
IntelliRadar Intelligence Merger
智能威胁情报合并系统

负责将从不同数据源采集到的相同包名和版本的威胁情报进行智能合并
支持数据拆分、置信度评分、字段合并等功能
"""

import json
from datetime import datetime
from typing import Dict, List, Any, Set, Tuple, Optional
from collections import defaultdict
import hashlib

try:
    from .version_spec import parse_specs
    from .ecosystem import canonical_ecosystem, is_package_name
    from .ioc import classify_all as classify_iocs
except ImportError:
    from analysis.version_spec import parse_specs
    from analysis.ecosystem import canonical_ecosystem, is_package_name
    from analysis.ioc import classify_all as classify_iocs


class IntelligenceMerger:
    """威胁情报智能合并器"""
    
    def __init__(self, mongodb_manager):
        self.mongodb_manager = mongodb_manager
        self.db = mongodb_manager.db
        
        # 高可信度数据源 (置信度100%)
        # Curated malicious-package databases (human-confirmed entries).
        self.high_confidence_sources = {'github', 'snykdb', 'osv', 'aikido'}
        
        # 字段映射关系
        self.field_mappings = {
            'attack_methods': ['Attack Method', 'behavior'],
            'attack_vectors': ['Attack Vector', 'overview'],
            'targets': ['Impacted Systems'],
            'discoverer': ['Discoverer'],
            'discovery_date': ['Date of Discovery', 'post_date'],
            'references': ['References'],
            'package_versions': ['Package Version'],
            'version': ['Package Version', 'affected_versions', 'version'],  # 版本字段映射
            'fix_method': ['Fix Method'],
            'credit': ['Credit', 'Discoverer', 'credit']  # 信用字段映射
        }
        
    def merge_intelligence_data(self) -> List[Dict]:
        """
        Incremental merge: only re-aggregate packages mentioned in new analysis
        records (created after the last merge time).
        """
        print("Starting incremental threat intelligence merge...")

        # 1. Get the last merge time from threat table
        last_merge_time = self._get_last_merge_time()
        print(f"Last merge time: {last_merge_time or 'never (first run)'}")

        # 2. Fetch only NEW analysis records since last merge
        if last_merge_time:
            new_data = self._fetch_verify_data_since(last_merge_time)
        else:
            new_data = self._fetch_verify_data()
        print(f"New analysis records since last merge: {len(new_data)}")

        if not new_data:
            print("No new data to merge.")
            return []

        # 3. Find which packages are affected by new data
        new_normalized = self._split_and_normalize_data(new_data)
        new_grouped = self._group_by_package(new_normalized)
        affected_keys = set(new_grouped.keys())
        print(f"Affected packages: {len(affected_keys)}")

        # 4. For affected packages, fetch ALL their analysis data (not just new)
        #    to do a complete re-aggregation
        all_data = self._fetch_verify_data()
        all_normalized = self._split_and_normalize_data(all_data)
        all_grouped = self._group_by_package(all_normalized)

        # 5. Re-aggregate only affected packages
        merged_results = []
        for package_key in affected_keys:
            package_data = all_grouped.get(package_key)
            if not package_data:
                continue

            merged_package = self._merge_single_package(package_key, package_data)

            # version_spec both cleans the display strings (CVE ids, prose) and
            # emits the structured ranges the query API matches on; without it a
            # stored "<=1.21.8" can never tell whether 1.21.3 is affected.
            versions = merged_package.get('package_versions', [])
            spec = parse_specs(versions)
            merged_package['package_versions'] = spec['versions']
            merged_package['version_ranges'] = spec['ranges']
            merged_package = self._deduplicate_data(merged_package)

            merged_results.append(merged_package)

        print(f"Merge complete: {len(merged_results)} packages to update/insert")
        return merged_results

    def _get_last_merge_time(self) -> Optional[str]:
        """Get MAX(last_updated) from threat table = last merge time."""
        try:
            result = self.db.intelliradar_threat.find_one(
                {},
                {'metadata.last_updated': 1, '_id': 0},
                sort=[('metadata.last_updated', -1)]
            )
            if result:
                return result.get('metadata', {}).get('last_updated')
        except Exception as e:
            print(f"Error getting last merge time: {e}")
        return None

    def _fetch_verify_data_since(self, since_time: str) -> List[Dict]:
        """Fetch verify-step records created after the given time."""
        try:
            from datetime import datetime as dt
            if isinstance(since_time, str):
                since_dt = dt.fromisoformat(since_time.replace('Z', '+00:00'))
            else:
                since_dt = since_time

            cursor = self.db.intelliradar_analysis.find({
                "step": "verify",
                "created_at": {"$gt": since_dt}
            })
            return list(cursor)
        except Exception as e:
            print(f"Error fetching new verify data: {e}")
            return []
    
    def _deduplicate_data(self, data: Dict) -> Dict:
        """
        通用的数据去重函数，最多处理两层嵌套
        遍历所有key，如果值是list就去重，如果值是dict就递归处理一层
        
        Args:
            data: 需要去重的数据字典
            
        Returns:
            Dict: 去重后的数据字典
        """
        if not isinstance(data, dict):
            return data
        
        result = data.copy()
        
        for key, value in result.items():
            if isinstance(value, list):
                # 如果是列表，直接去重
                result[key] = self._deduplicate_list(value, f"{key}")
            elif isinstance(value, dict):
                # 如果是字典，递归处理一层（第二层）
                nested_dict = value.copy()
                for nested_key, nested_value in nested_dict.items():
                    if isinstance(nested_value, list):
                        nested_dict[nested_key] = self._deduplicate_list(nested_value, f"{key}.{nested_key}")
                result[key] = nested_dict
        
        return result
    
    def _deduplicate_list(self, items: list, field_path: str) -> list:
        """去重列表"""
        if not isinstance(items, list):
            return items
        
        try:
            # 直接用set去重，简单粗暴
            return list(set(items))
        except:
            # 如果有字典等不可哈希类型，就返回原值
            return items
    
    def _fetch_verify_data(self) -> List[Dict]:
        """从数据库获取所有step为verify的数据"""
        try:
            cursor = self.db.intelliradar_analysis.find({"step": "verify"})
            return list(cursor)
        except Exception as e:
            print(f"❌ 获取数据时出错: {e}")
            return []
    
    def _split_and_normalize_data(self, raw_data: List[Dict]) -> List[Dict]:
        """
        数据拆分和规范化
        处理result可能是dict（单个结果）或list（多个结果）的情况
        如果Package Name是列表，则拆分为多条记录
        """
        normalized = []
        
        for item in raw_data:
            result = item.get('result', [])
            
            # result可能是dict（单个结果）或list（多个结果）
            if isinstance(result, dict):
                result_list = [result]
            elif isinstance(result, list):
                result_list = result
            else:
                continue
            
            # 处理每个结果项
            for result_item in result_list:
                if not isinstance(result_item, dict):
                    continue
                    
                package_names = result_item.get('Package Name', [])
                
                # 确保package_names是列表
                if isinstance(package_names, str):
                    package_names = [package_names]
                elif not package_names:  # 空值处理
                    continue
                    
                # 为每个包名创建一条记录
                for package_name in package_names:
                    if not isinstance(package_name, str):
                        continue
                    normalized_item = {
                        'source': item.get('source'),
                        'url': item.get('url'),
                        'post_date': item.get('post_date'),
                        'timestamp': item.get('timestamp'),
                        'created_at': item.get('created_at'),
                        'package_name': package_name.strip(),
                        'original_result': result_item
                    }
                    normalized.append(normalized_item)
        
        return normalized
    
    def _group_by_package(self, normalized_data: List[Dict]) -> Dict[str, List[Dict]]:
        """按包名和包管理器分组

        Only the 13 canonical ecosystems enter the threat table, and only rows that
        name a package (see analysis/ecosystem.py); everything else is dropped here."""
        grouped = defaultdict(list)

        for item in normalized_data:
            result = item['original_result']
            package_name = item['package_name']
            package_manager = canonical_ecosystem(result.get('Package Manager'))
            if package_manager is None or not is_package_name(
                    package_name, package_manager,
                    curated=item.get('source') in self.high_confidence_sources):
                continue

            # 创建唯一键
            key = f"{package_manager}::{package_name}"
            grouped[key].append(item)
        
        return dict(grouped)
    
    def _merge_single_package(self, package_key: str, package_data: List[Dict]) -> Dict:
        """合并单个包的所有数据 - 完全按照用户scheme结构"""
        package_manager, package_name = package_key.split('::', 1)
        
        # 获取最新的post_date
        latest_post_date = self._get_latest_post_date(package_data)
        
        # 生成唯一ID
        package_id = self._generate_package_id(package_name, package_manager, latest_post_date)
        
        # 计算置信度分数
        confidence_info = self._calculate_confidence(package_data)
        
        # 构建credit信息 - 从analysis记录聚合
        credit_sources = []
        for item in package_data:
            result = item['original_result']
            # 从result中提取discoverer信息
            discoverer = result.get('Discoverer', item['source'])
            
            source_info = {
                "discoverer": discoverer,
                "data_source": item['source'],
                "discovery_date": self._normalize_date(item['post_date']),
                "source_link": item['url']
            }
            credit_sources.append(source_info)
        
        # 合并引用链接 - 从result中的references字段
        references = self._merge_references(package_data)
        
        # 合并各个字段，完全按照scheme结构
        iocs = self._merge_ioc(package_data) or []
        merged_result = {
            "id": package_id,
            "package_name": package_name,
            "package_manager": package_manager,
            "package_versions": self._merge_versions(package_data) or [],
            "repository_url": self._extract_repository_urls_as_list(package_data) or [],  # 改为list
            
            "credit": {
                "sources": credit_sources,
                "collected_at": ""
            },
            
            "references": references,
            
            "threat_info": {
                "attack_methods": self._merge_field_values(package_data, 'attack_methods') or [],
                "attack_vectors": self._merge_field_values(package_data, 'attack_vectors') or [],
                "targets": self._merge_field_values(package_data, 'targets') or []
            },
            
            "patch_info": {
                "fix_method": self._merge_fix_method_with_default(package_data)
            },
            
            "indicators_of_compromise": iocs,
            "ioc_classified": classify_iocs(iocs),
            
            "metadata": {
                "created_at": "",  # 将在save_merged_results中设置
                "last_updated": "",  # 将在save_merged_results中设置
                "data_quality_score": confidence_info['quality_score'],
                "confidence_level": confidence_info['level']
            }
        }
        
        return merged_result
    
    def _get_latest_post_date(self, package_data: List[Dict]) -> str:
        """获取最新的post_date"""
        latest_date = None
        latest_timestamp = 0
        
        for item in package_data:
            post_date = item.get('post_date')
            if post_date:
                try:
                    # 尝试解析时间戳
                    if isinstance(post_date, str):
                        if 'T' in post_date:
                            dt = datetime.fromisoformat(post_date.replace('Z', '+00:00'))
                        else:
                            dt = datetime.strptime(post_date, '%Y-%m-%d')
                    else:
                        continue
                    
                    timestamp = dt.timestamp()
                    if timestamp > latest_timestamp:
                        latest_timestamp = timestamp
                        latest_date = post_date
                except:
                    continue
        
        return latest_date or datetime.now().strftime("%Y-%m-%d")
    
    def _generate_package_id(self, package_name: str, package_manager: str, post_date: str) -> str:
        """生成包的唯一ID: IR-{post_date}-{package_manager}-{package_name_hash[:16]}"""
        # 从post_date提取日期部分 (YYYY-MM-DD -> YYYYMMDD)
        if post_date:
            try:
                if 'T' in post_date:
                    date_part = post_date.split('T')[0]  # 提取日期部分
                else:
                    date_part = post_date.split(' ')[0]  # 处理其他格式
                date_formatted = date_part.replace('-', '')  # YYYY-MM-DD -> YYYYMMDD
            except:
                date_formatted = datetime.now().strftime("%Y%m%d")
        else:
            date_formatted = datetime.now().strftime("%Y%m%d")

        # 使用包名生成hash（16位避免冲突）
        package_hash = hashlib.md5(package_name.encode()).hexdigest()[:16]
        return f"IR-{date_formatted}-{package_manager}-{package_hash}"
    
    def _calculate_confidence(self, package_data: List[Dict]) -> Dict:
        """计算置信度信息

        Counts DISTINCT sources, not records: record counts depend on how often a
        source re-reports (and once on duplicate imports), and a ratio of trusted
        records made extra corroboration LOWER the score.
          high   any curated database (osv/github/snykdb/aikido)   0.80-1.00
          medium >=2 independent non-curated sources               0.50-0.69
          low    a single non-curated source (one blog/vendor)     0.30
        Within a level the score grows with the number of distinct sources.
        """
        sources = {item['source'] for item in package_data}
        total_sources = len(sources)
        high_confidence_count = len(sources & self.high_confidence_sources)

        if high_confidence_count:
            level = "high"
            quality_score = 0.8 + 0.2 * min((total_sources - 1) / 4, 1.0)
        elif total_sources >= 2:
            level = "medium"
            quality_score = 0.5 + 0.19 * min((total_sources - 2) / 3, 1.0)
        else:
            level = "low"
            quality_score = 0.3

        return {
            'quality_score': round(quality_score, 2),
            'level': level,
            'high_confidence_count': high_confidence_count,
            'total_count': total_sources
        }
    
    def _merge_versions(self, package_data: List[Dict]) -> List[str]:
        """合并包版本信息 - OSV 优先级最高"""
        # 优先级：OSV > GitHub > SnykDB > 其他
        source_priority = {'osv': 1, 'github': 2, 'snykdb': 3}

        # 按优先级分组收集版本
        priority_versions = {}  # {priority: set of versions}

        for item in package_data:
            source = item.get('source', '').lower()
            priority = source_priority.get(source, 999)

            if priority not in priority_versions:
                priority_versions[priority] = set()

            versions = item['original_result'].get('Package Version', [])
            if isinstance(versions, str) and versions:
                priority_versions[priority].add(versions.strip())
            elif isinstance(versions, list):
                for version in versions:
                    if version and isinstance(version, str):
                        priority_versions[priority].add(version.strip())

        # 如果有高优先级来源（OSV/GitHub/SnykDB），使用最高优先级的版本
        if priority_versions:
            min_priority = min(priority_versions.keys())
            if min_priority <= 3:  # 有 OSV/GitHub/SnykDB 数据
                filtered_versions = [v for v in priority_versions[min_priority] if v and v.strip()]
                return sorted(filtered_versions)

        # 否则合并所有版本
        all_versions = set()
        for versions_set in priority_versions.values():
            all_versions.update(versions_set)

        filtered_versions = [v for v in all_versions if v and v.strip()]
        return sorted(filtered_versions)
    
    def _extract_repository_urls_as_list(self, package_data: List[Dict]) -> List[str]:
        """提取所有仓库URL作为列表"""
        repository_urls = set()
        
        for item in package_data:
            result = item['original_result']
            repo_url = result.get('Repository URL') or result.get('URL')
            if repo_url:
                if isinstance(repo_url, list):
                    repository_urls.update(repo_url)
                elif isinstance(repo_url, str) and repo_url != "":
                    repository_urls.add(repo_url)
        
        return list(repository_urls)
    
    def _normalize_date(self, date_str):
        """Normalize date to ISO format. Returns None for invalid/missing dates."""
        if not date_str or date_str == "None":
            return None

        try:
            if '/' in date_str:
                parts = date_str.split('/')
                if len(parts) == 3:
                    month, day, year = parts
                    return f"{year}-{month.zfill(2)}-{day.zfill(2)}T00:00:00Z"
            elif '-' in date_str and 'T' not in date_str:
                return f"{date_str}T00:00:00Z"
            elif 'T' in date_str:
                return date_str if date_str.endswith('Z') else f"{date_str}Z"
        except Exception:
            pass

        import re
        if re.match(r'^\d{4}-\d{2}-\d{2}', str(date_str)):
            return str(date_str)

        return None
    
    def _merge_references(self, package_data: List[Dict]) -> List[Dict]:
        """合并引用链接 - 兼容 OSV 对象数组格式"""
        references = []
        seen_urls = set()

        for item in package_data:
            result = item['original_result']
            source = item['source']

            # 添加源链接
            if item['url'] and item['url'] not in seen_urls:
                references.append({
                    "url": item['url'],
                    "type": source
                })
                seen_urls.add(item['url'])

            # 添加result中的References
            refs = result.get('References', [])
            if isinstance(refs, str) and refs:
                # 字符串格式
                if refs not in seen_urls:
                    references.append({
                        "url": refs,
                        "type": "reference"
                    })
                    seen_urls.add(refs)
            elif isinstance(refs, list):
                for ref in refs:
                    if isinstance(ref, dict):
                        # OSV 对象数组格式: {"type":"WEB","url":"..."}
                        url = ref.get('url', '')
                        ref_type = ref.get('type', 'reference').lower()
                        if url and url not in seen_urls:
                            references.append({
                                "url": url,
                                "type": ref_type
                            })
                            seen_urls.add(url)
                    elif isinstance(ref, str) and ref:
                        # 字符串格式
                        if ref not in seen_urls:
                            references.append({
                                "url": ref,
                                "type": "reference"
                            })
                            seen_urls.add(ref)

        return references
    
    def _merge_field_values(self, package_data: List[Dict], field_type: str, single_value: bool = False) -> Any:
        """合并字段值 - 只合并非空值，兼容对象数组格式"""
        all_values = set()
        field_names = self.field_mappings.get(field_type, [])

        for item in package_data:
            result = item['original_result']
            for field_name in field_names:
                value = result.get(field_name)
                # 只处理非空值
                if value and value != "" and value != []:
                    if isinstance(value, list):
                        for v in value:
                            if not v or v == "":
                                continue
                            if isinstance(v, dict):
                                # 对象格式：提取关键字段或转字符串
                                extracted = v.get('name') or v.get('url') or v.get('value') or str(v)
                                if extracted:
                                    all_values.add(extracted)
                            elif isinstance(v, str):
                                all_values.add(v)
                            else:
                                all_values.add(str(v))
                    elif isinstance(value, dict):
                        # 单个对象
                        extracted = value.get('name') or value.get('url') or value.get('value') or str(value)
                        if extracted:
                            all_values.add(extracted)
                    else:
                        all_values.add(value)

        values_list = list(all_values)

        if single_value:
            return values_list[0] if values_list else ""
        else:
            return values_list
    
    def _merge_ioc(self, package_data: List[Dict]) -> List[str]:
        """合并威胁指标"""
        all_iocs = set()
        
        for item in package_data:
            result = item['original_result']
            iocs = result.get('Indicators of Compromise', [])
            
            if isinstance(iocs, list):
                for ioc in iocs:
                    if isinstance(ioc, str):
                        all_iocs.add(ioc.strip())
                    elif isinstance(ioc, dict):
                        # 如果是字典，转换为字符串表示
                        all_iocs.add(str(ioc))
            elif isinstance(iocs, str):
                all_iocs.add(iocs.strip())
            elif isinstance(iocs, dict):
                # 如果是字典，转换为字符串表示
                all_iocs.add(str(iocs))
        
        return list(all_iocs)
    
    def _merge_fix_method_with_default(self, package_data: List[Dict]) -> str:
        """合并修复方法，为非 SnykDB 来源设置默认值"""
        fix_method_fields = self.field_mappings.get('fix_method', [])
        
        for item in package_data:
            result = item['original_result']
            source = item.get('source', '').lower()
            
            # 只有 SnykDB 来源才可能有真实的 Fix Method
            if source == 'snykdb':
                for field_name in fix_method_fields:
                    fix_method = result.get(field_name)
                    if fix_method and fix_method != "":
                        return fix_method
        
        # 如果没有找到 SnykDB 的 Fix Method，返回默认值
        return "Remove this malicious package from project"
    
    def save_merged_results(self, merged_results: List[Dict]) -> int:
        """Save merged results. Only items that passed the incremental filter
        (i.e., have new source data) are in merged_results."""
        if not merged_results:
            print("No packages to update.")
            return 0

        try:
            collection = self.db["intelliradar_threat"]

            inserted_count = 0
            updated_count = 0
            current_time = datetime.utcnow().isoformat() + "Z"

            for merged_item in merged_results:
                package_name = merged_item['package_name']
                package_manager = merged_item['package_manager']

                existing_record = collection.find_one({
                    'package_name': package_name,
                    'package_manager': package_manager
                })

                if existing_record:
                    # Preserve id and created_at, update last_updated
                    merged_item['id'] = existing_record.get('id', merged_item.get('id'))
                    merged_item['metadata']['created_at'] = (
                        existing_record.get('metadata', {}).get('created_at') or current_time
                    )
                    merged_item['metadata']['last_updated'] = current_time
                    merged_item['credit']['collected_at'] = current_time

                    merged_item.pop('_id', None)
                    collection.update_one(
                        {'package_name': package_name, 'package_manager': package_manager},
                        {'$set': merged_item}
                    )
                    updated_count += 1
                else:
                    merged_item['metadata']['created_at'] = current_time
                    merged_item['metadata']['last_updated'] = current_time
                    merged_item['credit']['collected_at'] = current_time

                    collection.insert_one(merged_item)
                    inserted_count += 1

            print(f"\n{'='*60}")
            print(f"Merge results")
            print(f"{'='*60}")
            print(f"  New packages: {inserted_count}")
            print(f"  Updated packages: {updated_count}")
            print(f"  Total processed: {inserted_count + updated_count}")
            print(f"{'='*60}")

            return inserted_count + updated_count

        except Exception as e:
            print(f"Error saving merged results: {e}")
            return 0
