#!/usr/bin/env python3
"""
将 test_results_donotinstall.json 的数据写入到 MongoDB 数据库
写入到 pyguard_threats 和 pyguard_details 两个表中
"""

import json
import sys
import os
from datetime import datetime
from pymongo import MongoClient
import hashlib

# MongoDB 连接配置
MONGODB_HOST = "100.114.174.8"
MONGODB_PORT = 27017
DATABASE_NAME = "intelliradar"


def generate_package_id(package_name: str, version: str, package_manager: str, detection_time: str) -> str:
    """
    生成唯一的包ID
    格式: PG-{YYYYMMDD}-{package_manager}-{hash8}
    """
    try:
        if 'T' in detection_time:
            date_part = detection_time.split('T')[0]
        else:
            date_part = detection_time.split(' ')[0]
        date_formatted = date_part.replace('-', '')
    except:
        date_formatted = datetime.utcnow().strftime("%Y%m%d")
    
    # 生成hash
    package_key = f"{package_name}:{version}"
    package_hash = hashlib.md5(package_key.encode()).hexdigest()[:8]
    
    return f"PG-{date_formatted}-{package_manager}-{package_hash}"


def insert_to_database(json_file_path: str):
    """
    读取JSON文件并插入到数据库
    """
    # 读取JSON文件
    print(f"读取JSON文件: {json_file_path}")
    with open(json_file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    # 提取基本信息
    package_name = data.get('package_name')
    version = data.get('version')
    package_manager = "pypi"  # 默认为 pypi
    success = data.get('success', False)
    results = data.get('results', {})
    
    print(f"\n包信息:")
    print(f"  - 包名: {package_name}")
    print(f"  - 版本: {version}")
    print(f"  - 包管理器: {package_manager}")
    print(f"  - 检测成功: {success}")
    print(f"  - 检测工具数: {len(results)}")
    
    # 连接数据库
    print(f"\n连接数据库: {MONGODB_HOST}:{MONGODB_PORT}/{DATABASE_NAME}")
    client = MongoClient(MONGODB_HOST, MONGODB_PORT)
    db = client[DATABASE_NAME]
    threats_collection = db['pyguard_threats']
    details_collection = db['pyguard_details']
    
    # 生成检测时间和包ID
    detection_time = datetime.utcnow().isoformat()
    package_id = generate_package_id(package_name, version, package_manager, detection_time)
    
    print(f"\n生成包ID: {package_id}")
    
    # 计算检测结果统计
    detection_results = {}
    malicious_tool_count = 0
    benign_tool_count = 0
    timeout_tool_count = 0
    error_tool_count = 0
    total_tool_count = 0
    execution_times = {}
    
    for tool_name, tool_result in results.items():
        flag = tool_result.get('flag', 3)  # 默认为 error
        execution_time = tool_result.get('execution_time', 0)
        
        # 统计各类结果
        if flag == 1:  # malicious
            malicious_tool_count += 1
        elif flag == 0:  # benign
            benign_tool_count += 1
        elif flag == 2:  # timeout
            timeout_tool_count += 1
        elif flag == 3:  # error
            error_tool_count += 1
        
        total_tool_count += 1
        detection_results[tool_name] = flag
        execution_times[tool_name] = execution_time
    
    # 确定总体检测标志
    if malicious_tool_count > 0:
        detection_flag = "malicious"
    elif timeout_tool_count > 0 and malicious_tool_count == 0:
        detection_flag = "timeout"
    elif error_tool_count == total_tool_count:
        detection_flag = "error"
    else:
        detection_flag = "benign"
    
    # 计算风险分数 (malicious工具数/总工具数 * 100)
    risk_score = int((malicious_tool_count / total_tool_count * 100) if total_tool_count > 0 else 0)
    
    print(f"\n检测结果统计:")
    print(f"  - 检测标志: {detection_flag}")
    print(f"  - 恶意工具数: {malicious_tool_count}")
    print(f"  - 良性工具数: {benign_tool_count}")
    print(f"  - 超时工具数: {timeout_tool_count}")
    print(f"  - 错误工具数: {error_tool_count}")
    print(f"  - 总工具数: {total_tool_count}")
    print(f"  - 风险分数: {risk_score}")
    
    # 1. 构建 pyguard_threats 文档
    threat_doc = {
        "id": package_id,
        "package_name": package_name,
        "version": version,
        "package_manager": package_manager,
        "download_link": None,  # JSON中没有这些信息
        "author": None,
        "description": "this is malicious package do not install this.",  # 从setup.py中提取
        "publish_time": None,
        "download_time": None,
        "local_path": None,
        "unzip_path": None,
        "detection_flag": detection_flag,
        "detection_results": detection_results,
        "malicious_tool_count": malicious_tool_count,
        "benign_tool_count": benign_tool_count,
        "timeout_tool_count": timeout_tool_count,
        "error_tool_count": error_tool_count,
        "total_tool_count": total_tool_count,
        "risk_score": risk_score,
        "detection_source": "manual_test",
        "execution_times": execution_times,
        "detection_time": detection_time,
        "created_at": detection_time,
        "updated_at": detection_time
    }
    
    # 检查是否已存在
    existing_threat = threats_collection.find_one({
        "package_name": package_name,
        "version": version,
        "package_manager": package_manager
    })
    
    if existing_threat:
        print(f"\n更新已存在的 pyguard_threats 记录")
        threat_doc["updated_at"] = detection_time
        threats_collection.update_one(
            {"package_name": package_name, "version": version, "package_manager": package_manager},
            {"$set": threat_doc}
        )
        print(f"  ✓ 更新成功")
    else:
        print(f"\n插入新的 pyguard_threats 记录")
        result = threats_collection.insert_one(threat_doc)
        print(f"  ✓ 插入成功, _id: {result.inserted_id}")
    
    # 2. 构建并插入 pyguard_details 文档（每个工具一个文档）
    print(f"\n插入 pyguard_details 记录:")
    detail_count = 0
    
    for tool_name, tool_result in results.items():
        flag = tool_result.get('flag', 3)
        report = tool_result.get('report', '')
        execution_time = tool_result.get('execution_time', 0)
        
        detail_doc = {
            "package_name": package_name,
            "version": version,
            "tool_name": tool_name,
            "result": flag,
            "report": report,
            "id": package_id,  # 关联到 threats 表的 id
            "detection_time": detection_time,
            "metadata": {
                "execution_time": execution_time
            },
            "created_at": detection_time
        }
        
        # 检查是否已存在相同的记录
        existing_detail = details_collection.find_one({
            "package_name": package_name,
            "version": version,
            "tool_name": tool_name
        })
        
        if existing_detail:
            # 更新已存在的记录
            details_collection.update_one(
                {"package_name": package_name, "version": version, "tool_name": tool_name},
                {"$set": detail_doc}
            )
            print(f"  ✓ 更新 {tool_name} (result={flag})")
        else:
            # 插入新记录
            result = details_collection.insert_one(detail_doc)
            print(f"  ✓ 插入 {tool_name} (result={flag}, _id={result.inserted_id})")
        
        detail_count += 1
    
    print(f"\n总结:")
    print(f"  ✓ 成功写入 1 条 pyguard_threats 记录")
    print(f"  ✓ 成功写入 {detail_count} 条 pyguard_details 记录")
    print(f"  ✓ 包ID: {package_id}")
    
    # 关闭连接
    client.close()
    print(f"\n数据库连接已关闭")


def main():
    """主函数"""
    json_file = "/home/dev/MaliVerse/Database/backups/test_results_donotinstall.json"
    
    if not os.path.exists(json_file):
        print(f"错误: 文件不存在 - {json_file}")
        sys.exit(1)
    
    try:
        insert_to_database(json_file)
        print(f"\n✓ 完成！数据已成功写入数据库")
    except Exception as e:
        print(f"\n✗ 错误: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()

