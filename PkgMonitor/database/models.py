from dataclasses import dataclass
from typing import Dict, Optional
from datetime import datetime


@dataclass
class PackageInfo:
    package_name: str
    version: str
    download_link: str
    publish_time: str
    source_type: str = "release"
    metadata: Optional[Dict] = None


@dataclass
class DetectionResult:
    package_name: str
    version: str
    tool_name: str
    result: int
    report: str
    metadata: Optional[Dict] = None


@dataclass
class MonitorLog:
    monitor_type: str
    status: str
    message: str
    metadata: Optional[Dict] = None

