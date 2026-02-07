"""
Cascade Tools - Wrapper for backward compatibility
Redirects to DetectionTools which calls PyGuard API
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from detection_tools import DetectionTools


class CascadeToos:
    """
    Backward compatible wrapper for CascadeTools
    Redirects all calls to DetectionTools
    """
    
    def __init__(self):
        self.tools = DetectionTools()
        self.zip_filepath = ""
        self.unzip_path = ""
        self.filename = ""
        self.version = ""
    
    def detect_main(self, type, filename, version, fullpath, unzip_path, package_metadata=None):
        """
        Main detection function - calls PyGuard API via DetectionTools
        
        Args:
            type: Detection type ("release" or "update")
            filename: Package name
            version: Package version
            fullpath: Path to compressed package file
            unzip_path: Path to unzipped package directory
            package_metadata: Package metadata from crawler
        """
        self.zip_filepath = fullpath
        self.unzip_path = unzip_path
        self.filename = filename
        self.version = version
        
        self.tools.detect_main(type, filename, version, fullpath, unzip_path, package_metadata)

