#!/usr/bin/env python3
"""
Test PyGuard API with proteus-analyzer package

This script tests the PyGuard detection API with the proteus-analyzer package
and saves the results to a JSON file.

Usage: python test_pyguard_proteus.py
Location: /home/dev/MaliVerse/Database/backups/
"""

import requests
import json
import time
from datetime import datetime
from pathlib import Path

# PyGuard API configuration
PYGUARD_API_URL = "http://localhost:8001"

# Package information
PACKAGE_NAME = "donotinstall"
PACKAGE_VERSION = "1.0"

# Host paths (where this script sees the files)
HOST_COMPRESSED_PATH = "/home/dev/MaliVerse/Packages/Monitor/releasepkgs/donotinstall/1.0/donotinstall-1.0.tar.gz"
HOST_UNZIPPED_PATH = "/home/dev/MaliVerse/Packages/Monitor/unzip/donotinstall/1.0/donotinstall-1.0"

# Docker container paths (PyGuard container perspective)
# Host ./Packages -> PyGuard container /app/pyguard/packages
PYGUARD_COMPRESSED_PATH = "/app/pyguard/packages/Monitor/releasepkgs/donotinstall/1.0/donotinstall-1.0.tar.gz"
PYGUARD_UNZIPPED_PATH = "/app/pyguard/packages/Monitor/unzip/donotinstall/1.0/donotinstall-1.0"

# Output file for results
OUTPUT_FILE = "/home/dev/MaliVerse/Database/backups/test_results_donotinstall.json"


def check_pyguard_health():
    """Check if PyGuard API is available"""
    try:
        print("Checking PyGuard API health...")
        response = requests.get(f"{PYGUARD_API_URL}/health", timeout=30)
        if response.status_code == 200:
            health_data = response.json()
            print(f"✅ PyGuard API is healthy")
            print(f"   Status: {health_data.get('status')}")
            print(f"   Version: {health_data.get('version')}")
            return True
        else:
            print(f"❌ PyGuard API returned status {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Failed to connect to PyGuard API: {e}")
        return False


def test_package_detection():
    """Test PyGuard detection API with proteus-analyzer package"""
    
    # Check health first
    if not check_pyguard_health():
        print("\n⚠️  PyGuard API is not available. Please ensure the PyGuard container is running.")
        print("   Try: docker-compose ps")
        return None
    
    print("\n" + "="*70)
    print("Testing PyGuard Detection API")
    print("="*70)
    print(f"Package: {PACKAGE_NAME} v{PACKAGE_VERSION}")
    print(f"Compressed path (PyGuard): {PYGUARD_COMPRESSED_PATH}")
    print(f"Unzipped path (PyGuard):   {PYGUARD_UNZIPPED_PATH}")
    print("="*70)
    
    # Prepare request data
    request_data = {
        "package_path": PYGUARD_UNZIPPED_PATH,
        "compressed_path": PYGUARD_COMPRESSED_PATH,
        "package_name": PACKAGE_NAME,
        "version": PACKAGE_VERSION
    }
    
    print("\n📤 Sending detection request...")
    print(f"Request data: {json.dumps(request_data, indent=2)}")
    
    try:
        start_time = time.time()
        
        # Send POST request to PyGuard API
        response = requests.post(
            f"{PYGUARD_API_URL}/detect",
            json=request_data,
            timeout=600  # 10 minutes timeout
        )
        
        elapsed_time = time.time() - start_time
        
        print(f"\n📥 Received response (HTTP {response.status_code}) in {elapsed_time:.2f}s")
        
        if response.status_code != 200:
            print(f"❌ Request failed with status {response.status_code}")
            print(f"Response: {response.text}")
            return None
        
        # Parse response - get complete raw output
        result = response.json()
        
        print("\n✅ Detection API call completed successfully")
        print(f"   Response received in {elapsed_time:.2f}s")
        
        return result
        
    except requests.Timeout:
        print(f"\n❌ Request timeout after 600s")
        return None
    except Exception as e:
        print(f"\n❌ Request failed: {e}")
        import traceback
        traceback.print_exc()
        return None


def save_results(result_data):
    """Save complete raw results to JSON file - no parsing or modification"""
    if result_data is None:
        print("\n⚠️  No results to save")
        return
    
    try:
        print(f"\n💾 Saving complete raw results to: {OUTPUT_FILE}")
        
        # Save the complete raw output from PyGuard API without any modification
        with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
            json.dump(result_data, f, indent=2, ensure_ascii=False)
        
        # Get file size
        file_size = Path(OUTPUT_FILE).stat().st_size
        print(f"✅ Complete PyGuard output saved successfully")
        print(f"   File: {OUTPUT_FILE}")
        print(f"   Size: {file_size:,} bytes ({file_size/1024:.2f} KB)")
        
    except Exception as e:
        print(f"❌ Failed to save results: {e}")


def main():
    """Main function"""
    print("="*70)
    print("PyGuard API Test - donotinstall")
    print("="*70)
    print(f"Test started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Run detection test
    result = test_package_detection()
    
    # Save results
    save_results(result)
    
    print("\n" + "="*70)
    print("Test completed")
    print("="*70)
    
    if result:
        print(f"\n📊 Complete PyGuard raw output saved to: {OUTPUT_FILE}")
        return 0
    else:
        print("\n❌ Test failed - No response from API")
        return 1


if __name__ == '__main__':
    import sys
    sys.exit(main())

