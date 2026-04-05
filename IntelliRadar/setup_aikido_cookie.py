#!/usr/bin/env python3
"""
Setup Aikido auth cookie.
Usage: python setup_aikido_cookie.py <auth_cookie_value>

Get the cookie:
  1. Login to https://app.aikido.dev in your browser
  2. Open DevTools → Application → Cookies → app.aikido.dev
  3. Copy the value of the 'auth' cookie
  4. Run: python setup_aikido_cookie.py eyJ0eXAi...
"""
import sys
import json
import os
import requests

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    
    auth_value = sys.argv[1]
    
    # Test the cookie
    print("Testing cookie...")
    resp = requests.get(
        "https://app.aikido.dev/api/malware/packages?page=0&status=MALWARE",
        cookies={"auth": auth_value},
        headers={"accept": "application/json"},
        timeout=15
    )
    
    if resp.status_code == 200:
        data = resp.json()
        items = data if isinstance(data, list) else data.get("packages", data.get("data", []))
        print(f"SUCCESS! Cookie is valid. Got {len(items)} packages from first page.")
        
        # Save cookie
        config_dir = os.path.join(os.path.dirname(__file__), "configs")
        os.makedirs(config_dir, exist_ok=True)
        cookie_file = os.path.join(config_dir, "aikido_cookies.json")
        with open(cookie_file, "w") as f:
            json.dump({"auth": auth_value}, f)
        print(f"Cookie saved to: {cookie_file}")
        
        # Show sample data
        if items:
            pkg = items[0]
            print(f"\nSample package: {pkg.get('name', '?')} ({pkg.get('ecosystem', '?')})")
    else:
        print(f"FAILED! HTTP {resp.status_code}: {resp.text[:200]}")
        print("Cookie may be expired. Please get a fresh one.")
        sys.exit(1)

if __name__ == "__main__":
    main()
