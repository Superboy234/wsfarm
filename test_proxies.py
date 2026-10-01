#!/usr/bin/env python3
"""Ping every proxy in proxies.txt through it and print the exit IP. Run on your VPS."""
import sys
from pathlib import Path
import requests

f = Path(sys.argv[1] if len(sys.argv) > 1 else "proxies.txt")
if not f.exists():
    sys.exit(f"{f} not found")
for line in f.read_text().splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    url = line if "://" in line else f"http://{line}"
    try:
        r = requests.get("https://api.ipify.org?format=json", proxies={"http": url, "https": url}, timeout=15)
        print(f"OK   {line}  ->  {r.json().get('ip')}")
    except Exception as e:
        print(f"FAIL {line}  ->  {type(e).__name__}: {str(e)[:60]}")
