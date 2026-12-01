#!/usr/bin/env python3
"""Ping every proxy in proxies.txt through it and print the exit IP."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Iterable

import requests


def iter_proxy_lines(path: Path) -> Iterable[tuple[str, str]]:
    """Yield (raw_line, normalized_url) pairs from a UTF-8 proxy list file."""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        url = line if "://" in line else f"http://{line}"
        yield line, url


def check_proxy(url: str, timeout: float = 15.0) -> str:
    """Return the exit IP reported by api.ipify.org through the given proxy."""
    try:
        r = requests.get(
            "https://api.ipify.org?format=json",
            proxies={"http": url, "https": url},
            timeout=timeout,
        )
    except requests.exceptions.InvalidSchema as e:
        if "SOCKS" in str(e).upper():
            raise RuntimeError("SOCKS proxy requires PySocks: pip install PySocks") from e
        raise
    r.raise_for_status()
    data = r.json()
    ip = data.get("ip")
    if not ip:
        raise ValueError(f"unexpected response payload: {data}")
    return str(ip)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    f = Path(args[0] if args else "proxies.txt")
    if not f.is_file():
        sys.exit(f"{f} not found")

    ok = 0
    total = 0
    for line, url in iter_proxy_lines(f):
        total += 1
        try:
            ip = check_proxy(url)
            ok += 1
            print(f"OK   {line}  ->  {ip}")
        except Exception as e:
            print(f"FAIL {line}  ->  {type(e).__name__}: {str(e)[:100]}")
    print(f"summary: {ok}/{total} reachable")
    return 0 if ok == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
