#!/usr/bin/env python3
"""
Proxy connectivity, latency, and IP purity inspector with persistent local cache.

Checks:
  1. Concurrent connectivity, exit IP, and RTT latency via api.ipify.org
  2. Batched IP purity lookup via ip-api.com + proxycheck.io (no API key needed)
  3. Deduplicated 24h local JSON cache (ip_purity_cache.json) to avoid redundant API queries
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

import requests

DEFAULT_CACHE_PATH = Path(__file__).resolve().with_name("ip_purity_cache.json")
DEFAULT_ENV_PATH = Path(__file__).resolve().with_name(".env")
DEFAULT_CACHE_TTL_SECONDS = 24 * 3600
DEFAULT_PROBE_TIMEOUT = 8.0
DEFAULT_API_TIMEOUT = 12.0
DEFAULT_WORKERS = 24
IPIFY_PROBE_URL = "http://api.ipify.org?format=json"


def load_dotenv(env_path: Path = DEFAULT_ENV_PATH) -> None:
    """Load KEY=VALUE pairs from .env without overriding existing environment variables."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ.setdefault(key, value)


def parse_abuseipdb_keys(raw: str | None = None) -> list[str]:
    """Parse one or more AbuseIPDB API keys separated by commas, newlines, semicolons, or spaces."""
    sources: list[str] = []
    if raw is not None:
        sources.append(raw)
    else:
        for env_name in ("ABUSEIPDB_API_KEYS", "ABUSEIPDB_API_KEY"):
            val = os.environ.get(env_name, "").strip()
            if val:
                sources.append(val)
    keys: list[str] = []
    seen: set[str] = set()
    for blob in sources:
        for token in re.split(r"[\s,;]+", blob):
            k = token.strip()
            if len(k) >= 16 and k not in seen:
                seen.add(k)
                keys.append(k)
    return keys


class AbuseIPDBKeyRing:
    """Thread-safe round-robin AbuseIPDB key rotator with automatic 429/401 failover."""

    def __init__(self, keys: list[str]) -> None:
        self._keys = [k.strip() for k in keys if k.strip()]
        self._exhausted: set[str] = set()
        self._cursor = 0
        self._lock = threading.Lock()

    def available_count(self) -> int:
        with self._lock:
            return sum(1 for k in self._keys if k not in self._exhausted)

    def next_key(self) -> str | None:
        with self._lock:
            n = len(self._keys)
            for _ in range(n):
                k = self._keys[self._cursor % n]
                self._cursor += 1
                if k not in self._exhausted:
                    return k
            return None

    def mark_exhausted(self, key: str) -> None:
        with self._lock:
            self._exhausted.add(key)


def _looks_like_host(token: str) -> bool:
    return bool(token) and "@" not in token and ("." in token or token.lower() == "localhost")


def normalize_proxy_url(raw: str) -> str:
    """Normalize proxy strings including host:port:user:pass and user:pass:host:port."""
    text = raw.strip()
    explicit_scheme = "://" in text
    scheme = "http"
    rest = text
    if explicit_scheme:
        scheme, rest = text.split("://", 1)
        scheme = scheme.strip().lower()
    if "[" not in rest:
        parts = rest.split(":", 3)
        if (
            len(parts) == 4
            and _looks_like_host(parts[0])
            and parts[1].isdigit()
            and parts[2]
            and "@" not in parts[2]
            and parts[3]
        ):
            port_num = int(parts[1])
            if 1 <= port_num <= 65535:
                out_scheme = scheme if explicit_scheme else (
                    "socks5" if (port_num == 1080 or "socks" in parts[0].lower()) else "http"
                )
                return f"{out_scheme}://{quote(parts[2], safe='')}:{quote(parts[3], safe='')}@{parts[0]}:{port_num}"
        rparts = rest.rsplit(":", 3)
        if (
            len(rparts) == 4
            and rparts[0]
            and rparts[1]
            and _looks_like_host(rparts[2])
            and rparts[3].isdigit()
        ):
            port_num = int(rparts[3])
            if 1 <= port_num <= 65535:
                out_scheme = scheme if explicit_scheme else (
                    "socks5" if (port_num == 1080 or "socks" in rparts[2].lower()) else "http"
                )
                return f"{out_scheme}://{quote(rparts[0], safe='')}:{quote(rparts[1], safe='')}@{rparts[2]}:{port_num}"
    return text if explicit_scheme else f"http://{text}"


def iter_proxy_lines(path: Path) -> Iterable[tuple[str, str]]:
    """Yield (raw_line, normalized_url) pairs from a UTF-8 proxy list file."""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        yield line, normalize_proxy_url(line)


# ----------------------------------------------------------------------------
# Purity grading & local TTL cache
# ----------------------------------------------------------------------------
def compute_purity_grade(
    risk: int | None,
    hosting: bool | None,
    proxy_flag: bool | None,
    pc_proxy: str | None,
    *,
    abuse_score: int | None = None,
    abuse_reports: int | None = None,
    abuse_is_tor: bool | None = None,
) -> str:
    """Return 'Clean', 'Low Risk', 'Medium', 'High Risk', or 'Unknown'.

    When AbuseIPDB per-IP telemetry is available, prioritize its actual recent abuse
    confidence score over subnet-wide static datacenter/VPN scores.
    """
    is_flagged_proxy = bool(proxy_flag) or (str(pc_proxy or "").lower() == "yes")

    if abuse_score is not None:
        if abuse_is_tor or abuse_score >= 50:
            return "High Risk"
        if abuse_score >= 10 or (abuse_reports is not None and abuse_reports >= 5):
            return "Medium"
        if not hosting and not is_flagged_proxy:
            return "Clean"
        return "Low Risk"

    if risk is not None:
        if risk >= 66:
            return "High Risk"
        if risk <= 25 and not hosting and not is_flagged_proxy:
            return "Clean"
        return "Medium"
    if hosting is None and proxy_flag is None and not pc_proxy:
        return "Unknown"
    if not hosting and not is_flagged_proxy:
        return "Clean"
    if hosting and is_flagged_proxy:
        return "High Risk"
    return "Medium"


class IpPurityCache:
    """Persistent JSON cache keyed by exit IP with TTL expiration."""

    def __init__(self, path: Path = DEFAULT_CACHE_PATH, ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS) -> None:
        self.path = path
        self.ttl_seconds = ttl_seconds
        self._data: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._data = {k: v for k, v in raw.items() if isinstance(v, dict)}
        except Exception:
            self._data = {}

    def get(self, ip: str, now: float | None = None) -> dict[str, Any] | None:
        rec = self._data.get(ip)
        if not rec:
            return None
        checked_at = rec.get("checked_at")
        if not isinstance(checked_at, (int, float)):
            return None
        current = time.time() if now is None else now
        if current - checked_at > self.ttl_seconds:
            return None
        return dict(rec)

    def put_many(self, records: dict[str, dict[str, Any]], now: float | None = None) -> None:
        ts = time.time() if now is None else now
        for ip, rec in records.items():
            copied = dict(rec)
            copied["checked_at"] = ts
            self._data[ip] = copied

    def clear(self) -> None:
        self._data.clear()
        if self.path.exists():
            self.path.unlink(missing_ok=True)

    def size(self) -> int:
        now = time.time()
        return sum(
            1
            for rec in self._data.values()
            if isinstance(rec.get("checked_at"), (int, float))
            and (now - rec["checked_at"] <= self.ttl_seconds)
        )

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._data, indent=2, ensure_ascii=False)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=str(self.path.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.write("\n")
            os.replace(tmp_path, self.path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise


def _chunked(items: list[str], size: int) -> Iterable[list[str]]:
    for idx in range(0, len(items), size):
        yield items[idx : idx + size]


def _query_abuseipdb_one(
    ip: str,
    ring: AbuseIPDBKeyRing,
    *,
    session: Any = None,
    timeout: float = 15.0,
    max_age_days: int = 30,
) -> dict[str, Any] | None:
    """Query AbuseIPDB v2 for a single IP with automatic key rotation on quota/auth errors."""
    sess = session or requests
    for _ in range(max(1, ring.available_count())):
        key = ring.next_key()
        if not key:
            return None
        try:
            r = sess.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": str(max_age_days)},
                headers={"Key": key, "Accept": "application/json"},
                timeout=timeout,
            )
            if r.status_code in (401, 403, 429):
                ring.mark_exhausted(key)
                continue
            r.raise_for_status()
            payload = r.json() or {}
            data = payload.get("data")
            if isinstance(data, dict):
                return data
            return None
        except Exception:
            return None
    return None


def _query_abuseipdb_batch(
    ips: list[str],
    keys: list[str],
    *,
    session: Any = None,
    timeout: float = DEFAULT_API_TIMEOUT,
    max_age_days: int = 30,
) -> dict[str, dict[str, Any]]:
    if not ips or not keys:
        return {}
    ring = AbuseIPDBKeyRing(keys)
    out: dict[str, dict[str, Any]] = {}
    if session is not None or len(ips) == 1:
        for ip in ips:
            data = _query_abuseipdb_one(ip, ring, session=session, timeout=timeout, max_age_days=max_age_days)
            if data is not None:
                out[ip] = data
        return out

    # Thread-local keep-alive Session avoids repeated TLS handshakes to api.abuseipdb.com
    tls_local = threading.local()

    def _worker(ip: str) -> tuple[str, dict[str, Any] | None]:
        sess = getattr(tls_local, "session", None)
        if sess is None:
            sess = requests.Session()
            tls_local.session = sess
        return ip, _query_abuseipdb_one(ip, ring, session=sess, timeout=timeout, max_age_days=max_age_days)

    workers = min(10, len(ips))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_worker, ip) for ip in ips]
        for fut in as_completed(futs):
            ip, data = fut.result()
            if data is not None:
                out[ip] = data
    return out


def _fetch_ip_api_batch(ips: list[str], *, session: Any = None, timeout: float = DEFAULT_API_TIMEOUT) -> dict[str, dict[str, Any]]:
    sess = session or requests.Session()
    ip_api_map: dict[str, dict[str, Any]] = {}
    for batch in _chunked(ips, 100):
        try:
            r = sess.post(
                "http://ip-api.com/batch?fields=query,status,countryCode,isp,org,hosting,proxy,mobile",
                json=batch,
                timeout=timeout,
            )
            r.raise_for_status()
            payload = r.json()
            if isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict) and item.get("status") == "success" and item.get("query"):
                        ip_api_map[str(item["query"])] = item
        except Exception:
            pass
    return ip_api_map


def _fetch_proxycheck_batch(ips: list[str], *, session: Any = None, timeout: float = DEFAULT_API_TIMEOUT) -> dict[str, dict[str, Any]]:
    sess = session or requests.Session()
    pc_map: dict[str, dict[str, Any]] = {}
    for batch in _chunked(ips, 50):
        try:
            r = sess.get(
                f"https://proxycheck.io/v2/{','.join(batch)}?vpn=1&asn=1&risk=1",
                timeout=timeout,
            )
            r.raise_for_status()
            payload = r.json()
            if isinstance(payload, dict):
                for ip in batch:
                    entry = payload.get(ip)
                    if isinstance(entry, dict):
                        pc_map[ip] = entry
        except Exception:
            pass
    return pc_map


def query_ip_purity(
    ips: list[str],
    cache: IpPurityCache | None = None,
    *,
    force_refresh: bool = False,
    session: Any = None,
    timeout: float = DEFAULT_API_TIMEOUT,
    abuseipdb_keys: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Query IP purity for unique IPs, serving fresh hits from cache to avoid duplicate API calls.

    When no custom session is injected, ip-api.com, proxycheck.io, and AbuseIPDB are queried
    in parallel to minimize total latency.
    """
    unique_ips: list[str] = []
    seen: set[str] = set()
    for ip in ips:
        clean = ip.strip()
        if clean and clean not in seen:
            seen.add(clean)
            unique_ips.append(clean)

    keys = parse_abuseipdb_keys() if abuseipdb_keys is None else [k.strip() for k in abuseipdb_keys if k.strip()]
    want_abuse = bool(keys)

    results: dict[str, dict[str, Any]] = {}
    missing_full: list[str] = []
    backfill_abuse: list[str] = []

    for ip in unique_ips:
        if cache is not None and not force_refresh:
            hit = cache.get(ip)
            if hit is not None:
                if want_abuse and not hit.get("abuse_checked"):
                    results[ip] = hit
                    backfill_abuse.append(ip)
                else:
                    hit["cached"] = True
                    results[ip] = hit
                continue
        missing_full.append(ip)

    if not missing_full and not backfill_abuse:
        return results

    need_abuse_ips = missing_full + backfill_abuse
    ip_api_map: dict[str, dict[str, Any]] = {}
    pc_map: dict[str, dict[str, Any]] = {}
    abuse_map: dict[str, dict[str, Any]] = {}

    if session is not None:
        if missing_full:
            ip_api_map = _fetch_ip_api_batch(missing_full, session=session, timeout=timeout)
            pc_map = _fetch_proxycheck_batch(missing_full, session=session, timeout=timeout)
        if want_abuse and need_abuse_ips:
            abuse_map = _query_abuseipdb_batch(need_abuse_ips, keys, session=session, timeout=timeout)
    else:
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_ip = pool.submit(_fetch_ip_api_batch, missing_full, timeout=timeout) if missing_full else None
            f_pc = pool.submit(_fetch_proxycheck_batch, missing_full, timeout=timeout) if missing_full else None
            f_ab = (
                pool.submit(_query_abuseipdb_batch, need_abuse_ips, keys, timeout=timeout)
                if (want_abuse and need_abuse_ips)
                else None
            )
            if f_ip is not None:
                ip_api_map = f_ip.result()
            if f_pc is not None:
                pc_map = f_pc.result()
            if f_ab is not None:
                abuse_map = f_ab.result()

    fresh_to_cache: dict[str, dict[str, Any]] = {}

    for ip in missing_full:
        a = ip_api_map.get(ip, {})
        b = pc_map.get(ip, {})
        ab = abuse_map.get(ip)

        country = str(a.get("countryCode") or b.get("isocode") or (ab or {}).get("countryCode") or "")
        org = str(a.get("org") or a.get("isp") or b.get("organisation") or b.get("provider") or (ab or {}).get("isp") or "")
        hosting = a.get("hosting") if isinstance(a.get("hosting"), bool) else None
        proxy_flag = a.get("proxy") if isinstance(a.get("proxy"), bool) else None
        mobile = a.get("mobile") if isinstance(a.get("mobile"), bool) else None
        pc_proxy = str(b.get("proxy") or "")
        pc_type = str(b.get("type") or "")
        raw_risk = b.get("risk")
        risk = int(raw_risk) if isinstance(raw_risk, (int, float)) else None
        devices = b.get("devices") if isinstance(b.get("devices"), dict) else {}
        subnet_devices = (
            int(devices["subnet"]) if isinstance(devices.get("subnet"), (int, float)) else None
        )

        abuse_score = int(ab["abuseConfidenceScore"]) if ab and isinstance(ab.get("abuseConfidenceScore"), (int, float)) else None
        abuse_reports = int(ab["totalReports"]) if ab and isinstance(ab.get("totalReports"), (int, float)) else None
        abuse_users = int(ab["numDistinctUsers"]) if ab and isinstance(ab.get("numDistinctUsers"), (int, float)) else None
        abuse_usage = str(ab.get("usageType") or "") if ab else ""
        raw_last = str(ab.get("lastReportedAt") or "") if ab else ""
        abuse_last_reported = raw_last[:10] if len(raw_last) >= 10 else raw_last
        abuse_is_tor = bool(ab.get("isTor")) if ab and isinstance(ab.get("isTor"), bool) else None
        abuse_checked = ab is not None

        grade = compute_purity_grade(
            risk,
            hosting,
            proxy_flag,
            pc_proxy,
            abuse_score=abuse_score,
            abuse_reports=abuse_reports,
            abuse_is_tor=abuse_is_tor,
        )

        rec: dict[str, Any] = {
            "country": country,
            "org": org,
            "hosting": hosting,
            "proxy_flag": proxy_flag,
            "mobile": mobile,
            "pc_proxy": pc_proxy,
            "pc_type": pc_type,
            "risk": risk,
            "subnet_devices": subnet_devices,
            "abuse_score": abuse_score,
            "abuse_reports": abuse_reports,
            "abuse_users": abuse_users,
            "abuse_usage": abuse_usage,
            "abuse_last_reported": abuse_last_reported,
            "abuse_is_tor": abuse_is_tor,
            "abuse_checked": abuse_checked,
            "grade": grade,
        }
        if a or b or ab:
            fresh_to_cache[ip] = rec
        rec_out = dict(rec)
        rec_out["cached"] = False
        results[ip] = rec_out

    for ip in backfill_abuse:
        base = dict(results[ip])
        ab = abuse_map.get(ip)
        if ab is not None:
            abuse_score = int(ab["abuseConfidenceScore"]) if isinstance(ab.get("abuseConfidenceScore"), (int, float)) else None
            abuse_reports = int(ab["totalReports"]) if isinstance(ab.get("totalReports"), (int, float)) else None
            abuse_users = int(ab["numDistinctUsers"]) if isinstance(ab.get("numDistinctUsers"), (int, float)) else None
            raw_last = str(ab.get("lastReportedAt") or "")
            abuse_is_tor = bool(ab.get("isTor")) if isinstance(ab.get("isTor"), bool) else None
            base["abuse_score"] = abuse_score
            base["abuse_reports"] = abuse_reports
            base["abuse_users"] = abuse_users
            base["abuse_usage"] = str(ab.get("usageType") or "")
            base["abuse_last_reported"] = raw_last[:10] if len(raw_last) >= 10 else raw_last
            base["abuse_is_tor"] = abuse_is_tor
            base["abuse_checked"] = True
            base["grade"] = compute_purity_grade(
                base.get("risk"),
                base.get("hosting"),
                base.get("proxy_flag"),
                base.get("pc_proxy"),
                abuse_score=abuse_score,
                abuse_reports=abuse_reports,
                abuse_is_tor=abuse_is_tor,
            )
            fresh_to_cache[ip] = base
            rec_out = dict(base)
            rec_out["cached"] = False
            results[ip] = rec_out
        else:
            base["cached"] = True
            results[ip] = base

    if cache is not None and fresh_to_cache:
        cache.put_many(fresh_to_cache)
        cache.save()

    return results


# ----------------------------------------------------------------------------
# Connectivity & full inspection
# ----------------------------------------------------------------------------
@dataclass
class ProxyCheckResult:
    raw_line: str
    normalized_url: str
    reachable: bool
    exit_ip: str | None = None
    latency_ms: int | None = None
    error: str | None = None
    country: str = ""
    org: str = ""
    hosting: bool | None = None
    proxy_flag: bool | None = None
    mobile: bool | None = None
    pc_proxy: str = ""
    pc_type: str = ""
    risk: int | None = None
    subnet_devices: int | None = None
    abuse_score: int | None = None
    abuse_reports: int | None = None
    abuse_users: int | None = None
    abuse_usage: str = ""
    abuse_last_reported: str = ""
    abuse_is_tor: bool | None = None
    abuse_checked: bool = False
    grade: str = "Dead"
    cached: bool = False


def _apply_purity_to_result(rec: ProxyCheckResult, p: dict[str, Any]) -> None:
    rec.country = str(p.get("country") or "")
    rec.org = str(p.get("org") or "")
    rec.hosting = p.get("hosting")
    rec.proxy_flag = p.get("proxy_flag")
    rec.mobile = p.get("mobile")
    rec.pc_proxy = str(p.get("pc_proxy") or "")
    rec.pc_type = str(p.get("pc_type") or "")
    rec.risk = p.get("risk")
    rec.subnet_devices = p.get("subnet_devices")
    rec.abuse_score = p.get("abuse_score")
    rec.abuse_reports = p.get("abuse_reports")
    rec.abuse_users = p.get("abuse_users")
    rec.abuse_usage = str(p.get("abuse_usage") or "")
    rec.abuse_last_reported = str(p.get("abuse_last_reported") or "")
    rec.abuse_is_tor = p.get("abuse_is_tor")
    rec.abuse_checked = bool(p.get("abuse_checked", False))
    rec.grade = str(p.get("grade") or "Unknown")
    rec.cached = bool(p.get("cached", False))


def check_direct_with_latency(timeout: float = DEFAULT_PROBE_TIMEOUT) -> tuple[str, int]:
    """Return (exit_ip, latency_ms) using the local direct connection (e.g., system VPN)."""
    req_timeout = (min(5.0, timeout), timeout)
    t0 = time.perf_counter()
    r = requests.get(IPIFY_PROBE_URL, timeout=req_timeout)
    r.raise_for_status()
    latency_ms = int(round((time.perf_counter() - t0) * 1000))
    data = r.json()
    ip = data.get("ip")
    if not ip:
        raise ValueError(f"unexpected response payload: {data}")
    return str(ip), latency_ms


def inspect_direct(
    *,
    check_purity: bool = True,
    force_refresh: bool = False,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    cache_path: Path = DEFAULT_CACHE_PATH,
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
) -> list[ProxyCheckResult]:
    """Inspect the current local/system-VPN egress IP and its purity (using cache)."""
    try:
        ip, latency = check_direct_with_latency(timeout=timeout)
        rec = ProxyCheckResult(
            raw_line="DIRECT (local / system VPN)",
            normalized_url="direct://local",
            reachable=True,
            exit_ip=ip,
            latency_ms=latency,
            grade="Unknown",
        )
    except Exception as e:
        return [
            ProxyCheckResult(
                raw_line="DIRECT (local / system VPN)",
                normalized_url="direct://local",
                reachable=False,
                error=f"{type(e).__name__}: {str(e)[:120]}",
                grade="Dead",
            )
        ]

    if check_purity and rec.exit_ip:
        cache = IpPurityCache(path=cache_path, ttl_seconds=cache_ttl_seconds)
        purity_map = query_ip_purity([rec.exit_ip], cache=cache, force_refresh=force_refresh)
        p = purity_map.get(rec.exit_ip)
        if p:
            _apply_purity_to_result(rec, p)
    return [rec]


def check_proxy_with_latency(url: str, timeout: float = DEFAULT_PROBE_TIMEOUT) -> tuple[str, int]:
    """Return (exit_ip, latency_ms) reported by api.ipify.org through the given proxy."""
    req_url = f"socks5h://{url[len('socks5://'):]}" if url.lower().startswith("socks5://") else url
    req_timeout = (min(5.0, timeout), timeout)
    t0 = time.perf_counter()
    try:
        r = requests.get(
            IPIFY_PROBE_URL,
            proxies={"http": req_url, "https": req_url},
            timeout=req_timeout,
        )
    except requests.exceptions.InvalidSchema as e:
        if "SOCKS" in str(e).upper():
            raise RuntimeError("SOCKS proxy requires PySocks: pip install PySocks") from e
        raise
    r.raise_for_status()
    latency_ms = int(round((time.perf_counter() - t0) * 1000))
    data = r.json()
    ip = data.get("ip")
    if not ip:
        raise ValueError(f"unexpected response payload: {data}")
    return str(ip), latency_ms


def check_proxy(url: str, timeout: float = DEFAULT_PROBE_TIMEOUT) -> str:
    """Return the exit IP reported by api.ipify.org through the given proxy."""
    ip, _ = check_proxy_with_latency(url, timeout=timeout)
    return ip


def inspect_proxies(
    entries: list[tuple[str, str]],
    *,
    check_purity: bool = True,
    force_refresh: bool = False,
    max_workers: int = DEFAULT_WORKERS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    cache_path: Path = DEFAULT_CACHE_PATH,
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
) -> list[ProxyCheckResult]:
    """Concurrently check proxy connectivity/latency and enrich exit IPs with cached purity data."""
    if not entries:
        return []

    results: list[ProxyCheckResult | None] = [None] * len(entries)

    def _probe(idx: int, raw_line: str, url: str) -> tuple[int, ProxyCheckResult]:
        try:
            ip, latency = check_proxy_with_latency(url, timeout=timeout)
            return idx, ProxyCheckResult(
                raw_line=raw_line,
                normalized_url=url,
                reachable=True,
                exit_ip=ip,
                latency_ms=latency,
                grade="Unknown",
            )
        except Exception as e:
            return idx, ProxyCheckResult(
                raw_line=raw_line,
                normalized_url=url,
                reachable=False,
                error=f"{type(e).__name__}: {str(e)[:120]}",
                grade="Dead",
            )

    worker_count = max(1, min(max_workers, len(entries)))
    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [pool.submit(_probe, i, raw, url) for i, (raw, url) in enumerate(entries)]
        for fut in as_completed(futures):
            idx, rec = fut.result()
            results[idx] = rec

    ordered: list[ProxyCheckResult] = [r for r in results if r is not None]

    if check_purity:
        exit_ips = [r.exit_ip for r in ordered if r.reachable and r.exit_ip]
        if exit_ips:
            cache = IpPurityCache(path=cache_path, ttl_seconds=cache_ttl_seconds)
            purity_map = query_ip_purity(exit_ips, cache=cache, force_refresh=force_refresh)
            for rec in ordered:
                if not rec.reachable or not rec.exit_ip:
                    continue
                p = purity_map.get(rec.exit_ip)
                if p:
                    _apply_purity_to_result(rec, p)

    return ordered


def _format_result_line(rec: ProxyCheckResult) -> str:
    if not rec.reachable:
        return f"FAIL  {rec.raw_line}  ->  {rec.error}"
    abuse_str = (
        f"abuse={rec.abuse_score}%({rec.abuse_reports or 0})"
        if rec.abuse_score is not None
        else f"pc={rec.risk if rec.risk is not None else '-'}"
    )
    src_str = "cache" if rec.cached else "live"
    flags = []
    if rec.hosting:
        flags.append("hosting")
    if rec.proxy_flag or rec.pc_proxy.lower() == "yes":
        flags.append(rec.pc_type or "proxy")
    if rec.mobile:
        flags.append("mobile")
    flag_str = ",".join(flags) if flags else "residential"
    cc = rec.country or "--"
    org = rec.org or "-"
    return (
        f"OK    {rec.exit_ip or '-':15} | {rec.latency_ms or 0:4}ms | {cc:2} | "
        f"{rec.grade:9} | {abuse_str:14} | {flag_str:15} | {src_str:5} | {org}"
    )


def main(argv: list[str] | None = None) -> int:
    load_dotenv()

    ap = argparse.ArgumentParser(description="Check proxy reachability, latency, and IP purity (with cache)")
    ap.add_argument("proxy_file", nargs="?", default="proxies.txt", help="path to proxy list file")
    ap.add_argument("--direct", action="store_true", help="check local direct / system VPN exit IP instead of a proxy file")
    ap.add_argument("--no-purity", action="store_true", help="skip IP purity API lookup")
    ap.add_argument("--force-refresh", action="store_true", help="ignore local IP purity cache")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="concurrent proxy probe threads")
    ap.add_argument("--timeout", type=float, default=DEFAULT_PROBE_TIMEOUT, help="per-proxy probe timeout in seconds")
    ap.add_argument("--cache-file", default=str(DEFAULT_CACHE_PATH), help="local purity cache JSON file")
    ap.add_argument("--json-out", default="", help="write full structured inspection report to JSON file")
    args = ap.parse_args(argv)

    t_start = time.perf_counter()
    abuse_keys = parse_abuseipdb_keys()
    if args.direct:
        print(
            f"checking local direct / system VPN exit IP "
            f"(purity={'off' if args.no_purity else 'on'}, abuseipdb_keys={len(abuse_keys)}, force_refresh={args.force_refresh}) ...",
            flush=True,
        )
        results = inspect_direct(
            check_purity=not args.no_purity,
            force_refresh=args.force_refresh,
            timeout=args.timeout,
            cache_path=Path(args.cache_file),
        )
    else:
        f = Path(args.proxy_file)
        if not f.is_file():
            sys.exit(f"{f} not found")

        entries = list(iter_proxy_lines(f))
        if not entries:
            print(f"no proxies found in {f}", flush=True)
            return 0

        print(
            f"checking {len(entries)} proxy(ies) from {f} "
            f"(workers={args.workers}, timeout={args.timeout:g}s, purity={'off' if args.no_purity else 'on'}, "
            f"abuseipdb_keys={len(abuse_keys)}, force_refresh={args.force_refresh}) ...",
            flush=True,
        )
        results = inspect_proxies(
            entries,
            check_purity=not args.no_purity,
            force_refresh=args.force_refresh,
            max_workers=args.workers,
            timeout=args.timeout,
            cache_path=Path(args.cache_file),
        )

    for rec in results:
        print(_format_result_line(rec), flush=True)

    elapsed = time.perf_counter() - t_start
    ok_count = sum(1 for r in results if r.reachable)
    cached_count = sum(1 for r in results if r.reachable and r.cached)
    live_count = sum(1 for r in results if r.reachable and not r.cached and not args.no_purity)
    clean_count = sum(1 for r in results if r.grade == "Clean")
    low_count = sum(1 for r in results if r.grade == "Low Risk")
    med_count = sum(1 for r in results if r.grade == "Medium")
    high_count = sum(1 for r in results if r.grade == "High Risk")

    print(
        f"summary: {ok_count}/{len(results)} reachable | "
        f"Clean={clean_count} LowRisk={low_count} Medium={med_count} HighRisk={high_count} | "
        f"purity_hits: cache={cached_count} live={live_count} | elapsed={elapsed:.2f}s",
        flush=True,
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps([asdict(r) for r in results], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return 0 if ok_count == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
