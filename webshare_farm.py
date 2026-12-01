#!/usr/bin/env python3
"""
Webshare account creator - end to end.

Per account:
  1. generate a fresh Zenvex temp email (UI, auto-randomized prefix)
  2. register on Webshare with email + random (or configured) password
  3. detect + solve reCAPTCHA via captcha.py, inject token, submit
  4. open the activation link from the Zenvex inbox
  5. create an API key with a random label and read the full key

Run:
  pip install -r requirements.txt
  python -m playwright install chromium          # Linux: add --with-deps
  export CAPSOLVER_API_KEY=...                   # or TWOCAPTCHA_API_KEY=...
  python webshare_farm.py --count 5 --out accounts.json
"""
from __future__ import annotations

import argparse
import html
import json
import os
import random
import re
import string
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

try:
    from playwright.sync_api import Browser, Page, TimeoutError as PWTimeout, sync_playwright
except ImportError:
    Browser = Any  # type: ignore
    Page = Any  # type: ignore
    PWTimeout = TimeoutError  # type: ignore
    sync_playwright = None  # type: ignore

# ----------------------------------------------------------------------------
# Config & environment helpers
# ----------------------------------------------------------------------------
REGISTER_URL = "https://dashboard.webshare.io/register?source=login_signup_link"
LOGIN_URL = "https://dashboard.webshare.io/login"
KEYS_URL = "https://dashboard.webshare.io/userapi/keys"
WEBSHARE_PROXY_LIST_API = "https://proxy.webshare.io/api/v2/proxy/list/"
ZENVEX_URL = "https://zenvex.dev/"
MAILTM_API_URL = "https://api.mail.tm"

VALID_MAIL_PROVIDERS = ("mailtm", "manual", "zenvex")
DEFAULT_TYPE_DELAY_MS = 6

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


def get_type_delay_ms() -> int:
    raw = os.environ.get("TYPE_DELAY_MS", "").strip()
    if not raw:
        return DEFAULT_TYPE_DELAY_MS
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_TYPE_DELAY_MS


def load_dotenv(env_path: Path | None = None) -> None:
    """Load simple KEY=VALUE pairs from .env without overriding existing env vars."""
    path = env_path or Path(__file__).with_name(".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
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


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in _TRUE_VALUES:
        return True
    if val in _FALSE_VALUES:
        return False
    return default


def get_proxy_file() -> str:
    return os.environ.get("PROXY_FILE", str(Path(__file__).with_name("proxies.txt"))).strip()


def get_account_password() -> str:
    configured = os.environ.get("WEBSHARE_PASSWORD", "").strip()
    return configured if configured else rand_password()


def get_mail_provider_name(override: str | None = None) -> str:
    raw = (override if override is not None else os.environ.get("MAIL_PROVIDER", "mailtm")).strip().lower()
    if not raw:
        return "mailtm"
    if raw not in VALID_MAIL_PROVIDERS:
        raise ValueError(f"unsupported MAIL_PROVIDER={raw!r}; choose from {', '.join(VALID_MAIL_PROVIDERS)}")
    return raw


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def rand_word(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase, k=n))


def rand_password(n: int = 14) -> str:
    if n < 4:
        raise ValueError("password length must be at least 4")
    symbols = "!@#$%"
    required = [
        random.choice(string.ascii_lowercase),
        random.choice(string.ascii_uppercase),
        random.choice(string.digits),
        random.choice(symbols),
    ]
    alphabet = string.ascii_letters + string.digits + symbols
    rest = random.choices(alphabet, k=n - len(required))
    chars = required + rest
    random.shuffle(chars)
    return "".join(chars)


def human_pause(a: float = 0.6, b: float = 1.6) -> None:
    time.sleep(random.uniform(a, b))


# ----------------------------------------------------------------------------
# Proxies
# ----------------------------------------------------------------------------
def _looks_like_host(token: str) -> bool:
    return bool(token) and "@" not in token and ("." in token or token.lower() == "localhost")


def normalize_proxy_url(raw: str) -> str:
    """Normalize proxy strings into standard URL form.

    Supported shorthand formats:
      - host:port
      - host:port:user:pass
      - user:pass:host:port  (auto-selects socks5:// when port==1080 or host contains 'socks')
      - scheme://user:pass@host:port
    """
    text = raw.strip()
    if not text:
        raise ValueError("empty proxy string")

    explicit_scheme = "://" in text
    scheme = "http"
    rest = text
    if explicit_scheme:
        scheme, rest = text.split("://", 1)
        scheme = scheme.strip().lower()
        if not scheme or not rest:
            raise ValueError(f"invalid proxy URL: {raw!r}")

    if "[" not in rest:
        # 1. host:port:user:pass (port in slot 2)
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

        # 2. user:pass:host:port (port in slot 4)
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


def parse_proxy(raw: str) -> dict[str, str]:
    """Parse a proxy line into Playwright's proxy dict (server/username/password)."""
    url = normalize_proxy_url(raw)
    parsed = urlsplit(url)
    if not parsed.hostname:
        raise ValueError(f"invalid proxy URL: {raw!r}")

    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    server = f"{parsed.scheme}://{host}"
    if parsed.port is not None:
        server = f"{server}:{parsed.port}"

    proxy: dict[str, str] = {"server": server}
    if parsed.username is not None:
        proxy["username"] = unquote(parsed.username)
    if parsed.password is not None:
        proxy["password"] = unquote(parsed.password)
    return proxy


def proxy_host_key(raw: str) -> str:
    """Return normalized lowercase host/IP key for IP-level deduplication."""
    url = normalize_proxy_url(raw)
    parsed = urlsplit(url)
    if parsed.hostname:
        return parsed.hostname.strip().lower()
    return url.strip().lower()


def dedupe_proxy_text_by_ip(text: str) -> tuple[str, int]:
    """Deduplicate proxy lines by host/IP while preserving comments and order.

    Returns (deduped_text, removed_count).
    """
    seen_hosts: set[str] = set()
    kept: list[str] = []
    removed = 0
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s or s.startswith("#"):
            kept.append(raw_line)
            continue
        try:
            key = proxy_host_key(s)
        except ValueError:
            key = s
        if key in seen_hosts:
            removed += 1
            continue
        seen_hosts.add(key)
        kept.append(raw_line)
    out = "\n".join(kept).rstrip()
    return (out + "\n") if out else "", removed


def load_proxies(proxy_file: str | None = None) -> list[dict[str, str]]:
    path_str = get_proxy_file() if proxy_file is None else proxy_file
    if not path_str:
        return []
    path = Path(path_str)
    if not path.is_file():
        return []
    out: list[dict[str, str]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            out.append(parse_proxy(line))
        except ValueError as e:
            log(f"skipping invalid proxy at {path}:{line_no} ({e})")
    return out


# ----------------------------------------------------------------------------
# Temp email providers (mail.tm REST API / manual stdin / legacy Zenvex UI)
# ----------------------------------------------------------------------------
_IGNORED_LINK_RE = re.compile(
    r"(unsubscribe|opt[-_]?out|privacy|terms|twitter\.com|x\.com|facebook\.com|"
    r"linkedin\.com|instagram\.com|youtube\.com|mailto:|tel:|\.(?:png|jpe?g|gif|svg|webp|ico|css|js)(?:\?|$))",
    re.I,
)
_ACTION_ANCHOR_TEXT_RE = re.compile(r"\b(activate|verify|confirm|complete|get started)\b", re.I)


def extract_matching_link(sources: list[str], href_re: str) -> str | None:
    """Extract the best activation/verification URL from HTML or plain-text email bodies.

    Priority:
      1. URL matching href_re directly
      2. <a href="..."> whose visible button/anchor text matches Activate/Verify/Confirm
         (handles SendGrid/tracking click redirect URLs)
      3. First non-ignored deep link or click-tracking redirect URL in the email
    """
    anchor_pattern = re.compile(
        r"""<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""",
        re.I | re.S,
    )
    href_pattern = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
    url_pattern = re.compile(r"""https?://[^\s"'<>()]+""", re.I)
    tag_strip_re = re.compile(r"<[^>]+>")

    anchors: list[tuple[str, str]] = []
    candidates: list[str] = []
    for raw in sources:
        if not raw:
            continue
        unescaped = html.unescape(raw)
        for href, inner in anchor_pattern.findall(unescaped):
            cleaned_href = href.strip().rstrip(".,;)")
            text = re.sub(r"\s+", " ", tag_strip_re.sub(" ", inner)).strip()
            if cleaned_href.lower().startswith(("http://", "https://")):
                anchors.append((cleaned_href, text))
        candidates.extend(href_pattern.findall(unescaped))
        candidates.extend(url_pattern.findall(unescaped))

    cleaned_urls: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        u = c.strip().rstrip(".,;)")
        if u.lower().startswith(("http://", "https://")) and u not in seen:
            seen.add(u)
            cleaned_urls.append(u)

    # 1. Direct regex match on URL
    for u in cleaned_urls:
        if not _IGNORED_LINK_RE.search(u) and re.search(href_re, u, re.I):
            return u

    # 2. Anchor text match (catches SendGrid / SES / tracking redirect buttons)
    for href, text in anchors:
        if not _IGNORED_LINK_RE.search(href) and _ACTION_ANCHOR_TEXT_RE.search(text):
            return href

    # 3. Fallback: first click-tracking or deep webshare link (excluding homepage/footer links)
    for u in cleaned_urls:
        if _IGNORED_LINK_RE.search(u):
            continue
        parsed = urlsplit(u)
        path = (parsed.path or "").strip("/")
        if not path and not parsed.query:
            continue
        host = (parsed.hostname or "").lower()
        if "webshare" in host or "/click" in (parsed.path or "").lower() or "upn=" in parsed.query.lower():
            return u

    return None


class MailTmProvider:
    """Public REST API temp inbox via https://api.mail.tm (no browser or web captcha)."""

    _domain_cache: dict[str, tuple[str, float]] = {}
    _DOMAIN_CACHE_TTL_S = 600.0

    def __init__(self, api_base: str = MAILTM_API_URL, session: Any = None):
        import requests

        self.api_base = api_base.rstrip("/")
        self._custom_session = session is not None
        self.session = session or requests.Session()
        self.address: str = ""
        self.token: str = ""

    def _request_with_retry(self, method: str, url: str, **kwargs: Any):
        fn = getattr(self.session, method)
        for attempt in range(4):
            r = fn(url, timeout=20, **kwargs)
            if r.status_code != 429 or attempt == 3:
                return r
            retry_after = r.headers.get("Retry-After") if hasattr(r, "headers") and r.headers else None
            try:
                delay = max(1.0, float(retry_after)) if retry_after else float(2 * (attempt + 1))
            except ValueError:
                delay = float(2 * (attempt + 1))
            log(f"mail.tm rate limited (429); retrying in {delay:.0f}s ...")
            time.sleep(delay)
        return r  # unreachable

    def _pick_domain(self) -> str:
        if not self._custom_session:
            cached = self._domain_cache.get(self.api_base)
            if cached and (time.time() - cached[1] < self._DOMAIN_CACHE_TTL_S):
                return cached[0]
        r = self._request_with_retry("get", f"{self.api_base}/domains")
        r.raise_for_status()
        data = r.json()
        members = data.get("hydra:member") if isinstance(data, dict) else data
        if not isinstance(members, list):
            raise RuntimeError(f"mail.tm unexpected /domains payload: {data}")
        for item in members:
            if isinstance(item, dict) and item.get("isActive", True) and item.get("domain"):
                dom = str(item["domain"]).strip()
                if not self._custom_session:
                    self._domain_cache[self.api_base] = (dom, time.time())
                return dom
        raise RuntimeError("mail.tm returned no active domains")

    def new_address(self) -> str:
        domain = self._pick_domain()
        password = rand_password(16)
        last_err: Exception | None = None
        for _ in range(3):
            address = f"{rand_word(10)}{random.randint(10, 99)}@{domain}"
            r = self._request_with_retry(
                "post",
                f"{self.api_base}/accounts",
                json={"address": address, "password": password},
            )
            if r.status_code in (200, 201):
                self.address = address
                break
            if r.status_code == 422:
                last_err = RuntimeError(f"mail.tm rejected address {address}: {r.text[:200]}")
                continue
            r.raise_for_status()
        if not self.address:
            raise RuntimeError(f"mail.tm could not create account: {last_err}")

        tok_resp = self._request_with_retry(
            "post",
            f"{self.api_base}/token",
            json={"address": self.address, "password": password},
        )
        tok_resp.raise_for_status()
        tok = (tok_resp.json() or {}).get("token")
        if not tok:
            raise RuntimeError("mail.tm /token response missing bearer token")
        self.token = str(tok)
        log(f"new mail.tm email: {self.address}")
        return self.address

    def wait_for_link(self, subject_re: str, href_re: str, timeout_s: int = 150) -> str:
        if not self.token:
            raise RuntimeError("mail.tm account not initialized")
        headers = {"Authorization": f"Bearer {self.token}"}
        deadline = time.time() + timeout_s
        seen_ids: set[str] = set()
        while time.time() < deadline:
            try:
                r = self.session.get(f"{self.api_base}/messages", headers=headers, timeout=20)
                if r.status_code == 429:
                    time.sleep(6)
                    continue
                r.raise_for_status()
                data = r.json()
                messages = data.get("hydra:member") if isinstance(data, dict) else data
                if isinstance(messages, list):
                    for msg in messages:
                        if not isinstance(msg, dict):
                            continue
                        msg_id = str(msg.get("id") or "")
                        subject = str(msg.get("subject") or "").strip()
                        if not msg_id or msg_id in seen_ids:
                            continue
                        log(f"mail.tm inbox message: {subject!r}")
                        if not re.search(subject_re, subject, re.I):
                            seen_ids.add(msg_id)
                            continue
                        detail_resp = self.session.get(
                            f"{self.api_base}/messages/{msg_id}",
                            headers=headers,
                            timeout=20,
                        )
                        detail_resp.raise_for_status()
                        detail = detail_resp.json() or {}
                        sources: list[str] = []
                        html_body = detail.get("html")
                        if isinstance(html_body, list):
                            sources.extend(str(part) for part in html_body if part)
                        elif isinstance(html_body, str):
                            sources.append(html_body)
                        text_body = detail.get("text")
                        if isinstance(text_body, str):
                            sources.append(text_body)
                        link = extract_matching_link(sources, href_re)
                        if link:
                            log(f"activation link found via mail.tm ({subject})")
                            return link
                        sample_urls = re.findall(r"""https?://[^\s"'<>()]+""", " ".join(sources))[:5]
                        log(
                            f"mail.tm message {subject!r} had no link matching {href_re!r} "
                            f"(candidates={[u[:90] for u in sample_urls]})"
                        )
                        seen_ids.add(msg_id)
            except Exception as e:
                log(f"mail.tm poll warning: {type(e).__name__}: {e}")
            time.sleep(2)
        raise TimeoutError(f"no email matching {subject_re!r} within {timeout_s}s")


class ManualMailProvider:
    """User-supplied email and activation link via stdin (works with GUI stdin bar)."""

    def new_address(self) -> str:
        preset = os.environ.get("MANUAL_EMAIL", "").strip()
        if preset:
            log(f"using MANUAL_EMAIL: {preset}")
            return preset
        print("[manual-mail] Enter the email address to register with:", flush=True)
        sys.stdout.write("email> ")
        sys.stdout.flush()
        addr = sys.stdin.readline().strip()
        if not addr or "@" not in addr:
            raise ValueError(f"invalid manual email address: {addr!r}")
        log(f"using manual email: {addr}")
        return addr

    def wait_for_link(self, subject_re: str, href_re: str, timeout_s: int = 150) -> str:
        print(
            "[manual-mail] Paste the Webshare activation URL from your inbox "
            "(or press Enter to skip activation):",
            flush=True,
        )
        sys.stdout.write("activation_url> ")
        sys.stdout.flush()
        link = sys.stdin.readline().strip()
        if not link:
            raise TimeoutError("manual activation link skipped")
        return link


class Zenvex:
    def __init__(self, page: Page):
        self.page = page
        self.inbox_url: str = "https://zenvex.dev/inbox"

    def new_address(self) -> str:
        self.page.goto(ZENVEX_URL, wait_until="domcontentloaded", timeout=60_000)
        self.page.wait_for_timeout(2000)
        # click the randomize icon button if present
        try:
            self.page.click("button.icon-btn[aria-label='Randomize']", timeout=7000)
        except PWTimeout:
            pass
        prefix = self.page.input_value("input[placeholder='email prefix']").strip()
        if not prefix:
            prefix = rand_word(7)
            self.page.fill("input[placeholder='email prefix']", prefix)
        domain = "znvx.me"
        try:
            dom = self.page.inner_text("button.domain-trigger")
            m = re.search(r"@([a-z0-9.-]+)", dom, re.I)
            if m:
                domain = m.group(1)
        except Exception:
            pass
        addr = f"{prefix}@{domain}"
        log(f"new zenvex email: {addr}")
        self._open_inbox()
        return addr

    def _open_inbox(self) -> None:
        try:
            self.page.click("button:has-text('Open Inbox')", timeout=8000)
        except PWTimeout:
            self.page.goto("https://zenvex.dev/inbox", wait_until="domcontentloaded")
        self.page.wait_for_timeout(2500)
        if self.page.url and self.page.url != "about:blank":
            self.inbox_url = self.page.url

    def wait_for_link(self, subject_re: str, href_re: str, timeout_s: int = 120) -> str:
        """Poll the inbox for a message whose subject matches, return first matching link."""
        deadline = time.time() + timeout_s
        seen_subject = None
        while time.time() < deadline:
            try:
                if self.page.url != self.inbox_url:
                    self.page.goto(self.inbox_url, wait_until="domcontentloaded", timeout=30_000)
                else:
                    self.page.reload(wait_until="domcontentloaded", timeout=30_000)
            except Exception:
                pass
            self.page.wait_for_timeout(3000)
            subs = self.page.query_selector_all(".email-subject")
            target = None
            for s in subs:
                txt = (s.inner_text() or "").strip()
                if re.search(subject_re, txt, re.I):
                    target = s
                    seen_subject = txt
                    break
            if target:
                target.click()
                self.page.wait_for_timeout(2500)
                links = self.page.eval_on_selector_all(
                    "a", "els => els.map(e => e.href).filter(Boolean)"
                )
                for h in links:
                    if re.search(href_re, h, re.I):
                        log(f"activation link found ({seen_subject})")
                        return h
                # Return to inbox view before the next poll cycle
                try:
                    self.page.goto(self.inbox_url, wait_until="domcontentloaded", timeout=30_000)
                except Exception:
                    pass
            self.page.wait_for_timeout(3000)
        raise TimeoutError(f"no email matching {subject_re!r} within {timeout_s}s")


# ----------------------------------------------------------------------------
# Webshare flow
# ----------------------------------------------------------------------------
@dataclass
class Account:
    n: int
    email: str
    password: str
    api_key: str | None = None
    label: str | None = None
    verified: bool = False
    status: str = "pending"
    error: str | None = None
    proxy: str | None = None
    proxies: list[str] = field(default_factory=list)


_ACCOUNT_FIELD_NAMES = {f.name for f in fields(Account)}


def _wait_visible(locator, timeout_ms: int) -> bool:
    try:
        locator.wait_for(state="visible", timeout=timeout_ms)
        return True
    except Exception:
        return False


_COOKIE_ACCEPT_SELECTOR = (
    "button:has-text('Accept All'), "
    "button:has-text('Accept all'), "
    ".cky-btn-accept, "
    "button#onetrust-accept-btn-handler"
)


def dismiss_cookies(page: Page) -> None:
    loc = page.locator(_COOKIE_ACCEPT_SELECTOR).first
    if _wait_visible(loc, 200):
        try:
            loc.click(timeout=1500)
            page.wait_for_timeout(100)
        except Exception:
            pass


def _try_check_input(page: Page, cb) -> bool:
    """Attempt to check a native checkbox input (including MUI visually hidden inputs)."""
    try:
        if cb.is_checked():
            return True
    except Exception:
        pass
    for action in (
        lambda: cb.check(force=True, timeout=3000),
        lambda: cb.click(force=True, timeout=3000),
        lambda: cb.locator("xpath=..").click(force=True, timeout=3000),
    ):
        try:
            action()
            page.wait_for_timeout(150)
            if cb.is_checked():
                return True
        except Exception:
            continue
    # Try clicking the center of the checkbox or its parent wrapper via real mouse event
    for target in (cb, cb.locator("xpath=..")):
        try:
            box = target.bounding_box()
            if box and box.get("width", 0) > 0 and box.get("height", 0) > 0:
                page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
                page.wait_for_timeout(150)
                if cb.is_checked():
                    return True
        except Exception:
            continue
    return False


def _accept_terms(page: Page) -> bool:
    """Check the 'I agree to...' terms checkbox across native, MUI, and ARIA widgets."""
    # 1. Native checkbox inside an 'agree' / 'terms' label
    for label_sel in (
        "label:has-text('agree')",
        "label:has-text('Agree')",
        "label:has-text('Terms')",
    ):
        try:
            lbl = page.locator(label_sel).first
            if lbl.count() > 0:
                inner_cb = lbl.locator("input[type='checkbox']").first
                if inner_cb.count() > 0 and _try_check_input(page, inner_cb):
                    log("accepted terms checkbox (via label input)")
                    return True
                # Only use label click if there is an inner checkbox we can verify
                if inner_cb.count() > 0 and _wait_visible(lbl, 800):
                    box = lbl.bounding_box()
                    if box and box.get("height", 0) > 0:
                        page.mouse.click(box["x"] + 18, box["y"] + box["height"] / 2)
                        page.wait_for_timeout(150)
                        if inner_cb.is_checked():
                            log("accepted terms checkbox (via label click)")
                            return True
        except Exception:
            continue

    # 2. MUI Checkbox wrapper or any native input[type='checkbox']
    for sel in (
        ".MuiCheckbox-root input[type='checkbox']",
        "input[type='checkbox']",
    ):
        try:
            cb = page.locator(sel).first
            if cb.count() > 0 and _try_check_input(page, cb):
                log(f"accepted terms checkbox (via {sel})")
                return True
        except Exception:
            continue

    # 3. ARIA role="checkbox"
    try:
        role_cb = page.locator("[role='checkbox']").first
        if role_cb.count() > 0:
            if role_cb.get_attribute("aria-checked") == "true":
                return True
            role_cb.click(force=True, timeout=3000)
            page.wait_for_timeout(150)
            if role_cb.get_attribute("aria-checked") == "true":
                log("accepted terms checkbox (via role=checkbox)")
                return True
    except Exception:
        pass

    # Diagnostic details so we can see why it didn't toggle
    try:
        diag = page.evaluate(
            """() => {
                const cbs = Array.from(document.querySelectorAll('input[type="checkbox"], [role="checkbox"]'));
                return {
                    readyState: document.readyState,
                    count: cbs.length,
                    details: cbs.slice(0, 3).map(el => ({
                        tag: el.tagName,
                        cls: (el.className || '').toString().slice(0, 60),
                        checked: !!el.checked,
                        disabled: !!el.disabled,
                        ariaChecked: el.getAttribute('aria-checked'),
                    }))
                };
            }"""
        )
        log(f"warning: terms checkbox still unchecked (diag={diag})")
    except Exception:
        log("warning: could not confirm terms checkbox was checked")
    return False


def _url_path(url: str) -> str:
    return (urlsplit(url or "").path or "").rstrip("/").lower()


def _is_dashboard_url(url: str) -> bool:
    """True only when URL path is /dashboard (not host 'dashboard.webshare.io/register')."""
    path = _url_path(url)
    return path == "/dashboard" or path.startswith("/dashboard/")


def _is_register_url(url: str) -> bool:
    path = _url_path(url)
    return path == "/register" or path.startswith("/register/")


def _is_login_url(url: str) -> bool:
    path = _url_path(url)
    return path == "/login" or path.startswith("/login/")


def _fill_and_verify(locator, value: str, page: Page, field_name: str) -> None:
    """Type into a React/MUI controlled input via real keyboard events and verify its value."""
    delay_ms = get_type_delay_ms()
    for attempt in range(2):
        locator.click(timeout=10_000)
        locator.fill("")
        locator.press_sequentially(value, delay=delay_ms)
        try:
            locator.press("Tab")
        except Exception:
            pass
        page.wait_for_timeout(50)
        try:
            if locator.input_value() == value:
                return
        except Exception:
            return
        if attempt == 0:
            log(f"{field_name} value did not stick after typing (page still hydrating?); retrying ...")
            page.wait_for_timeout(600)


def register(page: Page, email: str, password: str) -> None:
    log(f"registering {email} (navigating to register page ...)")
    page.goto(REGISTER_URL, wait_until="commit", timeout=60_000)

    email_input = page.locator(
        "#email-input, input[type='email'], input[name='email'], input[autocomplete='email']"
    ).first
    email_input.wait_for(state="visible", timeout=60_000)
    # Give React SPA a brief moment to finish binding event handlers
    try:
        page.wait_for_load_state("domcontentloaded", timeout=5000)
    except Exception:
        pass
    dismiss_cookies(page)

    log("register form ready; filling email and password ...")
    _fill_and_verify(email_input, email, page, "email")
    pw_input = page.locator("input[type='password']").first
    pw_input.wait_for(state="visible", timeout=15_000)
    _fill_and_verify(pw_input, password, page, "password")
    human_pause(0.15, 0.35)

    # terms checkbox
    _accept_terms(page)

    submit = page.locator("button[type='submit']:has-text('Sign Up With Email'), button[type='submit']").first
    submit.wait_for(state="visible", timeout=15_000)
    submit.click()
    log("submitted signup form")

    manual_in_browser = env_bool("CAPTCHA_MANUAL", default=True) and not env_bool("HEADLESS", default=False)
    # Event-driven brief settle instead of a hard 4s sleep: exit immediately if already redirected
    settle_s = 1.2 if manual_in_browser else 1.8
    settle_deadline = time.time() + settle_s
    while time.time() < settle_deadline:
        if _is_dashboard_url(page.url):
            log("registered + logged in")
            return
        page.wait_for_timeout(250)

    # reCAPTCHA handling
    if manual_in_browser:
        manual_timeout = int(os.environ.get("MANUAL_TIMEOUT", "300") or "300")
        if _is_register_url(page.url):
            log(
                f"[manual] please complete any verification in the open browser window "
                f"(waiting up to {manual_timeout}s for redirect to /dashboard) ..."
            )
            deadline = time.time() + max(30, manual_timeout)
            while time.time() < deadline:
                if _is_dashboard_url(page.url):
                    log("registered + logged in")
                    return
                page.wait_for_timeout(400)
            raise RuntimeError("timed out waiting for manual registration to reach /dashboard")
    else:
        # automated / stdin-token path (delegated to captcha.py; imported lazily so .env loads first)
        import captcha as cap

        info = cap.detect(page)
        log(
            f"captcha detected: present={info.get('present')} size={info.get('size')} "
            f"challenge={info.get('challengeVisible')}"
        )
        if info.get("present") and _is_register_url(page.url):
            token = cap.solve(
                info.get("sitekey"),
                page.url,
                info.get("kind") or "recaptcha_v2",
                page=page,
            )
            cap.inject(page, token)
            page.wait_for_timeout(350)
            if _is_register_url(page.url) and _wait_visible(submit, 1500):
                submit.click()

    # wait for redirect to dashboard
    deadline = time.time() + 60
    while time.time() < deadline:
        if _is_dashboard_url(page.url):
            log("registered + logged in")
            return
        page.wait_for_timeout(400)
    raise RuntimeError(f"registration did not reach dashboard (current url={page.url!r})")


def activate(page: Page, activation_url: str, email: str = "", password: str = "") -> None:
    log(f"opening activation link ({activation_url[:80]}...)")
    page.goto(activation_url, wait_until="commit", timeout=60_000)
    # Wait for tracking redirects to settle on dashboard or login
    deadline = time.time() + 20
    while time.time() < deadline:
        if _is_dashboard_url(page.url) or _is_login_url(page.url):
            break
        page.wait_for_timeout(350)
    page.wait_for_timeout(300)
    if _is_login_url(page.url) and email:
        log("activation link requires login; signing in")
        _login(page, email, password)


def fetch_webshare_proxies(api_key: str, session: Any = None) -> list[str]:
    """Fetch the account's direct proxy list via Webshare API v2 in ip:port:user:pass format."""
    import requests

    sess = session or requests.Session()
    headers = {"Authorization": f"Token {api_key.strip()}"}
    url: str | None = f"{WEBSHARE_PROXY_LIST_API}?mode=direct&page=1&page_size=100"
    results: list[str] = []
    seen: set[str] = set()

    for _ in range(10):
        if not url:
            break
        r = sess.get(url, headers=headers, timeout=25)
        r.raise_for_status()
        data = r.json() or {}
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            if item.get("valid") is False:
                continue
            addr = str(item.get("proxy_address") or "").strip()
            port = item.get("port")
            user = str(item.get("username") or "").strip()
            pw = str(item.get("password") or "").strip()
            if addr and port and user and pw:
                line = f"{addr}:{port}:{user}:{pw}"
                if line not in seen:
                    seen.add(line)
                    results.append(line)
        url = data.get("next") or None

    log(f"fetched {len(results)} proxy(ies) from Webshare API v2")
    return results


def merge_proxies_into_file(
    new_lines: list[str],
    target_path: Path,
    *,
    dedupe_by_ip: bool = True,
) -> int:
    """Append unique proxy lines to target_path (UTF-8), preserving existing comments/order.

    When dedupe_by_ip is True (default), proxies sharing the same host/IP as an existing
    entry (or an earlier new entry) are skipped even if credentials differ.
    """
    cleaned_new: list[str] = []
    for raw in new_lines:
        s = raw.strip()
        if s and not s.startswith("#"):
            cleaned_new.append(s)
    if not cleaned_new:
        return 0

    def _key(line: str) -> str:
        try:
            return proxy_host_key(line) if dedupe_by_ip else normalize_proxy_url(line)
        except ValueError:
            return line

    existing_text = target_path.read_text(encoding="utf-8") if target_path.is_file() else ""
    existing_keys: set[str] = set()
    for line in existing_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        existing_keys.add(_key(s))

    to_add: list[str] = []
    for s in cleaned_new:
        key = _key(s)
        if key not in existing_keys:
            existing_keys.add(key)
            to_add.append(s)

    if not to_add:
        return 0

    target_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = existing_text
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    target_path.write_text(prefix + "\n".join(to_add) + "\n", encoding="utf-8")
    return len(to_add)


def _export_proxies_file(accounts_json_path: str, accounts: list[Account]) -> Path | None:
    """Write all unique exported Webshare proxies to exported_proxies.txt beside accounts.json."""
    all_lines: list[str] = []
    seen: set[str] = set()
    for acc in accounts:
        for line in acc.proxies:
            if line and line not in seen:
                seen.add(line)
                all_lines.append(line)
    if not all_lines:
        return None
    out_file = Path(accounts_json_path).resolve().with_name("exported_proxies.txt")
    out_file.write_text("\n".join(all_lines) + "\n", encoding="utf-8")
    return out_file


def _login(page: Page, email: str, password: str) -> None:
    page.goto(LOGIN_URL, wait_until="commit", timeout=60_000)
    email_input = page.locator(
        "#email-input, input[type='email'], input[name='email'], input[autocomplete='email']"
    ).first
    email_input.wait_for(state="visible", timeout=45_000)
    dismiss_cookies(page)
    _fill_and_verify(email_input, email, page, "login email")
    _fill_and_verify(page.locator("input[type='password']").first, password, page, "login password")
    page.locator("button[type='submit']").first.click()
    deadline = time.time() + 30
    while time.time() < deadline:
        if not _is_login_url(page.url):
            return
        page.wait_for_timeout(1000)


def create_api_key(page: Page, label: str) -> str:
    log(f"creating API key (label={label})")
    for attempt in range(2):
        try:
            page.goto(KEYS_URL, wait_until="commit", timeout=60_000)
            break
        except Exception:
            if attempt == 1:
                raise
            page.wait_for_timeout(1500)
    create_trigger = page.locator("button:has-text('Create API Key')").first
    try:
        create_trigger.wait_for(state="visible", timeout=45_000)
    except Exception as e:
        raise RuntimeError(
            f"'Create API Key' button not visible (current url={page.url!r}): {e}"
        ) from e
    create_trigger.click()

    # wait for visible text input inside the dialog
    inputs = page.locator("input[type='text']:visible")
    inputs.last.wait_for(state="visible", timeout=10_000)
    count = inputs.count()
    if count <= 0:
        raise RuntimeError("API key label input not found in dialog")
    inputs.nth(count - 1).fill(label)
    page.wait_for_timeout(100)

    # grant clipboard permission before creating so copy can be read immediately
    try:
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    except Exception:
        pass
    try:
        page.evaluate("() => navigator.clipboard.writeText('')")
    except Exception:
        pass

    # exact match so we don't hit the "Create API Key" button
    page.get_by_role("button", name=re.compile(r"^Create$")).click()

    # event-driven wait for the newly created row's Copy button instead of sleeping 4s
    key = None
    row_copy = page.locator("tr", has_text=label).locator("button:has-text('Copy')").first
    copy_btn = row_copy if _wait_visible(row_copy, 10_000) else page.locator("button:has-text('Copy')").first
    try:
        copy_btn.click(timeout=6000)
        for _ in range(15):
            page.wait_for_timeout(80)
            val = page.evaluate("navigator.clipboard.readText()")
            if val and len(str(val).strip()) >= 20:
                key = val
                break
    except Exception:
        key = None

    if not key or len(str(key).strip()) < 20:
        # fallback: read from DOM attribute if exposed
        key = page.evaluate(
            """() => {
                const el = document.querySelector('[data-api-key], [data-clipboard-text]');
                return el ? (el.getAttribute('data-api-key') || el.getAttribute('data-clipboard-text')) : null;
            }"""
        )
    if not key or len(str(key).strip()) < 20:
        raise RuntimeError("could not read the created API key")
    key = str(key).strip()
    log(f"API key = {key}")
    return key


def logout(page: Page) -> None:
    try:
        page.goto("https://dashboard.webshare.io/dashboard", wait_until="domcontentloaded", timeout=30_000)
        page.wait_for_timeout(2500)
        page.click("button:has-text('Account')", timeout=5000)
        page.wait_for_timeout(1200)
        page.click("li:has-text('Logout')", timeout=5000)
        page.wait_for_timeout(3000)
    except Exception:
        # fall back to clearing cookies
        try:
            page.context.clear_cookies()
        except Exception:
            pass


# ----------------------------------------------------------------------------
# Persistence (resumable + atomic save)
# ----------------------------------------------------------------------------
def _load_existing_accounts(path: str) -> list[Account]:
    out_path = Path(path)
    if not out_path.exists():
        return []
    raw_text = out_path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    data = json.loads(raw_text)
    if not isinstance(data, list):
        raise ValueError(f"existing output file {out_path} must contain a JSON array")
    accounts: list[Account] = []
    for item in data:
        if not isinstance(item, dict):
            raise ValueError(f"invalid account record in {out_path}: expected object")
        filtered = {k: v for k, v in item.items() if k in _ACCOUNT_FIELD_NAMES}
        accounts.append(Account(**filtered))
    return accounts


def _save(path: str, accounts: list[Account]) -> None:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps([asdict(a) for a in accounts], indent=2, ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_path.name}.", suffix=".tmp", dir=str(out_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.write("\n")
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise
    try:
        exported = _export_proxies_file(path, accounts)
        if exported is not None:
            log(f"saved exported proxies -> {exported}")
    except Exception as e:
        log(f"warning: failed to write exported_proxies.txt: {e}")


# ----------------------------------------------------------------------------
# Main orchestration
# ----------------------------------------------------------------------------
def _new_browser_context(browser: Browser, proxy: dict[str, str] | None = None):
    kwargs: dict[str, Any] = {
        "viewport": {"width": 1440, "height": 900},
        "locale": "en-US",
    }
    if proxy is not None:
        kwargs["proxy"] = proxy
    return browser.new_context(**kwargs)


def _prepare_browser_proxy(proxy: dict[str, str] | None):
    """Return (playwright_proxy_dict, bridge_or_None).

    Chromium cannot authenticate directly against SOCKS5 proxies, so authenticated
    socks5:// proxies are bridged through a local loopback HTTP CONNECT forwarder.
    """
    if proxy is None:
        return None, None
    server = proxy.get("server", "")
    parsed = urlsplit(server)
    is_socks5 = (parsed.scheme or "").lower() in ("socks5", "socks5h")
    has_auth = bool(proxy.get("username") or proxy.get("password"))
    if is_socks5 and has_auth:
        from proxy_bridge import LocalSocks5HttpBridge

        if not parsed.hostname or parsed.port is None:
            raise ValueError(f"invalid SOCKS5 proxy server: {server!r}")
        bridge = LocalSocks5HttpBridge(
            upstream_host=parsed.hostname,
            upstream_port=parsed.port,
            username=proxy.get("username"),
            password=proxy.get("password"),
            rdns=True,
        )
        local_url = bridge.start()
        log(f"started local HTTP->SOCKS5 bridge ({local_url} -> {server})")
        return {"server": local_url}, bridge
    return proxy, None


def run_one(
    target_browser: Browser,
    mail_browser: Browser | None,
    n: int,
    proxy: dict[str, str] | None,
    mail_provider_name: str = "mailtm",
) -> Account:
    acc = Account(n=n, email="", password="", proxy=(proxy or {}).get("server"))
    ctx = None
    zctx = None
    bridge = None

    try:
        password = get_account_password()

        if mail_provider_name == "mailtm":
            mailer: Any = MailTmProvider()
        elif mail_provider_name == "manual":
            mailer = ManualMailProvider()
        elif mail_provider_name == "zenvex":
            if mail_browser is None:
                raise RuntimeError("zenvex mail provider requires a browser instance")
            zctx = _new_browser_context(mail_browser, proxy=None)
            zpage = zctx.new_page()
            mailer = Zenvex(zpage)
        else:
            raise ValueError(f"unsupported mail provider: {mail_provider_name!r}")

        # Acquire email BEFORE opening the target browser window so no blank about:blank tab sits idle
        email = mailer.new_address()
        acc.email, acc.password = email, password

        effective_proxy, bridge = _prepare_browser_proxy(proxy)
        ctx = _new_browser_context(target_browser, proxy=effective_proxy)
        page = ctx.new_page()

        # register (fail fast instead of waiting 150s for an email that won't arrive)
        register(page, email, password)

        # activation email -> link
        act_link = None
        try:
            act_link = mailer.wait_for_link(
                r"Activate|Verify|Confirm|Webshare",
                r"/(activation|verify|confirm)/|activation",
                timeout_s=150,
            )
        except TimeoutError as e:
            log(str(e))

        if act_link:
            activate(page, act_link, email, password)
            acc.verified = _is_dashboard_url(page.url)
        elif not _is_dashboard_url(page.url):
            try:
                _login(page, email, password)
                page.wait_for_timeout(2000)
            except Exception:
                pass

        # create API key
        acc.label = rand_word(6)
        acc.api_key = create_api_key(page, acc.label)

        # fetch allocated Webshare proxies via official API v2
        try:
            acc.proxies = fetch_webshare_proxies(acc.api_key)
        except Exception as e:
            log(f"warning: failed to fetch Webshare proxy list via API: {type(e).__name__}: {e}")

        acc.status = "ok"

        # Each account runs in an isolated BrowserContext that is closed in finally;
        # skip the redundant ~7s UI logout unless explicitly requested.
        if env_bool("FORCE_UI_LOGOUT", default=False):
            logout(page)
    except Exception as e:
        acc.status = "failed"
        acc.error = f"{type(e).__name__}: {e}"
        log(f"account {n} failed: {acc.error}")
    finally:
        for context in (ctx, zctx):
            if context is None:
                continue
            try:
                context.close()
            except Exception:
                pass
        if bridge is not None:
            try:
                bridge.close()
            except Exception:
                pass
    return acc


def main() -> None:
    load_dotenv()

    if sync_playwright is None:
        sys.exit(
            "playwright not installed: pip install -r requirements.txt && "
            "python -m playwright install chromium"
        )

    ap = argparse.ArgumentParser(description="Webshare account farm (end to end)")
    ap.add_argument("--count", type=int, default=5, help="number of accounts to create")
    ap.add_argument("--out", default="accounts.json", help="output JSON file")
    ap.add_argument(
        "--start-at",
        type=int,
        default=None,
        help="starting index (defaults to continuing after existing --out records, or 1)",
    )
    ap.add_argument(
        "--mail-provider",
        choices=VALID_MAIL_PROVIDERS,
        default=None,
        help="email provider: mailtm (REST API, default), manual (stdin), or zenvex (web UI)",
    )
    ap.add_argument(
        "--auto-feedback",
        action="store_true",
        default=None,
        help="automatically feed newly fetched Webshare proxies back into the active proxy pool",
    )
    ap.add_argument(
        "--direct",
        action="store_true",
        default=None,
        help="force direct local connection (use system network / VPN client, ignore PROXY_FILE)",
    )
    args = ap.parse_args()

    if args.count < 1:
        ap.error("--count must be >= 1")
    if args.start_at is not None and args.start_at < 1:
        ap.error("--start-at must be >= 1")

    mail_provider_name = get_mail_provider_name(args.mail_provider)
    auto_feedback = (
        bool(args.auto_feedback)
        if args.auto_feedback is not None
        else env_bool("AUTO_FEEDBACK_PROXIES", default=False)
    )
    direct_mode = (
        bool(args.direct)
        if args.direct is not None
        else (not env_bool("USE_PROXY", default=True))
    )
    log(f"mail provider: {mail_provider_name} | direct: {direct_mode} | auto-feedback: {auto_feedback}")

    accounts = _load_existing_accounts(args.out)
    if accounts:
        log(f"loaded {len(accounts)} existing account(s) from {args.out}")

    start_at = args.start_at if args.start_at is not None else (max((a.n for a in accounts), default=0) + 1)

    proxy_file = get_proxy_file()
    if direct_mode:
        proxies = []
        log("direct mode enabled -> using local network / system VPN (NordVPN etc.)")
    else:
        proxies = load_proxies(proxy_file)
        if proxies:
            log(f"loaded {len(proxies)} proxies from {proxy_file} for IP rotation")
        else:
            log(f"no usable proxies found ({proxy_file}) -> using direct connection for all accounts")

    headless = env_bool("HEADLESS", default=False)
    browser_has_proxy = bool(proxies)

    created_this_run: list[Account] = []
    with sync_playwright() as pw:
        launch_kwargs: dict[str, Any] = {"headless": headless}
        if browser_has_proxy:
            launch_kwargs["proxy"] = {"server": "http://per-context"}
        target_browser = pw.chromium.launch(**launch_kwargs)
        mail_browser = (
            (pw.chromium.launch(headless=headless) if browser_has_proxy else target_browser)
            if mail_provider_name == "zenvex"
            else None
        )
        try:
            for i in range(args.count):
                n = start_at + i
                proxy = proxies[i % len(proxies)] if proxies else None
                log(f"===== account {n}/{start_at + args.count - 1} =====")
                acc = run_one(
                    target_browser,
                    mail_browser,
                    n,
                    proxy,
                    mail_provider_name=mail_provider_name,
                )
                accounts.append(acc)
                created_this_run.append(acc)
                _save(args.out, accounts)

                if auto_feedback and acc.proxies:
                    if proxy_file:
                        target_pf = Path(proxy_file)
                        exported_pf = Path(args.out).resolve().with_name("exported_proxies.txt")
                        if target_pf.resolve() != exported_pf:
                            added = merge_proxies_into_file(acc.proxies, target_pf, dedupe_by_ip=True)
                            log(f"auto-feedback: merged {added} new unique-IP proxy(ies) into {target_pf}")
                    if browser_has_proxy:
                        known_hosts = {
                            (urlsplit(p.get("server") or "").hostname or "").lower()
                            for p in proxies
                        }
                        added_mem = 0
                        for raw_p in acc.proxies:
                            try:
                                parsed_p = parse_proxy(raw_p)
                            except ValueError:
                                continue
                            host_key = (urlsplit(parsed_p.get("server") or "").hostname or "").lower()
                            if host_key and host_key not in known_hosts:
                                known_hosts.add(host_key)
                                proxies.append(parsed_p)
                                added_mem += 1
                        if added_mem:
                            log(
                                f"auto-feedback: added {added_mem} unique-IP proxy(ies) into live rotation pool "
                                f"(total={len(proxies)})"
                            )
                    else:
                        log("auto-feedback: saved to proxy file (restart run to switch browser from direct mode to proxy mode)")

                if acc.status != "ok" and i + 1 < args.count:
                    log("waiting 20s before next attempt ...")
                    time.sleep(20)
                if i + 1 < args.count:
                    human_pause(2, 5)
        finally:
            try:
                target_browser.close()
            except Exception:
                pass
            if mail_browser is not None and mail_browser is not target_browser:
                try:
                    mail_browser.close()
                except Exception:
                    pass

    ok = [a for a in created_this_run if a.status == "ok"]
    log(f"done: {len(ok)}/{len(created_this_run)} succeeded this run (total {len(accounts)} saved -> {args.out})")


if __name__ == "__main__":
    main()
