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
import json
import os
import random
import re
import string
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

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
ZENVEX_URL = "https://zenvex.dev/"

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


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
def parse_proxy(raw: str) -> dict[str, str]:
    """Parse a proxy line into Playwright's proxy dict (server/username/password)."""
    text = raw.strip()
    if not text:
        raise ValueError("empty proxy string")
    url = text if "://" in text else f"http://{text}"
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
# Zenvex temp email (UI driven)
# ----------------------------------------------------------------------------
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


_ACCOUNT_FIELD_NAMES = {f.name for f in fields(Account)}


def _wait_visible(locator, timeout_ms: int) -> bool:
    try:
        locator.wait_for(state="visible", timeout=timeout_ms)
        return True
    except Exception:
        return False


def dismiss_cookies(page: Page) -> None:
    for sel in [
        "button:has-text('Accept All')",
        "button:has-text('Accept all')",
        ".cky-btn-accept",
        "button#onetrust-accept-btn-handler",
    ]:
        loc = page.locator(sel).first
        if _wait_visible(loc, 1200):
            try:
                loc.click()
                page.wait_for_timeout(500)
                return
            except Exception:
                continue


def register(page: Page, email: str, password: str) -> None:
    log(f"registering {email}")
    page.goto(REGISTER_URL, wait_until="domcontentloaded", timeout=60_000)
    page.wait_for_timeout(3000)
    dismiss_cookies(page)

    email_input = page.locator("#email-input, input[type='email']").first
    email_input.wait_for(state="visible", timeout=15_000)
    email_input.fill(email)
    page.locator("input[type='password']").first.fill(password)
    human_pause(0.3, 0.8)

    # terms checkbox
    cb = page.locator("input[type='checkbox']").first
    if _wait_visible(cb, 1500):
        try:
            if not cb.is_checked():
                cb.check(force=True)
        except Exception:
            pass

    submit = page.locator("button[type='submit']:has-text('Sign Up With Email')").first
    submit.click()
    page.wait_for_timeout(4000)

    # reCAPTCHA detect + solve (delegated to captcha.py; imported lazily so .env loads first)
    import captcha as cap

    info = cap.detect(page)
    log(
        f"captcha detected: present={info.get('present')} size={info.get('size')} "
        f"challenge={info.get('challengeVisible')}"
    )
    if info.get("present") and "/register" in page.url:
        token = cap.solve(
            info.get("sitekey"),
            page.url,
            info.get("kind") or "recaptcha_v2",
            page=page,
        )
        cap.inject(page, token)
        page.wait_for_timeout(800)
        if "/register" in page.url and _wait_visible(submit, 2000):
            submit.click()

    # wait for redirect to dashboard
    deadline = time.time() + 60
    while time.time() < deadline:
        if "/dashboard" in page.url:
            log("registered + logged in")
            return
        page.wait_for_timeout(1500)
    raise RuntimeError("registration did not reach dashboard (captcha or blocked?)")


def activate(page: Page, activation_url: str, email: str = "", password: str = "") -> None:
    log("opening activation link")
    page.goto(activation_url, wait_until="domcontentloaded", timeout=60_000)
    page.wait_for_timeout(4000)
    if "/login" in page.url and email:
        log("activation link requires login; signing in")
        _login(page, email, password)


def _login(page: Page, email: str, password: str) -> None:
    page.goto(LOGIN_URL, wait_until="domcontentloaded", timeout=60_000)
    page.wait_for_timeout(2500)
    dismiss_cookies(page)
    email_input = page.locator("#email-input, input[type='email']").first
    email_input.wait_for(state="visible", timeout=15_000)
    email_input.fill(email)
    page.locator("input[type='password']").first.fill(password)
    page.locator("button[type='submit']").first.click()
    deadline = time.time() + 30
    while time.time() < deadline:
        if "/login" not in page.url:
            return
        page.wait_for_timeout(1000)


def create_api_key(page: Page, label: str) -> str:
    log(f"creating API key (label={label})")
    page.goto(KEYS_URL, wait_until="domcontentloaded", timeout=60_000)
    create_trigger = page.locator("button:has-text('Create API Key')").first
    create_trigger.wait_for(state="visible", timeout=20_000)
    create_trigger.click()

    # wait for visible text input inside the dialog
    inputs = page.locator("input[type='text']:visible")
    inputs.last.wait_for(state="visible", timeout=10_000)
    count = inputs.count()
    if count <= 0:
        raise RuntimeError("API key label input not found in dialog")
    inputs.nth(count - 1).fill(label)
    page.wait_for_timeout(400)

    # exact match so we don't hit the "Create API Key" button
    page.get_by_role("button", name=re.compile(r"^Create$")).click()
    page.wait_for_timeout(4000)

    # read full key via the matching row Copy button (clipboard), fallback to DOM
    key = None
    try:
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    except Exception:
        pass
    try:
        page.evaluate("() => navigator.clipboard.writeText('')")
    except Exception:
        pass

    row_copy = page.locator("tr", has_text=label).locator("button:has-text('Copy')").first
    copy_btn = row_copy if _wait_visible(row_copy, 4000) else page.locator("button:has-text('Copy')").first
    try:
        copy_btn.click(timeout=6000)
        page.wait_for_timeout(1000)
        key = page.evaluate("navigator.clipboard.readText()")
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


# ----------------------------------------------------------------------------
# Main orchestration
# ----------------------------------------------------------------------------
def _new_browser_context(browser: Browser, proxy: dict[str, str] | None = None):
    kwargs: dict[str, Any] = {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        ),
        "viewport": {"width": 1440, "height": 900},
        "locale": "en-US",
    }
    if proxy is not None:
        kwargs["proxy"] = proxy
    ctx = browser.new_context(**kwargs)
    ctx.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined})")
    return ctx


def run_one(
    target_browser: Browser,
    mail_browser: Browser,
    n: int,
    proxy: dict[str, str] | None,
) -> Account:
    acc = Account(n=n, email="", password="", proxy=(proxy or {}).get("server"))
    ctx = _new_browser_context(target_browser, proxy=proxy)
    zctx = _new_browser_context(mail_browser, proxy=None)

    try:
        page = ctx.new_page()
        zpage = zctx.new_page()

        password = get_account_password()
        zenvex = Zenvex(zpage)
        email = zenvex.new_address()
        acc.email, acc.password = email, password

        # register (fail fast instead of waiting 150s for an email that won't arrive)
        register(page, email, password)

        # activation email -> link
        act_link = None
        try:
            act_link = zenvex.wait_for_link(r"Activate Your Webshare", r"/activation/", timeout_s=150)
        except TimeoutError as e:
            log(str(e))

        if act_link:
            activate(page, act_link, email, password)
            acc.verified = "/dashboard" in page.url
        elif "/dashboard" not in page.url:
            try:
                _login(page, email, password)
                page.wait_for_timeout(2000)
            except Exception:
                pass

        # create API key
        acc.label = rand_word(6)
        acc.api_key = create_api_key(page, acc.label)
        acc.status = "ok"

        logout(page)
    except Exception as e:
        acc.status = "failed"
        acc.error = f"{type(e).__name__}: {e}"
        log(f"account {n} failed: {acc.error}")
    finally:
        for context in (ctx, zctx):
            try:
                context.close()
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
    args = ap.parse_args()

    if args.count < 1:
        ap.error("--count must be >= 1")
    if args.start_at is not None and args.start_at < 1:
        ap.error("--start-at must be >= 1")

    accounts = _load_existing_accounts(args.out)
    if accounts:
        log(f"loaded {len(accounts)} existing account(s) from {args.out}")

    start_at = args.start_at if args.start_at is not None else (max((a.n for a in accounts), default=0) + 1)

    proxy_file = get_proxy_file()
    proxies = load_proxies(proxy_file)
    if proxies:
        log(f"loaded {len(proxies)} proxies from {proxy_file} for IP rotation")
    else:
        log(f"no usable proxies found ({proxy_file}) -> using direct connection for all accounts")

    headless = env_bool("HEADLESS", default=True)
    launch_args = ["--disable-blink-features=AutomationControlled"]

    created_this_run: list[Account] = []
    with sync_playwright() as pw:
        mail_browser = pw.chromium.launch(headless=headless, args=launch_args)
        target_browser = (
            pw.chromium.launch(
                headless=headless,
                args=launch_args,
                proxy={"server": "http://per-context"},
            )
            if proxies
            else mail_browser
        )
        try:
            for i in range(args.count):
                n = start_at + i
                proxy = proxies[i % len(proxies)] if proxies else None
                log(f"===== account {n}/{start_at + args.count - 1} =====")
                acc = run_one(target_browser, mail_browser, n, proxy)
                accounts.append(acc)
                created_this_run.append(acc)
                _save(args.out, accounts)
                if acc.status != "ok" and i + 1 < args.count:
                    log("waiting 20s before next attempt ...")
                    time.sleep(20)
                if i + 1 < args.count:
                    human_pause(2, 5)
        finally:
            try:
                mail_browser.close()
            except Exception:
                pass
            if target_browser is not mail_browser:
                try:
                    target_browser.close()
                except Exception:
                    pass

    ok = [a for a in created_this_run if a.status == "ok"]
    log(f"done: {len(ok)}/{len(created_this_run)} succeeded this run (total {len(accounts)} saved -> {args.out})")


if __name__ == "__main__":
    main()
