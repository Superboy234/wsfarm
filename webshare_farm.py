#!/usr/bin/env python3
"""
Webshare account creator - end to end.

Per account:
  1. generate a fresh Zenvex temp email (UI, auto-randomized prefix)
  2. register on Webshare with random name/email/password
  3. detect + solve reCAPTCHA (CapSolver / 2Captcha), inject token, submit
  4. open the activation link from the Zenvex inbox
  5. create an API key with a random label and read the full key

Run on Ubuntu VPS:
  pip install -r requirements.txt
  python -m playwright install --with-deps chromium
  export CAPSOLVER_API_KEY=...        # or TWOCAPTCHA_API_KEY=...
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
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright, Page, TimeoutError as PWTimeout
except ImportError:
    sys.exit("playwright not installed: pip install -r requirements.txt && python -m playwright install --with-deps chromium")

try:
    import captcha as cap
except ImportError:
    cap = None  # type: ignore

# ----------------------------------------------------------------------------
# Config
# ----------------------------------------------------------------------------
REGISTER_URL = "https://dashboard.webshare.io/register?source=login_signup_link"
LOGIN_URL = "https://dashboard.webshare.io/login"
FORGOT_URL = "https://dashboard.webshare.io/login/forgotpassword"
KEYS_URL = "https://dashboard.webshare.io/userapi/keys"
ZENVEX_URL = "https://zenvex.dev/"
RECAPTCHA_SITEKEY = "6LeHZ6UUAAAAAKat_YS--O2tj_by3gv3r_l03j9d"

CAPSOLVER_KEY = os.environ.get("CAPSOLVER_API_KEY", "").strip()
TWOCAPTCHA_KEY = os.environ.get("TWOCAPTCHA_API_KEY", "").strip()

DEFAULT_PASSWORD = os.environ.get("WEBSHARE_PASSWORD", "TestPass12345!")
HEADLESS = os.environ.get("HEADLESS", "1") not in ("0", "false", "False")

# proxies-file for IP rotation (one proxy per line, http://user:pass@ip:port)
PROXY_FILE = os.environ.get("PROXY_FILE", str(Path(__file__).with_name("proxies.txt")))


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def rand_word(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase, k=n))


def rand_password(n: int = 14) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    return "".join(random.choices(alphabet, k=n))


def human_pause(a: float = 0.6, b: float = 1.6) -> None:
    time.sleep(random.uniform(a, b))


# ----------------------------------------------------------------------------
# Captcha solvers
# ----------------------------------------------------------------------------
class CaptchaError(RuntimeError):
    pass


def solve_recaptcha_v2(page_url: str, sitekey: str) -> str:
    """Return the reCAPTCHA token, via CapSolver or 2Captcha."""
    if CAPSOLVER_KEY:
        return _capsolver(page_url, sitekey)
    if TWOCAPTCHA_KEY:
        return _twocaptcha(page_url, sitekey)
    raise CaptchaError(
        "No captcha solver configured. Set CAPSOLVER_API_KEY or TWOCAPTCHA_API_KEY."
    )


def _capsolver(page_url: str, sitekey: str) -> str:
    import requests

    log("solving reCAPTCHA via CapSolver ...")
    payload = {
        "clientKey": CAPSOLVER_KEY,
        "task": {
            "type": "ReCaptchaV2TaskProxyLess",
            "websiteURL": page_url,
            "websiteKey": sitekey,
        },
    }
    r = requests.post("https://api.capsolver.com/createTask", json=payload, timeout=30)
    res = r.json()
    task_id = res.get("taskId")
    if not task_id:
        raise CaptchaError(f"CapSolver createTask failed: {res}")

    deadline = time.time() + 180
    while time.time() < deadline:
        time.sleep(3)
        r = requests.post(
            "https://api.capsolver.com/getTaskResult",
            json={"clientKey": CAPSOLVER_KEY, "taskId": task_id},
            timeout=30,
        )
        data = r.json()
        status = data.get("status")
        if status == "ready":
            token = (data.get("solution") or {}).get("gRecaptchaResponse")
            if not token:
                raise CaptchaError(f"CapSolver ready but no token: {data}")
            log("captcha solved (CapSolver)")
            return token
        if status == "failed":
            raise CaptchaError(f"CapSolver failed: {data.get('errorDescription')}")
    raise CaptchaError("CapSolver timeout")


def _twocaptcha(page_url: str, sitekey: str) -> str:
    import requests

    log("solving reCAPTCHA via 2Captcha ...")
    r = requests.get(
        "https://2captcha.com/in.php",
        params={
            "key": TWOCAPTCHA_KEY,
            "method": "userrecaptcha",
            "googlekey": sitekey,
            "pageurl": page_url,
            "json": 1,
        },
        timeout=30,
    )
    res = r.json()
    if res.get("status") != 1:
        raise CaptchaError(f"2Captcha in.php failed: {res}")
    captcha_id = res["request"]

    deadline = time.time() + 240
    while time.time() < deadline:
        time.sleep(5)
        r = requests.get(
            "https://2captcha.com/res.php",
            params={"key": TWOCAPTCHA_KEY, "action": "get", "id": captcha_id, "json": 1},
            timeout=30,
        )
        data = r.json()
        if data.get("status") == 1:
            log("captcha solved (2Captcha)")
            return data["request"]
        if data.get("request") not in ("CAPCHA_NOT_READY", "CAPTCHA_NOT_READY"):
            raise CaptchaError(f"2Captcha error: {data}")
    raise CaptchaError("2Captcha timeout")


def inject_token(page: Page, token: str) -> None:
    """Put the token into every g-recaptcha-response textarea and fire callbacks."""
    page.evaluate(
        """(token) => {
            const setNative = (el, value) => {
                const proto = Object.getPrototypeOf(el);
                const desc = Object.getOwnPropertyDescriptor(proto, 'value');
                if (desc && desc.set) desc.set.call(el, value);
                else el.value = value;
                el.dispatchEvent(new Event('input', {bubbles: true}));
                el.dispatchEvent(new Event('change', {bubbles: true}));
            };
            document.querySelectorAll('textarea[name="g-recaptcha-response"], #g-recaptcha-response, .g-recaptcha-response')
              .forEach(el => setNative(el, token));
            // best-effort callbacks used by common reCAPTCHA integrations
            try { window.___grecaptcha_cfg?.clients && Object.values(window.___grecaptcha_cfg.clients)
                .forEach(c => { const walk = (o, d=0) => { if (!o || d > 4) return;
                    for (const k in o) { try { const v = o[k];
                        if (typeof v === 'function' && /callback$/i.test(k)) v(token);
                        else if (v && typeof v === 'object') walk(v, d + 1);
                    } catch (e) {} } }; walk(c); }); } catch (e) {}
        }""",
        token,
    )


# ----------------------------------------------------------------------------
# Zenvex temp email (UI driven)
# ----------------------------------------------------------------------------
class Zenvex:
    def __init__(self, page: Page):
        self.page = page

    def new_address(self) -> str:
        self.page.goto(ZENVEX_URL, wait_until="domcontentloaded", timeout=60_000)
        self.page.wait_for_timeout(2000)
        # click the randomize icon button if present
        try:
            self.page.click("button.icon-btn[aria-label='Randomize']", timeout=7000)
        except PWTimeout:
            pass
        prefix = self.page.input_value("input[placeholder='email prefix']")
        if not prefix:
            prefix = rand_word(7)
            self.page.fill("input[placeholder='email prefix']", prefix)
        domain = "znvx.me"
        try:
            dom = self.page.inner_text("button.domain-trigger")
            m = re.search(r"@([a-z0-9.]+)", dom)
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

    def wait_for_link(self, subject_re: str, href_re: str, timeout_s: int = 120) -> str:
        """Poll the inbox for a message whose subject matches, return first matching link."""
        deadline = time.time() + timeout_s
        seen_subject = None
        while time.time() < deadline:
            try:
                self.page.reload(wait_until="domcontentloaded")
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
    extra: dict = field(default_factory=dict)


def dismiss_cookies(page: Page) -> None:
    for sel in [
        "button:has-text('Accept All')",
        "button:has-text('Accept all')",
        ".cky-btn-accept",
        "button#onetrust-accept-btn-handler",
    ]:
        try:
            if page.locator(sel).first.is_visible(timeout=1200):
                page.locator(sel).first.click()
                page.wait_for_timeout(500)
                return
        except Exception:
            continue


def register(page: Page, email: str, password: str) -> None:
    log(f"registering {email}")
    page.goto(REGISTER_URL, wait_until="domcontentloaded", timeout=60_000)
    page.wait_for_timeout(3000)
    dismiss_cookies(page)

    page.fill("#email-input", email)
    page.fill("input[type='password']", password)
    human_pause(0.3, 0.8)

    # terms checkbox
    try:
        cb = page.locator("input[type='checkbox']").first
        if cb.is_visible(timeout=1500) and not cb.is_checked():
            cb.check(force=True)
    except Exception:
        pass

    submit = page.locator("button[type='submit']:has-text('Sign Up With Email')").first
    submit.click()
    page.wait_for_timeout(4000)

    # reCAPTCHA detect + solve (delegated to captcha.py)
    if cap is not None:
        info = cap.detect(page)
        log(f"captcha detected: present={info.get('present')} size={info.get('size')} "
            f"challenge={info.get('challengeVisible')}")
        if info.get("present") and "/register" in page.url:
            token = cap.solve(info.get("sitekey"), page.url,
                              info.get("kind") or "recaptcha_v2", page=page)
            cap.inject(page, token)
            page.wait_for_timeout(800)
            submit.click()
    else:
        # legacy inline fallback
        if _captcha_present(page) or "/register" in page.url:
            token = solve_recaptcha_v2(REGISTER_URL, RECAPTCHA_SITEKEY)
            inject_token(page, token)
            page.wait_for_timeout(800)
            submit.click()

    # wait for redirect to dashboard
    deadline = time.time() + 60
    while time.time() < deadline:
        if "/dashboard" in page.url:
            log("registered + logged in")
            return
        page.wait_for_timeout(1500)
    raise RuntimeError("registration did not reach dashboard (captcha or blocked?)")


def _captcha_present(page: Page) -> bool:
    try:
        return page.evaluate(
            """() => {
                const hasBadge = !!document.querySelector('.grecaptcha-badge, iframe[src*="recaptcha"]');
                const textarea = document.querySelector('textarea[name="g-recaptcha-response"], #g-recaptcha-response');
                const empty = !textarea || !textarea.value;
                return hasBadge && empty;
            }"""
        )
    except Exception:
        return False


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
    page.fill("input[type='email']", email)
    page.fill("input[type='password']", password)
    page.click("button[type='submit']")


def create_api_key(page: Page, label: str) -> str:
    log(f"creating API key (label={label})")
    page.goto(KEYS_URL, wait_until="domcontentloaded", timeout=60_000)
    page.wait_for_timeout(4000)
    page.click("button:has-text('Create API Key')")
    page.wait_for_timeout(1500)

    # last visible text input inside the dialog
    inputs = page.locator("input[type='text']:visible")
    inputs.nth(inputs.count() - 1).fill(label)
    page.wait_for_timeout(400)
    # exact match so we don't hit the "Create API Key" button
    page.get_by_role("button", name=re.compile(r"^Create$")).click()
    page.wait_for_timeout(4000)

    # read full key via the row Copy button (clipboard), fallback to DOM
    key = None
    try:
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    except Exception:
        pass
    try:
        page.click("button:has-text('Copy')", timeout=6000)
        page.wait_for_timeout(1000)
        key = page.evaluate("navigator.clipboard.readText()")
    except Exception:
        key = None

    if not key or len(str(key)) < 20:
        # fallback: read from DOM attribute if exposed
        key = page.evaluate(
            """() => {
                const el = document.querySelector('[data-api-key], [data-clipboard-text]');
                return el ? (el.getAttribute('data-api-key') || el.getAttribute('data-clipboard-text')) : null;
            }"""
        )
    if not key or len(str(key)) < 20:
        raise RuntimeError("could not read the created API key")
    key = str(key).strip()
    log(f"API key = {key}")
    return key


def logout(page: Page) -> None:
    try:
        page.goto("https://dashboard.webshare.io/dashboard", wait_until="domcontentloaded")
        page.wait_for_timeout(2500)
        page.click("button:has-text('Account')")
        page.wait_for_timeout(1200)
        page.click("li:has-text('Logout')")
        page.wait_for_timeout(3000)
    except Exception:
        # fall back to clearing cookies
        try:
            page.context.clear_cookies()
        except Exception:
            pass


# ----------------------------------------------------------------------------
# Proxies
# ----------------------------------------------------------------------------
def load_proxies() -> list[dict]:
    if not PROXY_FILE or not Path(PROXY_FILE).exists():
        return []
    out = []
    for line in Path(PROXY_FILE).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        url = line if "://" in line else f"http://{line}"
        out.append({"server": url})
    return out


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def run_one(pw, n: int, proxy: dict | None) -> Account:
    email = password = ""
    acc = Account(n=n, email="", password="", proxy=(proxy or {}).get("server"))
    browser = pw.chromium.launch(headless=HEADLESS, args=["--disable-blink-features=AutomationControlled"])
    ctx = browser.new_context(
        proxy=proxy,
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        ),
        viewport={"width": 1440, "height": 900},
        locale="en-US",
    )
    ctx.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined})")
    page = ctx.new_page()
    zpage = ctx.new_page()

    try:
        password = DEFAULT_PASSWORD if os.environ.get("WEBSHARE_PASSWORD") else rand_password()
        zenvex = Zenvex(zpage)
        email = zenvex.new_address()
        acc.email, acc.password = email, password

        # register
        try:
            register(page, email, password)
        except RuntimeError as e:
            log(f"register blocked ({e}); trying password-reset/activation path anyway")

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
            # maybe already logged in; else login
            try:
                _login(page, email, password)
                page.wait_for_timeout(4000)
                acc.verified = "/dashboard" in page.url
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
        try:
            browser.close()
        except Exception:
            pass
    return acc


def main() -> None:
    ap = argparse.ArgumentParser(description="Webshare account farm (end to end)")
    ap.add_argument("--count", type=int, default=5, help="number of accounts to create")
    ap.add_argument("--out", default="accounts.json", help="output JSON file")
    ap.add_argument("--start-at", type=int, default=1, help="starting index (for numbering)")
    args = ap.parse_args()

    proxies = load_proxies()
    if proxies:
        log(f"loaded {len(proxies)} proxies for IP rotation")
    else:
        log("no PROXY_FILE set -> using direct connection for all accounts")

    accounts: list[Account] = []
    with sync_playwright() as pw:
        for i in range(args.count):
            n = args.start_at + i
            proxy = proxies[i % len(proxies)] if proxies else None
            log(f"===== account {n}/{args.start_at + args.count - 1} =====")
            acc = run_one(pw, n, proxy)
            accounts.append(acc)
            _save(args.out, accounts)
            if acc.status != "ok":
                log("waiting 20s before next attempt ...")
                time.sleep(20)
            human_pause(2, 5)

    ok = [a for a in accounts if a.status == "ok"]
    log(f"done: {len(ok)}/{len(accounts)} succeeded -> {args.out}")


def _save(path: str, accounts: list[Account]) -> None:
    Path(path).write_text(json.dumps([asdict(a) for a in accounts], indent=2))
    try:
        from artifact_io import write_text  # type: ignore

        write_text(Path(path).name, Path(path).read_text())
    except Exception:
        pass


if __name__ == "__main__":
    main()
