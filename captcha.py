#!/usr/bin/env python3
"""
Captcha auto-detect + auto-solve for reCAPTCHA v2 (invisible or checkbox).

Public API
----------
    info = detect(page)                 # -> dict: present, sitekey, size, challengeVisible, textarea, callbackReady
    if info["present"]:
        token = solve(info["sitekey"], page.url)   # -> str token
        inject(page, token)                        # writes token + fires site callback
        submit(page)                               # click submit again

Solver backends (first one with a key wins):
  * CapSolver   -> CAPSOLVER_API_KEY    (ReCaptchaV2TaskProxyLess)
  * 2Captcha    -> TWOCAPTCHA_API_KEY   (userrecaptcha)
  * AntiCaptcha -> ANTICAPTCHA_API_KEY  (RecaptchaV2TaskProxyless)
  * manual      -> CAPTCHA_MANUAL=1     (prints instructions, waits for token on stdin)

No key configured -> CaptchaError with a clear message.
"""
from __future__ import annotations

import os
import re
import sys
import time

try:
    from playwright.sync_api import Page
except ImportError:  # allow import for unit tests without playwright
    Page = object  # type: ignore

CAPSOLVER_KEY = os.environ.get("CAPSOLVER_API_KEY", "").strip()
TWOCAPTCHA_KEY = os.environ.get("TWOCAPTCHA_API_KEY", "").strip()
ANTICAPTCHA_KEY = os.environ.get("ANTICAPTCHA_API_KEY", "").strip()
MANUAL = os.environ.get("CAPTCHA_MANUAL", "").strip() in ("1", "true", "yes")
AUDIO = os.environ.get("CAPTCHA_AUDIO", "").strip() in ("1", "true", "yes")

DETECT_JS = r"""
(() => {
  const info = { present:false, sitekey:null, size:null, challengeVisible:false,
                 textarea:false, callbackReady:false, kind:'recaptcha_v2' };
  const html = document.documentElement.innerHTML;
  const sk = html.match(/6L[A-Za-z0-9_-]{30,}/);
  if (sk) info.sitekey = sk[0];
  document.querySelectorAll('iframe').forEach(f => {
    if (!/recaptcha/.test(f.src)) return;
    const m = f.src.match(/[?&]k=([A-Za-z0-9_-]{20,})/);
    if (m) info.sitekey = m[1];
    if (/size=invisible/.test(f.src)) info.size = 'invisible';
    if (/bframe/.test(f.src) && f.clientWidth > 0 && f.clientHeight > 0) info.challengeVisible = true;
  });
  // hCaptcha / turnstile detection (best-effort)
  if (!info.sitekey) {
    const h = document.querySelector('[data-hcaptcha-sitekey], iframe[src*="hcaptcha"]');
    if (h) { info.kind = 'hcaptcha'; const m = (h.getAttribute && h.getAttribute('data-hcaptcha-sitekey')) || (h.src||'').match(/sitekey=([A-Za-z0-9_-]+)/)?.[1]; if (m) info.sitekey = m; }
    const t = document.querySelector('[data-sitekey][class*="turnstile"], iframe[src*="turnstile"]');
    if (t) info.kind = 'turnstile';
  }
  info.textarea = !!document.querySelector(
    'textarea[name="g-recaptcha-response"], #g-recaptcha-response, .g-recaptcha-response');
  try {
    const cfg = window.___grecaptcha_cfg;
    const c = cfg && cfg.clients ? Object.values(cfg.clients)[0] : null;
    info.callbackReady = !!(c && c.v && c.v.v && typeof c.v.v.callback === 'function');
  } catch (e) {}
  info.present = !!(info.sitekey || info.textarea || info.challengeVisible);
  return JSON.stringify(info);
})()
"""

INJECT_JS = r"""
(token) => {
  const setNative = (el, value) => {
    const proto = Object.getPrototypeOf(el);
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  document.querySelectorAll(
    'textarea[name="g-recaptcha-response"], #g-recaptcha-response, .g-recaptcha-response'
  ).forEach(el => setNative(el, token));
  // fire the site's success callback registered with grecaptcha.render
  try {
    const cfg = window.___grecaptcha_cfg;
    if (cfg && cfg.clients) {
      Object.values(cfg.clients).forEach(c => {
        try { if (c.v && c.v.v && typeof c.v.v.callback === 'function') c.v.v.callback(token); } catch (e) {}
      });
    }
  } catch (e) {}
  return true;
}
"""


class CaptchaError(RuntimeError):
    pass


def detect(page: Page) -> dict:
    """Return captcha info dict (present/sitekey/size/challengeVisible/...)."""
    import json

    try:
        raw = page.evaluate(DETECT_JS)
        return json.loads(raw)
    except Exception as e:
        return {
            "present": False,
            "sitekey": None,
            "size": None,
            "challengeVisible": False,
            "textarea": False,
            "callbackReady": False,
            "kind": None,
            "error": str(e),
        }


def solve(sitekey: str, page_url: str, kind: str = "recaptcha_v2", page: Page | None = None) -> str:
    """Solve the captcha and return a token string.

    Order: paid keys first (fast, reliable), then free local audio (if page given
    and CAPTCHA_AUDIO=1), then manual.
    """
    if not sitekey and not (AUDIO and page is not None):
        raise CaptchaError("no sitekey detected")
    if kind not in ("recaptcha_v2", "v2"):
        raise CaptchaError(f"unsupported captcha kind: {kind}")

    if CAPSOLVER_KEY:
        return _capsolver(sitekey, page_url)
    if TWOCAPTCHA_KEY:
        return _twocaptcha(sitekey, page_url)
    if ANTICAPTCHA_KEY:
        return _anticaptcha(sitekey, page_url)
    if AUDIO and page is not None:
        return _audio(page)
    if MANUAL:
        return _manual(sitekey, page_url)
    raise CaptchaError(
        "no solver configured; set CAPSOLVER_API_KEY / TWOCAPTCHA_API_KEY / "
        "ANTICAPTCHA_API_KEY, or CAPTCHA_MANUAL=1, or CAPTCHA_AUDIO=1"
    )


def inject(page: Page, token: str) -> None:
    page.evaluate(INJECT_JS, token)


def solve_and_inject(page: Page, submit=None, timeout_s: int = 180) -> str:
    """Detect, solve, inject, and optionally re-submit. Returns the token."""
    info = detect(page)
    if not info.get("present"):
        raise CaptchaError("no captcha detected on page")
    token = solve(info["sitekey"], page.url, info.get("kind") or "recaptcha_v2", page=page)
    inject(page, token)
    if submit is not None:
        time.sleep(0.5)
        try:
            submit()
        except Exception:
            pass
    return token


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------
def _capsolver(sitekey: str, page_url: str) -> str:
    import requests

    print("[captcha] solving with CapSolver ...", flush=True)
    r = requests.post(
        "https://api.capsolver.com/createTask",
        json={
            "clientKey": CAPSOLVER_KEY,
            "task": {
                "type": "ReCaptchaV2TaskProxyLess",
                "websiteURL": page_url,
                "websiteKey": sitekey,
            },
        },
        timeout=30,
    )
    data = r.json()
    task_id = data.get("taskId")
    if not task_id:
        raise CaptchaError(f"CapSolver createTask failed: {data}")
    deadline = time.time() + 180
    while time.time() < deadline:
        time.sleep(3)
        d = requests.post(
            "https://api.capsolver.com/getTaskResult",
            json={"clientKey": CAPSOLVER_KEY, "taskId": task_id},
            timeout=30,
        ).json()
        if d.get("status") == "ready":
            tok = (d.get("solution") or {}).get("gRecaptchaResponse")
            if not tok:
                raise CaptchaError(f"CapSolver no token: {d}")
            print("[captcha] solved", flush=True)
            return tok
        if d.get("status") == "failed":
            raise CaptchaError(f"CapSolver failed: {d.get('errorDescription')}")
    raise CaptchaError("CapSolver timeout")


def _twocaptcha(sitekey: str, page_url: str) -> str:
    import requests

    print("[captcha] solving with 2Captcha ...", flush=True)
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
    ).json()
    if r.get("status") != 1:
        raise CaptchaError(f"2Captcha in.php failed: {r}")
    cid = r["request"]
    deadline = time.time() + 240
    while time.time() < deadline:
        time.sleep(5)
        d = requests.get(
            "https://2captcha.com/res.php",
            params={"key": TWOCAPTCHA_KEY, "action": "get", "id": cid, "json": 1},
            timeout=30,
        ).json()
        if d.get("status") == 1:
            print("[captcha] solved", flush=True)
            return d["request"]
        if d.get("request") not in ("CAPCHA_NOT_READY", "CAPTCHA_NOT_READY"):
            raise CaptchaError(f"2Captcha error: {d}")
    raise CaptchaError("2Captcha timeout")


def _anticaptcha(sitekey: str, page_url: str) -> str:
    import requests

    print("[captcha] solving with AntiCaptcha ...", flush=True)
    r = requests.post(
        "https://api.anti-captcha.com/createTask",
        json={
            "clientKey": ANTICAPTCHA_KEY,
            "task": {
                "type": "RecaptchaV2TaskProxyless",
                "websiteURL": page_url,
                "websiteKey": sitekey,
            },
        },
        timeout=30,
    ).json()
    task_id = r.get("taskId")
    if not task_id:
        raise CaptchaError(f"AntiCaptcha createTask failed: {r}")
    deadline = time.time() + 180
    while time.time() < deadline:
        time.sleep(3)
        d = requests.post(
            "https://api.anti-captcha.com/getTaskResult",
            json={"clientKey": ANTICAPTCHA_KEY, "taskId": task_id},
            timeout=30,
        ).json()
        if d.get("status") == "ready":
            tok = (d.get("solution") or {}).get("gRecaptchaResponse")
            if not tok:
                raise CaptchaError(f"AntiCaptcha no token: {d}")
            print("[captcha] solved", flush=True)
            return tok
        if d.get("status") == "failed":
            raise CaptchaError(f"AntiCaptcha failed: {d.get('errorDescription')}")
    raise CaptchaError("AntiCaptcha timeout")


def _audio(page: Page) -> str:
    """Free local audio-challenge solver (see audio_solver.py)."""
    from audio_solver import solve_audio

    print("[captcha] solving with local Whisper audio ...", flush=True)
    return solve_audio(page)


def _manual(sitekey: str, page_url: str) -> str:
    print("\n=== MANUAL CAPTCHA ===", flush=True)
    print(f"page : {page_url}", flush=True)
    print(f"key  : {sitekey}", flush=True)
    print("Open the page, solve the captcha, then paste the g-recaptcha-response value here.", flush=True)
    sys.stdout.write("token> ")
    sys.stdout.flush()
    tok = sys.stdin.readline().strip()
    if not tok:
        raise CaptchaError("no manual token provided")
    return tok


if __name__ == "__main__":
    # quick self-test of the detection regexes
    assert re.search(r"6L[A-Za-z0-9_-]{30,}", "x6LeHZ6UUAAAAAKat_YS--O2tj_by3gv3r_l03j9dy")
    print("captcha.py ok; backends:",
          "capsolver" if CAPSOLVER_KEY else "-",
          "2captcha" if TWOCAPTCHA_KEY else "-",
          "anticaptcha" if ANTICAPTCHA_KEY else "-",
          "manual" if MANUAL else "-")
