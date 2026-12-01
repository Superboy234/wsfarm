<div align="center">

<img src="docs/assets/logo.png" alt="WSFarm logo" width="160" />

# WSFarm

**End-to-end Webshare account automation — fresh email, signup, reCAPTCHA solving, activation, and API-key generation.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Playwright](https://img.shields.io/badge/Playwright-1.44%2B-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-555?logo=linux&logoColor=white)](#requirements)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-stable-brightgreen.svg)](#)
[![Captcha](https://img.shields.io/badge/captcha-reCAPTCHA%20v2-orange.svg)](#captcha-module)
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

[English](README.md) · [Bahasa Indonesia](docs/README.id.md) · [Español](docs/README.es.md) · [日本語](docs/README.ja.md) · [Deutsch](docs/README.de.md)

</div>

---

## Overview

WSFarm drives a real browser to create Webshare accounts end to end. For every
account it generates a disposable inbox, registers with a random password,
detects and solves the reCAPTCHA, follows the activation link, creates an API
key with a random label, and writes everything to JSON.

It is built on **Playwright** and a modular **captcha** layer that supports
CapSolver, 2Captcha, AntiCaptcha, a free local Whisper audio solver, and a
manual fallback.

## Features

- **Fresh email per account** — Zenvex disposable inbox, auto-randomized prefix
- **Random credentials** — password and API-key label generated per run
- **Auto captcha detect + solve** — reCAPTCHA v2, pluggable solver backends
- **Token injection** — writes `g-recaptcha-response` and fires the site callback
- **Activation** — reads the activation link from the inbox automatically
- **API key extraction** — creates and reads the full key via clipboard
- **Proxy rotation** — one proxy per line, rotates per account
- **Resumable output** — `accounts.json` written after every account

## Captcha module

WSFarm ships a self-contained `captcha.py` that detects the widget and injects a
solved token. Live detection output:

```json
{
  "present": true,
  "sitekey": "6LeHZ6UUAAAAAKat_YS--O2tj_by3gv3r_l03j9d",
  "size": "invisible",
  "challengeVisible": true,
  "textarea": true,
  "callbackReady": true,
  "kind": "recaptcha_v2"
}
```

| Backend | Env var | Cost |
|---|---|---|
| CapSolver | `CAPSOLVER_API_KEY` | ~$1–3 / 1000 |
| 2Captcha | `TWOCAPTCHA_API_KEY` | ~$1–3 / 1000 |
| AntiCaptcha | `ANTICAPTCHA_API_KEY` | ~$1–3 / 1000 |
| Local Whisper audio | `CAPTCHA_AUDIO=1` | free |
| Manual | `CAPTCHA_MANUAL=1` | free |

> **Note:** Webshare uses an *invisible* reCAPTCHA (0×0 widget, no checkbox). The
> free Whisper audio solver only works on the checkbox variant; for Webshare use a
> token service or manual mode.

## Requirements

- Python 3.10+
- Playwright (installed by `install.sh`)
- A captcha solver key (or `CAPTCHA_MANUAL=1`)
- Optional: `faster-whisper` for the free audio solver

## Installation

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

Or manually (Linux / macOS):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install --with-deps chromium
```

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m playwright install chromium
```

## Usage

```bash
# check proxies first
python test_proxies.py proxies.txt

# solve captcha with a service
export CAPSOLVER_API_KEY="CAP-xxxxxxxx"

# create 5 accounts
python webshare_farm.py --count 5 --out accounts.json
```

Manual / free mode:

```bash
CAPTCHA_MANUAL=1 python webshare_farm.py --count 5 --out accounts.json
```

### CLI options

| Flag | Default | Description |
|---|---|---|
| `--count` | `5` | number of accounts to create |
| `--out` | `accounts.json` | output JSON file (loads and appends to existing records) |
| `--start-at` | auto (`last n + 1`, or `1`) | starting index for numbering |

### Environment variables

Variables can be exported in the shell or placed in a local `.env` file in the project root (shell values take precedence).

| Var | Default | Description |
|---|---|---|
| `CAPSOLVER_API_KEY` | – | CapSolver key (preferred) |
| `TWOCAPTCHA_API_KEY` | – | 2Captcha key |
| `ANTICAPTCHA_API_KEY` | – | AntiCaptcha key |
| `CAPTCHA_AUDIO` | – | `1` to use the free Whisper audio solver |
| `CAPTCHA_MANUAL` | – | `1` to solve manually |
| `WEBSHARE_PASSWORD` | random | fixed password for all accounts |
| `PROXY_FILE` | `proxies.txt` | proxy list for IP rotation |
| `HEADLESS` | `1` | `0` to watch the browser |

## Output format

```json
[
  {
    "n": 1,
    "email": "zcg67f7@znvx.me",
    "password": "TestPass12345!",
    "api_key": "q593cltre4ll2678p0t2k00ztc08u11zah4nbvbw",
    "label": "kxqpmd",
    "verified": true,
    "status": "ok",
    "error": null,
    "proxy": null
  }
]
```

## Project layout

```
wsfarm/
├── webshare_farm.py      # orchestrator
├── captcha.py            # detect + solve + inject
├── audio_solver.py       # free local Whisper solver
├── test_proxies.py       # proxy checker
├── install.sh            # one-shot setup
├── requirements.txt
├── proxies.example.txt
└── docs/                 # translated READMEs + assets
```

## Troubleshooting

- **Proxies fail** — run `python test_proxies.py proxies.txt`; replace any `FAIL`.
- **Captcha not solved** — confirm your solver key has balance, or use `CAPTCHA_MANUAL=1`.
- **Signup blocked** — Webshare risk-scores per IP; rotate proxies (1–2 accounts/IP).

## Contributing

Issues and pull requests are welcome. Please keep changes focused and test them
against the live flow before opening a PR.

## License

Released under the MIT License. See [LICENSE](LICENSE).

<div align="center"><sub>Built with Playwright. Use responsibly and in line with the target site's terms.</sub></div>
