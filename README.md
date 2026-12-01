<div align="center">

<img src="docs/assets/logo.png" alt="WSFarm logo" width="160" />

# WSFarm

**End-to-end Webshare account automation with a modern PyQt6 Control Center, multi-source IP purity inspector, SOCKS5 bridge, and deduplicated proxy export.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PyQt6](https://img.shields.io/badge/GUI-PyQt6-41CD52?logo=qt&logoColor=white)](https://pypi.org/project/PyQt6/)
[![Playwright](https://img.shields.io/badge/Playwright-1.44%2B-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-555?logo=linux&logoColor=white)](#requirements)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

[English](README.md) · [Bahasa Indonesia](docs/README.id.md) · [Español](docs/README.es.md) · [日本語](docs/README.ja.md) · [Deutsch](docs/README.de.md)

</div>

---

## Overview

WSFarm drives Playwright Chromium to automate Webshare account creation, email activation, API key generation, and Webshare API v2 proxy list export. It ships with both a CLI orchestrator (`webshare_farm.py`) and a dark-themed **PyQt6 Control Center** (`wsfarm_gui.py`) that includes a high-concurrency IP purity inspector (`test_proxies.py`).

## Features

- **PyQt6 Control Center (`wsfarm_gui.py`)**
  - 4-page sidebar layout: **Run Workbench**, **Proxy Pool & IP Purity Lab**, **Accounts & Exported List**, and **System Settings**.
  - **3-way network mode switcher**: Local Direct (system network / NordVPN), Custom Pool (`proxies.txt`), and Exported Pool (`exported_proxies.txt`), synced across pages with isolated purity reports.
  - **Unique IP visibility & IP-level deduplication**: Live badges display both total lines and unique IPs (highlighting duplicate overlap), with 1-click IP deduplication and IP-deduplicated feedback merging.
  - **Auto-saved workspace settings**: Changes to mode, count, checkboxes, paths, keys, and window size automatically persist to `.env` via atomic writes and restore on next launch.
- **High-Speed Multi-Source IP Purity Inspector (`test_proxies.py`)**
  - 24-worker concurrent HTTP probe for reachability, exit IP, and RTT latency (supports `--direct` for local/VPN egress).
  - Parallel 3-source purity enrichment: `ip-api.com/batch` + `proxycheck.io/v2` + **AbuseIPDB v2 multi-key rotation** (automatic round-robin and `429`/`401`/`403` failover via `ABUSEIPDB_API_KEYS`).
  - **24-hour local TTL cache (`ip_purity_cache.json`)** with per-batch exit-IP deduplication to eliminate redundant API queries.
- **Reliable Email & Activation Flow (`webshare_farm.py`)**
  - Default `mail.tm` public REST API inbox (domain cache + `429` retry backoff), plus `manual` stdin and legacy `zenvex` providers.
  - 3-tier activation link extraction supporting SendGrid click-tracking redirects.
  - Event-driven waits, fast React-safe typing (`TYPE_DELAY_MS`, default `6ms`), isolated per-account `BrowserContext`, and resumable atomic `accounts.json` writes.
- **Authenticated SOCKS5 & Shorthand Proxy Support (`proxy_bridge.py`)**
  - Local loopback HTTP CONNECT -> authenticated SOCKS5 bridge so Chromium works cleanly with credentialed SOCKS5 proxies (e.g. NordVPN SOCKS5).
  - Accepts `http://user:pass@host:port`, `socks5://user:pass@host:port`, `host:port:user:pass`, and `user:pass:host:port` (auto-selecting `socks5://` for port `1080` or `socks` hosts).
- **Webshare API v2 Proxy Export & Deduplicated Feedback**
  - Automatically fetches each account's allocated proxy list into `accounts.json` and `exported_proxies.txt`.
  - Optional `--auto-feedback` merges newly discovered unique-IP proxies into `proxies.txt` and the live rotation pool.
  - *Note on Webshare Free Plan*: Webshare assigns the same shared 10-IP free pool to every free account (with independent 1 GB/month bandwidth per account). `exported_proxies.txt` keeps all credentials for bandwidth stacking, while IP-deduplicated feedback prevents duplicating the same exit IPs inside `proxies.txt`.

## Requirements

- Python 3.10+
- Playwright Chromium (`python -m playwright install chromium`)
- PyQt6 (for the desktop GUI) and PySocks (for SOCKS5 proxies) — included in `requirements.txt`
- Optional: AbuseIPDB API key(s) for per-IP abuse scoring, or a captcha solver API key (defaults to visible browser + manual verification)

## Installation

Linux / macOS:

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

Windows (PowerShell):

```powershell
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m playwright install chromium
```

## Usage

### Desktop GUI (recommended)

```bash
python wsfarm_gui.py
```

### CLI — Proxy & Direct IP Purity Inspector

```bash
# Check custom proxy list (24 concurrent workers, 24h local cache)
python test_proxies.py proxies.txt

# Check local direct / system VPN (e.g. NordVPN) egress IP
python test_proxies.py --direct

# Force fresh API lookups and export JSON report
python test_proxies.py exported_proxies.txt --force-refresh --json-out last_purity_report_exported.json
```

### CLI — Account Orchestrator

```bash
# Default: visible browser, manual verification, mail.tm REST inbox
python webshare_farm.py --count 5 --out accounts.json

# Direct local / system VPN mode with IP-deduplicated auto-feedback
python webshare_farm.py --count 3 --direct --auto-feedback

# Headless with a configured solver key
CAPSOLVER_API_KEY="CAP-xxxxxxxx" CAPTCHA_MANUAL=0 HEADLESS=1 python webshare_farm.py --count 5 --out accounts.json
```

### CLI options (`webshare_farm.py`)

| Flag | Default | Description |
|---|---|---|
| `--count` | `5` | Number of accounts to create |
| `--out` | `accounts.json` | Output JSON file (loads and appends to existing records) |
| `--start-at` | auto (`last n + 1`, or `1`) | Starting index for account numbering |
| `--mail-provider` | `mailtm` | Email provider (`mailtm`, `manual`, or `zenvex`) |
| `--auto-feedback` | off | Merge newly exported unique-IP proxies into `PROXY_FILE` and live rotation |
| `--direct` | off | Bypass proxy files and use local network / system VPN |

### Environment variables (`.env` or shell)

Shell variables take precedence over `.env`. The GUI automatically saves and restores its state in `.env`.

| Var | Default | Description |
|---|---|---|
| `HEADLESS` | `0` | `0` for visible browser, `1` for headless |
| `CAPTCHA_MANUAL` | `1` | `1` for manual verification in browser, `0` to use configured solver |
| `MAIL_PROVIDER` | `mailtm` | `mailtm`, `manual`, or `zenvex` |
| `USE_PROXY` | `1` | `0` for direct local / system VPN, `1` to use `PROXY_FILE` |
| `PROXY_FILE` | `proxies.txt` | Proxy list path for IP rotation |
| `AUTO_FEEDBACK_PROXIES` | `0` | `1` to auto-merge unique-IP exported proxies back into `PROXY_FILE` |
| `ABUSEIPDB_API_KEYS` | – | Comma- or newline-separated AbuseIPDB v2 keys for round-robin rotation |
| `TYPE_DELAY_MS` | `6` | Per-character keyboard delay (ms) for React-controlled signup fields |
| `FORCE_UI_LOGOUT` | `0` | `1` to click UI Logout before closing each isolated `BrowserContext` |
| `WEBSHARE_PASSWORD` | random | Optional fixed password for created accounts |
| `CAPSOLVER_API_KEY` | – | CapSolver API key |
| `TWOCAPTCHA_API_KEY` | – | 2Captcha API key |
| `ANTICAPTCHA_API_KEY` | – | AntiCaptcha API key |
| `CAPTCHA_AUDIO` | `0` | `1` to use the optional Whisper audio solver |

## Output format

```json
[
  {
    "n": 1,
    "email": "user12345@example.test",
    "password": "TestPass12345!",
    "api_key": "example_webshare_api_key_000000000000000",
    "label": "demoab",
    "verified": true,
    "status": "ok",
    "error": null,
    "proxy": null,
    "proxies": [
      "192.0.2.10:6014:username:password"
    ]
  }
]
```

## Project layout

```
wsfarm/
├── wsfarm_gui.py         # Modern PyQt6 Control Center (4 pages, auto-save, purity UI)
├── webshare_farm.py      # End-to-end orchestrator, mail.tm client, Webshare API v2 export
├── test_proxies.py       # Concurrent proxy/direct inspector + AbuseIPDB multi-key + 24h cache
├── proxy_bridge.py       # Local HTTP CONNECT -> authenticated SOCKS5 bridge
├── captcha.py            # Verification widget detector + backend dispatcher
├── audio_solver.py       # Optional local Whisper audio solver
├── tests/                # Offline unit tests
├── install.sh            # One-shot Linux/macOS setup
├── requirements.txt
├── proxies.example.txt
└── docs/                 # Translated READMEs + logo assets
```

## Troubleshooting

- **Proxies fail or high risk** — run `python test_proxies.py proxies.txt` (or use the GUI Purity Lab) and remove dead/high-risk entries.
- **Duplicate IPs in `exported_proxies.txt`** — Webshare's free tier shares the same 10 exit IPs across free accounts (each account adds 1 GB/month quota). Use **按 IP 去重** / **反哺新 IP → 自訂池** to keep unique IPs in `proxies.txt`.
- **SOCKS5 authentication errors** — ensure `PySocks` is installed (`pip install -r requirements.txt`); `proxy_bridge.py` automatically bridges credentialed `socks5://` proxies for Chromium.

## Contributing

Issues and pull requests are welcome. Run the offline test suite before submitting changes:

```bash
QT_QPA_PLATFORM=offscreen python -m unittest discover -s tests -v
```

## License

Released under the MIT License. See [LICENSE](LICENSE).

<div align="center"><sub>Built with Playwright &amp; PyQt6. Use responsibly and in line with the target site's terms.</sub></div>
