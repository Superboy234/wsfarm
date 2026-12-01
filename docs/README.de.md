<div align="center">

<img src="../docs/assets/logo.png" alt="WSFarm logo" width="160" />

# WSFarm

**End-to-End-Automatisierung für Webshare-Konten — neue E-Mail, Registrierung, reCAPTCHA-Lösung, Aktivierung und API-Schlüssel-Erstellung.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Playwright](https://img.shields.io/badge/Playwright-1.44%2B-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![Lizenz](https://img.shields.io/badge/Lizenz-MIT-blue.svg)](../LICENSE)
[![Status](https://img.shields.io/badge/Status-stabil-brightgreen.svg)](#)

[English](../README.md) · [Bahasa Indonesia](README.id.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Deutsch](README.de.md)

</div>

---

## Überblick

WSFarm steuert einen echten Browser, um Webshare-Konten von Anfang bis Ende zu
erstellen. Für jedes Konto erzeugt es ein Wegwerf-Postfach, registriert sich mit
einem Zufallspasswort, erkennt und löst das reCAPTCHA, folgt dem
Aktivierungslink, erstellt einen API-Schlüssel mit zufälligem Label und schreibt
alles in JSON.

Es basiert auf **Playwright** und einer modularen **captcha**-Schicht, die
CapSolver, 2Captcha, AntiCaptcha, einen kostenlosen lokalen Whisper-Audio-Solver
und einen manuellen Fallback unterstützt.

## Funktionen

- **Neue E-Mail pro Konto** — Zenvex-Wegwerf-Postfach, automatisch randomisiertes Präfix
- **Zufällige Zugangsdaten** — Passwort und API-Key-Label pro Lauf erzeugt
- **Automatische Captcha-Erkennung + -Lösung** — reCAPTCHA v2, austauschbare Solver
- **Token-Injektion** — schreibt `g-recaptcha-response` und löst den Site-Callback aus
- **Aktivierung** — liest den Aktivierungslink automatisch aus dem Postfach
- **API-Key-Extraktion** — erstellt und liest den vollständigen Schlüssel über die Zwischenablage
- **Proxy-Rotation** — ein Proxy pro Zeile, rotiert pro Konto
- **Fortsetzbare Ausgabe** — `accounts.json` nach jedem Konto geschrieben

## Captcha-Modul

WSFarm enthält ein eigenständiges `captcha.py`, das das Widget erkennt und ein
gelöstes Token injiziert. Live-Erkennungsausgabe:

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

| Backend | Umgebungsvariable | Kosten |
|---|---|---|
| CapSolver | `CAPSOLVER_API_KEY` | ~1–3 $ / 1000 |
| 2Captcha | `TWOCAPTCHA_API_KEY` | ~1–3 $ / 1000 |
| AntiCaptcha | `ANTICAPTCHA_API_KEY` | ~1–3 $ / 1000 |
| Lokales Whisper-Audio | `CAPTCHA_AUDIO=1` | kostenlos |
| Manuell | `CAPTCHA_MANUAL=1` | kostenlos |

> **Hinweis:** Webshare verwendet ein *unsichtbares* reCAPTCHA (0×0-Widget, kein
> Kontrollkästchen). Der kostenlose Whisper-Audio-Solver funktioniert nur bei der
> Checkbox-Variante; für Webshare einen Token-Dienst oder den manuellen Modus nutzen.

## Voraussetzungen

- Python 3.10+
- Playwright (von `install.sh` installiert)
- Ein Captcha-Solver-Schlüssel (oder `CAPTCHA_MANUAL=1`)
- Optional: `faster-whisper` für den kostenlosen Audio-Solver

## Installation

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

Oder manuell:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install --with-deps chromium
```

## Verwendung

```bash
# zuerst Proxys prüfen
python test_proxies.py proxies.txt

# Captcha mit einem Dienst lösen
export CAPSOLVER_API_KEY="CAP-xxxxxxxx"

# 5 Konten erstellen
python webshare_farm.py --count 5 --out accounts.json
```

Manueller / kostenloser Modus:

```bash
CAPTCHA_MANUAL=1 python webshare_farm.py --count 5 --out accounts.json
```

### CLI-Optionen

| Flag | Standard | Beschreibung |
|---|---|---|
| `--count` | `5` | Anzahl zu erstellender Konten |
| `--out` | `accounts.json` | Ausgabe-JSON-Datei |
| `--start-at` | `1` | Startindex der Nummerierung |

### Umgebungsvariablen

| Variable | Standard | Beschreibung |
|---|---|---|
| `CAPSOLVER_API_KEY` | – | CapSolver-Schlüssel (bevorzugt) |
| `TWOCAPTCHA_API_KEY` | – | 2Captcha-Schlüssel |
| `ANTICAPTCHA_API_KEY` | – | AntiCaptcha-Schlüssel |
| `CAPTCHA_AUDIO` | – | `1` für den kostenlosen Whisper-Audio-Solver |
| `CAPTCHA_MANUAL` | – | `1` für manuelle Lösung |
| `WEBSHARE_PASSWORD` | zufällig | festes Passwort für alle Konten |
| `PROXY_FILE` | `proxies.txt` | Proxy-Liste für IP-Rotation |
| `HEADLESS` | `1` | `0` um den Browser zu sehen |

## Ausgabeformat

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

## Projektstruktur

```
wsfarm/
├── webshare_farm.py      # Orchestrator
├── captcha.py            # erkennen + lösen + injizieren
├── audio_solver.py       # kostenloser lokaler Whisper-Solver
├── test_proxies.py       # Proxy-Prüfer
├── install.sh            # Ein-Schritt-Setup
├── requirements.txt
├── proxies.example.txt
└── docs/                 # übersetzte READMEs + Assets
```

## Fehlerbehebung

- **Proxys schlagen fehl** — `python test_proxies.py proxies.txt` ausführen; `FAIL` ersetzen.
- **Captcha nicht gelöst** — Solver-Guthaben prüfen oder `CAPTCHA_MANUAL=1` verwenden.
- **Registrierung blockiert** — Webshare bewertet Risiko pro IP; Proxys rotieren (1–2 Konten/IP).

## Mitwirken

Issues und Pull Requests sind willkommen. Änderungen fokussiert halten und vor dem
PR gegen den Live-Ablauf testen.

## Lizenz

Veröffentlicht unter der MIT-Lizenz. Siehe [LICENSE](../LICENSE).

<div align="center"><sub>Mit Playwright erstellt. Verantwortungsvoll und im Einklang mit den Bedingungen der Zielseite verwenden.</sub></div>
