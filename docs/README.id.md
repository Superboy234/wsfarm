<div align="center">

<img src="../docs/assets/logo.png" alt="WSFarm logo" width="160" />

# WSFarm

**Otomasi akun Webshare end-to-end — email baru, pendaftaran, penyelesaian reCAPTCHA, aktivasi, dan pembuatan API key.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Playwright](https://img.shields.io/badge/Playwright-1.44%2B-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![Lisensi](https://img.shields.io/badge/Lisensi-MIT-blue.svg)](../LICENSE)
[![Status](https://img.shields.io/badge/status-stabil-brightgreen.svg)](#)

[English](../README.md) · [Bahasa Indonesia](README.id.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Deutsch](README.de.md)

</div>

---

## Ringkasan

WSFarm mengendalikan browser sungguhan untuk membuat akun Webshare dari awal
sampai selesai. Untuk setiap akun ia membuat inbox sekali-pakai, mendaftar dengan
password acak, mendeteksi dan menyelesaikan reCAPTCHA, membuka tautan aktivasi,
membuat API key dengan label acak, lalu menyimpan semuanya ke JSON.

Dibangun dengan **Playwright** dan lapisan **captcha** modular yang mendukung
CapSolver, 2Captcha, AntiCaptcha, solver audio Whisper lokal gratis, dan mode manual.

## Fitur

- **Email baru tiap akun** — inbox sekali-pakai Zenvex, prefix diacak otomatis
- **Kredensial acak** — password dan label API key dibuat per proses
- **Deteksi + selesaikan captcha otomatis** — reCAPTCHA v2, backend solver pluggable
- **Injeksi token** — menulis `g-recaptcha-response` dan memicu callback situs
- **Aktivasi** — membaca tautan aktivasi dari inbox secara otomatis
- **Ekstraksi API key** — membuat dan membaca key lengkap lewat clipboard
- **Rotasi proxy** — satu proxy per baris, bergilir per akun
- **Output yang bisa dilanjutkan** — `accounts.json` ditulis setelah tiap akun

## Modul captcha

WSFarm menyertakan `captcha.py` mandiri yang mendeteksi widget dan menyuntikkan
token hasil solver. Contoh hasil deteksi langsung:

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

| Backend | Env var | Biaya |
|---|---|---|
| CapSolver | `CAPSOLVER_API_KEY` | ~$1–3 / 1000 |
| 2Captcha | `TWOCAPTCHA_API_KEY` | ~$1–3 / 1000 |
| AntiCaptcha | `ANTICAPTCHA_API_KEY` | ~$1–3 / 1000 |
| Whisper audio lokal | `CAPTCHA_AUDIO=1` | gratis |
| Manual | `CAPTCHA_MANUAL=1` | gratis |

> **Catatan:** Webshare memakai reCAPTCHA *invisible* (widget 0×0, tanpa checkbox).
> Solver audio Whisper gratis hanya bekerja pada varian checkbox; untuk Webshare
> gunakan layanan token atau mode manual.

## Kebutuhan

- Python 3.10+
- Playwright (dipasang oleh `install.sh`)
- Kunci solver captcha (atau `CAPTCHA_MANUAL=1`)
- Opsional: `faster-whisper` untuk solver audio gratis

## Instalasi

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

Atau manual:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install --with-deps chromium
```

## Penggunaan

```bash
# cek proxy dulu
python test_proxies.py proxies.txt

# selesaikan captcha dengan layanan
export CAPSOLVER_API_KEY="CAP-xxxxxxxx"

# buat 5 akun
python webshare_farm.py --count 5 --out accounts.json
```

Mode manual / gratis:

```bash
CAPTCHA_MANUAL=1 python webshare_farm.py --count 5 --out accounts.json
```

### Opsi CLI

| Flag | Default | Keterangan |
|---|---|---|
| `--count` | `5` | jumlah akun yang dibuat |
| `--out` | `accounts.json` | file JSON keluaran |
| `--start-at` | `1` | indeks awal penomoran |

### Variabel lingkungan

| Var | Default | Keterangan |
|---|---|---|
| `CAPSOLVER_API_KEY` | – | kunci CapSolver (disarankan) |
| `TWOCAPTCHA_API_KEY` | – | kunci 2Captcha |
| `ANTICAPTCHA_API_KEY` | – | kunci AntiCaptcha |
| `CAPTCHA_AUDIO` | – | `1` untuk solver audio Whisper gratis |
| `CAPTCHA_MANUAL` | – | `1` untuk menyelesaikan manual |
| `WEBSHARE_PASSWORD` | acak | password tetap untuk semua akun |
| `PROXY_FILE` | `proxies.txt` | daftar proxy untuk rotasi IP |
| `HEADLESS` | `1` | `0` untuk melihat browser |

## Format keluaran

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

## Struktur proyek

```
wsfarm/
├── webshare_farm.py      # orkestrator
├── captcha.py            # deteksi + solver + injeksi
├── audio_solver.py       # solver Whisper lokal gratis
├── test_proxies.py       # pengecek proxy
├── install.sh            # setup sekali jalan
├── requirements.txt
├── proxies.example.txt
└── docs/                 # README terjemahan + aset
```

## Pemecahan masalah

- **Proxy gagal** — jalankan `python test_proxies.py proxies.txt`; ganti yang `FAIL`.
- **Captcha tidak terselesaikan** — pastikan saldo kunci solver cukup, atau pakai `CAPTCHA_MANUAL=1`.
- **Pendaftaran diblokir** — Webshare menilai risiko per IP; rotasi proxy (1–2 akun/IP).

## Kontribusi

Issue dan pull request dipersilakan. Jaga perubahan tetap fokus dan uji terhadap
alur langsung sebelum membuka PR.

## Lisensi

Dirilis di bawah Lisensi MIT. Lihat [LICENSE](../LICENSE).

<div align="center"><sub>Dibangun dengan Playwright. Gunakan secara bertanggung jawab dan sesuai ketentuan situs target.</sub></div>
