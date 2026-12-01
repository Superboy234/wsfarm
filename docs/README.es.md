<div align="center">

<img src="../docs/assets/logo.png" alt="WSFarm logo" width="160" />

# WSFarm

**Automatización de cuentas de Webshare de principio a fin — correo nuevo, registro, resolución de reCAPTCHA, activación y generación de API key.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Playwright](https://img.shields.io/badge/Playwright-1.44%2B-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![Licencia](https://img.shields.io/badge/Licencia-MIT-blue.svg)](../LICENSE)
[![Estado](https://img.shields.io/badge/estado-estable-brightgreen.svg)](#)

[English](../README.md) · [Bahasa Indonesia](README.id.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Deutsch](README.de.md)

</div>

---

## Descripción general

WSFarm controla un navegador real para crear cuentas de Webshare de principio a
fin. Para cada cuenta genera una bandeja desechable, se registra con una
contraseña aleatoria, detecta y resuelve el reCAPTCHA, sigue el enlace de
activación, crea una API key con una etiqueta aleatoria y escribe todo en JSON.

Está construido con **Playwright** y una capa **captcha** modular que admite
CapSolver, 2Captcha, AntiCaptcha, un solucionador de audio Whisper local gratuito
y un modo manual.

## Características

- **Correo nuevo por cuenta** — bandeja desechable Zenvex, prefijo aleatorizado
- **Credenciales aleatorias** — contraseña y etiqueta de API key por ejecución
- **Detección + resolución automática de captcha** — reCAPTCHA v2, backends intercambiables
- **Inyección de token** — escribe `g-recaptcha-response` y dispara el callback del sitio
- **Activación** — lee el enlace de activación desde la bandeja automáticamente
- **Extracción de API key** — crea y lee la clave completa vía portapapeles
- **Rotación de proxies** — un proxy por línea, rota por cuenta
- **Salida reanudable** — `accounts.json` escrito tras cada cuenta

## Módulo captcha

WSFarm incluye un `captcha.py` autónomo que detecta el widget e inyecta un token
resuelto. Salida de detección en vivo:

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

| Backend | Variable | Coste |
|---|---|---|
| CapSolver | `CAPSOLVER_API_KEY` | ~$1–3 / 1000 |
| 2Captcha | `TWOCAPTCHA_API_KEY` | ~$1–3 / 1000 |
| AntiCaptcha | `ANTICAPTCHA_API_KEY` | ~$1–3 / 1000 |
| Whisper audio local | `CAPTCHA_AUDIO=1` | gratis |
| Manual | `CAPTCHA_MANUAL=1` | gratis |

> **Nota:** Webshare usa un reCAPTCHA *invisible* (widget 0×0, sin casilla). El
> solucionador de audio Whisper gratuito solo funciona con la variante de casilla;
> para Webshare use un servicio de tokens o el modo manual.

## Requisitos

- Python 3.10+
- Playwright (instalado por `install.sh`)
- Una clave de solucionador de captcha (o `CAPTCHA_MANUAL=1`)
- Opcional: `faster-whisper` para el solucionador de audio gratuito

## Instalación

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

O manualmente:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install --with-deps chromium
```

## Uso

```bash
# comprobar proxies primero
python test_proxies.py proxies.txt

# resolver captcha con un servicio
export CAPSOLVER_API_KEY="CAP-xxxxxxxx"

# crear 5 cuentas
python webshare_farm.py --count 5 --out accounts.json
```

Modo manual / gratuito:

```bash
CAPTCHA_MANUAL=1 python webshare_farm.py --count 5 --out accounts.json
```

### Opciones CLI

| Flag | Por defecto | Descripción |
|---|---|---|
| `--count` | `5` | número de cuentas a crear |
| `--out` | `accounts.json` | archivo JSON de salida |
| `--start-at` | `1` | índice inicial de numeración |

### Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `CAPSOLVER_API_KEY` | – | clave CapSolver (recomendada) |
| `TWOCAPTCHA_API_KEY` | – | clave 2Captcha |
| `ANTICAPTCHA_API_KEY` | – | clave AntiCaptcha |
| `CAPTCHA_AUDIO` | – | `1` para el solucionador de audio Whisper |
| `CAPTCHA_MANUAL` | – | `1` para resolver manualmente |
| `WEBSHARE_PASSWORD` | aleatoria | contraseña fija para todas las cuentas |
| `PROXY_FILE` | `proxies.txt` | lista de proxies para rotación IP |
| `HEADLESS` | `1` | `0` para ver el navegador |

## Formato de salida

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

## Estructura del proyecto

```
wsfarm/
├── webshare_farm.py      # orquestador
├── captcha.py            # detectar + resolver + inyectar
├── audio_solver.py       # solucionador Whisper local gratuito
├── test_proxies.py       # comprobador de proxies
├── install.sh            # configuración en un paso
├── requirements.txt
├── proxies.example.txt
└── docs/                 # READMEs traducidos + recursos
```

## Solución de problemas

- **Fallan los proxies** — ejecute `python test_proxies.py proxies.txt`; reemplace los `FAIL`.
- **Captcha no resuelto** — confirme el saldo de su clave, o use `CAPTCHA_MANUAL=1`.
- **Registro bloqueado** — Webshare puntúa el riesgo por IP; rote proxies (1–2 cuentas/IP).

## Contribuir

Se aceptan issues y pull requests. Mantenga los cambios enfocados y pruébelos
contra el flujo real antes de abrir un PR.

## Licencia

Publicado bajo la Licencia MIT. Ver [LICENSE](../LICENSE).

<div align="center"><sub>Construido con Playwright. Úselo de forma responsable y conforme a los términos del sitio objetivo.</sub></div>
