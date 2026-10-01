#!/usr/bin/env bash
# One-shot setup for Linux / macOS.
set -euo pipefail

PY="${PYTHON:-python3}"

echo "==> WSFarm setup"

if ! command -v "$PY" >/dev/null 2>&1; then
  echo "error: $PY not found. Install Python 3.10+ first." >&2
  exit 1
fi

echo "==> creating virtualenv (.venv)"
"$PY" -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "==> installing python deps"
pip install --upgrade pip >/dev/null
pip install -r requirements.txt

echo "==> installing Playwright chromium"
python -m playwright install --with-deps chromium

echo
echo "Setup complete."
echo
echo "Next steps:"
echo "  1. put your proxies in proxies.txt and run:  python test_proxies.py proxies.txt"
echo "  2. set a captcha solver key, e.g.:           export CAPSOLVER_API_KEY='CAP-xxxxxxxx'"
echo "  3. create accounts:                          python webshare_farm.py --count 5 --out accounts.json"
echo
echo "Free (manual) mode:  CAPTCHA_MANUAL=1 python webshare_farm.py --count 5"
