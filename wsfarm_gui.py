#!/usr/bin/env python3
"""
Modern PyQt6 Control Center for WSFarm.

Architecture:
  - Left sidebar navigation + 4 focused workspace pages (QStackedWidget):
      1. 任務工作台   (KPI overview, 3-way network mode, quick run controls, live console)
      2. 代理池與體檢 (Direct / Custom / Feedback switcher, cached IP purity table, 1-click filter & merge)
      3. 帳號與匯出   (searchable & filterable accounts table, copy & per-row feedback actions)
      4. 系統設定     (paths, optional solver keys, purity cache management, Chromium installer, .env)
  - Supports local direct connection (system network / NordVPN client) alongside proxy pools.
  - Uses local 24h IP purity cache via test_proxies.py to prevent redundant API lookups.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QProcess, QProcessEnvironment, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QIcon, QPixmap, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

import test_proxies as tp
import webshare_farm as wf

ROOT_DIR = Path(__file__).resolve().parent
DEFAULT_ENV_PATH = ROOT_DIR / ".env"
DEFAULT_CUSTOM_PROXY_PATH = ROOT_DIR / "proxies.txt"
DEFAULT_EXPORTED_PROXY_PATH = ROOT_DIR / "exported_proxies.txt"
DEFAULT_OUT_PATH = ROOT_DIR / "accounts.json"
LAST_LOG_PATH = ROOT_DIR / "last_run.log"
LAST_PURITY_REPORT_PATH = ROOT_DIR / "last_purity_report.json"
LOGO_PATH = ROOT_DIR / "docs" / "assets" / "logo-128.png"

VALID_NETWORK_MODES = ("direct", "custom", "exported")


# ----------------------------------------------------------------------------
# Pure helpers (unit-testable without showing a window)
# ----------------------------------------------------------------------------
def read_env_file(path: Path = DEFAULT_ENV_PATH) -> dict[str, str]:
    result: dict[str, str] = {}
    if not path.is_file():
        return result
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
        result[key] = value
    return result


def write_env_file(values: dict[str, str], path: Path = DEFAULT_ENV_PATH) -> None:
    lines = ["# Managed by WSFarm PyQt6 Control Center"]
    for key, val in values.items():
        clean = val.strip()
        if not clean:
            continue
        if any(ch in clean for ch in (" ", "#", '"', "'")):
            escaped = clean.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'{key}="{escaped}"')
        else:
            lines.append(f"{key}={clean}")
    payload = "\n".join(lines) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def count_proxy_stats(text: str) -> tuple[int, int]:
    """Return (valid_proxy_count, unique_host_count) for proxy list text."""
    count = 0
    hosts: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            wf.parse_proxy(line)
            count += 1
            hosts.add(wf.proxy_host_key(line))
        except ValueError:
            continue
    return count, len(hosts)


def count_valid_proxies(text: str) -> int:
    return count_proxy_stats(text)[0]


def feedback_proxies_to_custom(
    exported_path: Path = DEFAULT_EXPORTED_PROXY_PATH,
    custom_path: Path = DEFAULT_CUSTOM_PROXY_PATH,
    *,
    dedupe_by_ip: bool = True,
) -> int:
    if not exported_path.is_file():
        return 0
    lines = [
        raw.strip()
        for raw in exported_path.read_text(encoding="utf-8").splitlines()
        if raw.strip() and not raw.strip().startswith("#")
    ]
    return wf.merge_proxies_into_file(lines, custom_path, dedupe_by_ip=dedupe_by_ip)


def filter_proxy_text_by_report(
    text: str,
    report: list[dict[str, Any]],
    *,
    drop_dead: bool = False,
    max_risk: int | None = None,
) -> tuple[str, int]:
    """Remove proxy lines from text according to purity report; returns (new_text, removed_count)."""
    drop_raw: set[str] = set()
    for rec in report:
        raw = str(rec.get("raw_line") or "").strip()
        if not raw or raw.startswith("DIRECT "):
            continue
        reachable = bool(rec.get("reachable", False))
        risk = rec.get("risk")
        grade = str(rec.get("grade") or "")
        if drop_dead and not reachable:
            drop_raw.add(raw)
        elif max_risk is not None:
            abuse = rec.get("abuse_score")
            if not reachable:
                drop_raw.add(raw)
            elif grade == "High Risk":
                drop_raw.add(raw)
            elif isinstance(abuse, (int, float)) and abuse >= 50:
                drop_raw.add(raw)
            elif abuse is None and isinstance(risk, (int, float)) and risk > max_risk:
                drop_raw.add(raw)

    kept: list[str] = []
    removed = 0
    for raw_line in text.splitlines():
        s = raw_line.strip()
        if s and not s.startswith("#") and s in drop_raw:
            removed += 1
            continue
        kept.append(raw_line)
    out = "\n".join(kept).rstrip()
    return (out + "\n") if out else "", removed


def build_farm_command(
    *,
    python_exe: str,
    count: int,
    out_path: str,
    start_at: int | None = None,
    mail_provider: str = "mailtm",
    auto_feedback: bool = False,
    direct: bool = False,
) -> list[str]:
    if count < 1:
        raise ValueError("count must be >= 1")
    cmd = [
        python_exe,
        "-u",
        str(ROOT_DIR / "webshare_farm.py"),
        "--count",
        str(count),
        "--out",
        out_path.strip() or str(DEFAULT_OUT_PATH),
        "--mail-provider",
        mail_provider.strip() or "mailtm",
    ]
    if start_at is not None:
        if start_at < 1:
            raise ValueError("start_at must be >= 1")
        cmd.extend(["--start-at", str(start_at)])
    if auto_feedback:
        cmd.append("--auto-feedback")
    if direct:
        cmd.append("--direct")
    return cmd


def build_run_env(
    *,
    base_env: dict[str, str] | None = None,
    headless: bool = False,
    manual: bool = True,
    mail_provider: str = "mailtm",
    auto_feedback: bool = False,
    direct: bool = False,
    proxy_file: str = "",
    password: str = "",
    captcha_backend: str = "",
    vision_model_path: str = "",
    vision_detection_model_path: str = "",
    vision_conf_threshold: float | str = 0.70,
    vision_max_rounds: int | str = 10,
    vision_invisible: bool = True,
    capsolver_key: str = "",
    twocaptcha_key: str = "",
    anticaptcha_key: str = "",
) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["HEADLESS"] = "1" if headless else "0"
    env["CAPTCHA_MANUAL"] = "1" if manual else "0"
    env["CAPTCHA_AUDIO"] = "0"
    env["MAIL_PROVIDER"] = mail_provider.strip() or "mailtm"
    env["AUTO_FEEDBACK_PROXIES"] = "1" if auto_feedback else "0"
    env["USE_PROXY"] = "0" if direct else "1"

    if not direct and proxy_file.strip():
        env["PROXY_FILE"] = proxy_file.strip()
    else:
        env.pop("PROXY_FILE", None)

    if password.strip():
        env["WEBSHARE_PASSWORD"] = password.strip()
    else:
        env.pop("WEBSHARE_PASSWORD", None)

    vision_keys = (
        "VISION_MODEL_PATH",
        "VISION_DETECTION_MODEL_PATH",
        "VISION_CONF_THRESHOLD",
        "VISION_MAX_ROUNDS",
        "VISION_INVISIBLE",
    )
    api_key_map = {
        "capsolver": ("CAPSOLVER_API_KEY", capsolver_key),
        "2captcha": ("TWOCAPTCHA_API_KEY", twocaptcha_key),
        "anticaptcha": ("ANTICAPTCHA_API_KEY", anticaptcha_key),
    }

    for k in vision_keys:
        env.pop(k, None)
    for key_name, _ in api_key_map.values():
        env.pop(key_name, None)

    backend = (captcha_backend or "").strip().lower()
    if manual:
        env["CAPTCHA_BACKEND"] = ""
        env["CAPTCHA_VISION"] = "0"
    elif backend == "local_vision":
        env["CAPTCHA_BACKEND"] = "local_vision"
        env["CAPTCHA_VISION"] = "1"
        if vision_model_path.strip():
            env["VISION_MODEL_PATH"] = vision_model_path.strip()
        if vision_detection_model_path.strip():
            env["VISION_DETECTION_MODEL_PATH"] = vision_detection_model_path.strip()
        env["VISION_CONF_THRESHOLD"] = str(vision_conf_threshold).strip()
        env["VISION_MAX_ROUNDS"] = str(vision_max_rounds).strip()
        env["VISION_INVISIBLE"] = "1" if vision_invisible else "0"
    else:
        env["CAPTCHA_BACKEND"] = backend
        env["CAPTCHA_VISION"] = "0"
        if backend in api_key_map:
            key_name, key_val = api_key_map[backend]
            if key_val.strip():
                env[key_name] = key_val.strip()
        else:
            for key_name, key_val in api_key_map.values():
                if key_val.strip():
                    env[key_name] = key_val.strip()

    return env


def check_chromium_installed() -> tuple[bool, str]:
    """Check Playwright Chromium cache quickly without spawning the Node driver."""
    custom_dir = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    roots: list[Path] = []
    if custom_dir and custom_dir != "0":
        roots.append(Path(custom_dir))
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            roots.append(Path(local_app) / "ms-playwright")
    elif sys.platform == "darwin":
        roots.append(Path.home() / "Library" / "Caches" / "ms-playwright")
    else:
        roots.append(Path.home() / ".cache" / "ms-playwright")

    patterns = (
        "chromium-*/chrome-win64/chrome.exe",
        "chromium-*/chrome-win/chrome.exe",
        "chromium-*/chrome-linux/chrome",
        "chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium",
    )
    for root in roots:
        if not root.is_dir():
            continue
        for pat in patterns:
            matches = sorted(root.glob(pat), reverse=True)
            for m in matches:
                if m.is_file():
                    return True, str(m)
    return False, str(roots[0] if roots else "ms-playwright")


def load_accounts_for_table(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("accounts JSON must be a list")
    return [row for row in data if isinstance(row, dict)]


# ----------------------------------------------------------------------------
# Modern Obsidian Dark Stylesheet (QSS)
# ----------------------------------------------------------------------------
MODERN_QSS = """
QMainWindow, QWidget {
    background-color: #0b0f17;
    color: #e2e8f0;
    font-family: "Microsoft JhengHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
}
QLabel {
    background: transparent;
}
QFrame#Sidebar {
    background-color: #0f1520;
    border-right: 1px solid #1e293b;
}
QFrame#SidebarStatus {
    background-color: #141c2b;
    border: 1px solid #223047;
    border-radius: 10px;
}
QFrame#TopBar {
    background-color: #0f1520;
    border-bottom: 1px solid #1e293b;
}
QFrame#Card {
    background-color: #141b26;
    border: 1px solid #212e42;
    border-radius: 12px;
}
QFrame#KpiCard {
    background-color: #141b26;
    border: 1px solid #212e42;
    border-radius: 10px;
}
QLabel#BrandTitle {
    font-size: 17px;
    font-weight: 800;
    color: #f8fafc;
}
QLabel#BrandSub {
    font-size: 11px;
    color: #64748b;
}
QLabel#PageTitle {
    font-size: 16px;
    font-weight: 700;
    color: #f8fafc;
}
QLabel#SectionTitle {
    font-size: 13px;
    font-weight: 700;
    color: #93c5fd;
}
QLabel#KpiTitle {
    font-size: 11px;
    color: #94a3b8;
    font-weight: 600;
}
QLabel#KpiValue {
    font-size: 20px;
    font-weight: 800;
    color: #f8fafc;
}
QLabel#KpiValueGreen {
    font-size: 20px;
    font-weight: 800;
    color: #34d399;
}
QLabel#KpiValueBlue {
    font-size: 20px;
    font-weight: 800;
    color: #38bdf8;
}
QLabel#KpiValueAmber {
    font-size: 20px;
    font-weight: 800;
    color: #fbbf24;
}
QLabel#HintLabel {
    font-size: 12px;
    color: #7dd3fc;
}
QLabel#MutedLabel {
    font-size: 12px;
    color: #94a3b8;
}
QLabel#BadgeOk {
    background-color: #0d2b22;
    color: #34d399;
    border: 1px solid #15803d;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}
QLabel#BadgeWarn {
    background-color: #2f200d;
    color: #fbbf24;
    border: 1px solid #b45309;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}
QLabel#BadgeRun {
    background-color: #102546;
    color: #60a5fa;
    border: 1px solid #1d4ed8;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}
QLabel#BadgeNeutral {
    background-color: #1c2637;
    color: #cbd5e1;
    border: 1px solid #334155;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#NavBtn {
    text-align: left;
    background-color: transparent;
    color: #94a3b8;
    border: none;
    border-left: 3px solid transparent;
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#NavBtn:hover {
    background-color: #172031;
    color: #e2e8f0;
}
QPushButton#NavBtn:checked {
    background-color: #162642;
    color: #f8fafc;
    border-left: 3px solid #3b82f6;
}
QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox, QPlainTextEdit {
    background-color: #090d14;
    color: #e2e8f0;
    border: 1px solid #26344a;
    border-radius: 7px;
    padding: 6px 9px;
    selection-background-color: #2563eb;
}
QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus {
    border: 1px solid #3b82f6;
}
QLineEdit:disabled, QSpinBox:disabled, QDoubleSpinBox:disabled {
    background-color: #101621;
    color: #475569;
    border-color: #1b2434;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background-color: #141b26;
    color: #e2e8f0;
    border: 1px solid #334155;
    selection-background-color: #2563eb;
}
QCheckBox {
    spacing: 7px;
    background: transparent;
}
QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1.5px solid #475569;
    background-color: #090d14;
}
QCheckBox::indicator:hover {
    border-color: #60a5fa;
}
QCheckBox::indicator:checked {
    background-color: #10b981;
    border: 1.5px solid #34d399;
}
QPushButton {
    background-color: #1c2637;
    color: #e2e8f0;
    border: 1px solid #304057;
    border-radius: 7px;
    padding: 6px 13px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #273750;
    border-color: #60a5fa;
}
QPushButton:pressed {
    background-color: #101827;
    border-color: #3b82f6;
    padding-top: 7px;
    padding-bottom: 5px;
}
QPushButton:disabled {
    background-color: #111722;
    color: #475569;
    border-color: #1b2434;
}
QPushButton#PrimaryBtn {
    background-color: #10b981;
    color: #042016;
    border: 1px solid #34d399;
    padding: 8px 20px;
    font-weight: 700;
}
QPushButton#PrimaryBtn:hover {
    background-color: #34d399;
    border-color: #6ee7b7;
}
QPushButton#PrimaryBtn:pressed {
    background-color: #059669;
    border-color: #10b981;
    padding-top: 9px;
    padding-bottom: 7px;
}
QPushButton#PrimaryBtn:disabled {
    background-color: #103025;
    color: #386655;
    border-color: #154031;
}
QPushButton#AccentBtn {
    background-color: #2563eb;
    color: #f8fafc;
    border: 1px solid #3b82f6;
    padding: 7px 14px;
    font-weight: 700;
}
QPushButton#AccentBtn:hover {
    background-color: #3b82f6;
    border-color: #60a5fa;
}
QPushButton#AccentBtn:pressed {
    background-color: #1d4ed8;
    border-color: #2563eb;
    padding-top: 8px;
    padding-bottom: 6px;
}
QPushButton#AccentBtn:disabled {
    background-color: #152544;
    color: #4b6796;
    border-color: #1d3563;
}
QPushButton#DangerBtn {
    background-color: #dc2626;
    color: #fef2f2;
    border: 1px solid #ef4444;
    padding: 8px 16px;
    font-weight: 700;
}
QPushButton#DangerBtn:hover {
    background-color: #ef4444;
    border-color: #f87171;
}
QPushButton#DangerBtn:pressed {
    background-color: #b91c1c;
    border-color: #dc2626;
    padding-top: 9px;
    padding-bottom: 7px;
}
QPushButton#DangerBtn:disabled {
    background-color: #291418;
    color: #6b383d;
    border-color: #3d1c21;
}
QProgressBar#BusyBar {
    background-color: #0f1520;
    border: none;
    max-height: 3px;
}
QProgressBar#BusyBar::chunk {
    background-color: #3b82f6;
}
QLabel#ToastOk {
    background-color: #0f2f24;
    color: #6ee7b7;
    border: 1px solid #10b981;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 700;
}
QLabel#ToastInfo {
    background-color: #13284a;
    color: #93c5fd;
    border: 1px solid #3b82f6;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 700;
}
QLabel#ToastWarn {
    background-color: #33220d;
    color: #fcd34d;
    border: 1px solid #f59e0b;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 700;
}
QPushButton#SegLeft {
    border-top-right-radius: 0px;
    border-bottom-right-radius: 0px;
    padding: 7px 12px;
    background-color: #0d131f;
    color: #94a3b8;
    border: 1px solid #2b3a52;
}
QPushButton#SegMid {
    border-radius: 0px;
    border-left: none;
    padding: 7px 12px;
    background-color: #0d131f;
    color: #94a3b8;
    border: 1px solid #2b3a52;
}
QPushButton#SegRight {
    border-top-left-radius: 0px;
    border-bottom-left-radius: 0px;
    border-left: none;
    padding: 7px 12px;
    background-color: #0d131f;
    color: #94a3b8;
    border: 1px solid #2b3a52;
}
QPushButton#SegLeft:checked, QPushButton#SegMid:checked, QPushButton#SegRight:checked {
    background-color: #2563eb;
    color: #ffffff;
    border-color: #3b82f6;
}
QPlainTextEdit#LogView {
    background-color: #070b11;
    color: #dbeafe;
    border: 1px solid #1e293b;
    border-radius: 8px;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 12px;
}
QTableWidget {
    background-color: #090d14;
    alternate-background-color: #0e1420;
    color: #e2e8f0;
    gridline-color: #1c2738;
    border: 1px solid #222e42;
    border-radius: 8px;
    selection-background-color: #1e3a8a;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #162031;
    color: #93c5fd;
    padding: 7px 8px;
    border: none;
    border-right: 1px solid #222e42;
    border-bottom: 1px solid #222e42;
    font-weight: 700;
}
QSplitter::handle {
    background-color: #1e293b;
    border-radius: 2px;
}
QSplitter::handle:hover {
    background-color: #3b82f6;
}
QScrollBar:vertical {
    background: #0b0f17;
    width: 9px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 4px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #475569;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""


# ----------------------------------------------------------------------------
# PyQt6 Main Window
# ----------------------------------------------------------------------------
def purity_report_path_for(mode: str) -> Path:
    safe = mode if mode in VALID_NETWORK_MODES else "custom"
    return ROOT_DIR / f"last_purity_report_{safe}.json"


class WSFarmWindow(QMainWindow):
    chromium_checked = pyqtSignal(bool, str)

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("WSFarm Control Center")
        self.resize(1220, 820)
        self.setMinimumSize(980, 680)
        if LOGO_PATH.is_file():
            self.setWindowIcon(QIcon(str(LOGO_PATH)))

        self._proc: QProcess | None = None
        self._current_task_kind: str = ""
        self._current_task_label: str = ""
        self._purity_target_mode: str = "custom"
        self._log_fh = None
        self._accounts_cache: list[dict[str, Any]] = []
        self._purity_reports: dict[str, list[dict[str, Any]]] = {m: [] for m in VALID_NETWORK_MODES}

        # Network mode: "direct" (system/NordVPN), "custom" (proxies.txt), "exported" (exported_proxies.txt)
        self._proxy_pool_mode: str = "custom"
        self._custom_proxy_path: Path = DEFAULT_CUSTOM_PROXY_PATH
        self._loading_proxy_text: bool = False
        self._settings_ready: bool = False

        self._mode_buttons: dict[str, list[QPushButton]] = {m: [] for m in VALID_NETWORK_MODES}
        self._nav_buttons: list[QPushButton] = []

        self._autosave_timer = QTimer(self)
        self._autosave_timer.setSingleShot(True)
        self._autosave_timer.setInterval(400)
        self._autosave_timer.timeout.connect(self._flush_auto_save)

        self._build_ui()
        self.chromium_checked.connect(self._on_chromium_checked)
        self._load_initial_state()
        self._connect_auto_save_signals()
        self._settings_ready = True

    # ------------------------------------------------------------------------
    # Root Layout (Sidebar + TopBar + Stacked Pages)
    # ------------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        shell.addWidget(self._build_sidebar())

        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)
        right_col.addWidget(self._build_top_bar())

        self.busy_bar = QProgressBar()
        self.busy_bar.setObjectName("BusyBar")
        self.busy_bar.setTextVisible(False)
        self.busy_bar.setRange(0, 0)
        self.busy_bar.setFixedHeight(3)
        self.busy_bar.setVisible(False)
        right_col.addWidget(self.busy_bar)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_page_run())
        self.stack.addWidget(self._build_page_proxies())
        self.stack.addWidget(self._build_page_accounts())
        self.stack.addWidget(self._build_page_settings())
        right_col.addWidget(self.stack, stretch=1)

        right_wrap = QWidget()
        right_wrap.setLayout(right_col)
        shell.addWidget(right_wrap, stretch=1)

        # Floating Toast feedback banner
        self.toast_label = QLabel("", self)
        self.toast_label.setObjectName("ToastOk")
        self.toast_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.toast_label.hide()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(self.toast_label.hide)

        # Apply pointing-hand cursor across all push buttons & checkboxes
        for btn in self.findChildren(QPushButton):
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
        for chk in self.findChildren(QCheckBox):
            chk.setCursor(Qt.CursorShape.PointingHandCursor)

        self.switch_page(0)

    def show_toast(self, message: str, kind: str = "ok", duration_ms: int = 2400) -> None:
        obj = {"ok": "ToastOk", "info": "ToastInfo", "warn": "ToastWarn"}.get(kind, "ToastOk")
        self.toast_label.setText(message)
        self._set_badge_style(self.toast_label, obj)
        self.toast_label.adjustSize()
        self._reposition_toast()
        self.toast_label.show()
        self.toast_label.raise_()
        self._toast_timer.start(duration_ms)

    def _reposition_toast(self) -> None:
        if not hasattr(self, "toast_label"):
            return
        w = self.toast_label.sizeHint().width()
        h = self.toast_label.sizeHint().height()
        x = max(230, self.width() - w - 24)
        y = max(60, self.height() - h - 22)
        self.toast_label.setGeometry(x, y, w, h)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._reposition_toast()
        self._schedule_auto_save()

    def _connect_auto_save_signals(self) -> None:
        self.spin_count.valueChanged.connect(self._schedule_auto_save)
        self.combo_mail.currentTextChanged.connect(self._schedule_auto_save)
        self.chk_show_browser.toggled.connect(self._schedule_auto_save)
        self.chk_manual.toggled.connect(self._schedule_auto_save)
        self.chk_auto_feedback.toggled.connect(self._schedule_auto_save)
        self.chk_autoscroll.toggled.connect(self._schedule_auto_save)
        self.combo_backend.currentIndexChanged.connect(self._schedule_auto_save)
        self.edit_out.editingFinished.connect(self._schedule_auto_save)
        self.edit_password.editingFinished.connect(self._schedule_auto_save)
        self.edit_capsolver.editingFinished.connect(self._schedule_auto_save)
        self.edit_twocaptcha.editingFinished.connect(self._schedule_auto_save)
        self.edit_anticaptcha.editingFinished.connect(self._schedule_auto_save)
        self.edit_vision_model.editingFinished.connect(self._schedule_auto_save)
        self.edit_vision_det_model.editingFinished.connect(self._schedule_auto_save)
        self.spin_vision_conf.valueChanged.connect(self._schedule_auto_save)
        self.spin_vision_rounds.valueChanged.connect(self._schedule_auto_save)
        self.chk_vision_invisible.toggled.connect(self._schedule_auto_save)
        self.txt_abuse_keys.textChanged.connect(self._schedule_auto_save)

    def _schedule_auto_save(self, *_args: Any) -> None:
        if not self._settings_ready:
            return
        self._autosave_timer.start()

    def _flush_auto_save(self) -> None:
        if not self._settings_ready:
            return
        self._autosave_timer.stop()
        try:
            self.save_env_settings(quiet=True, save_proxies=False)
        except Exception:
            pass

    def _build_sidebar(self) -> QFrame:
        sb = QFrame()
        sb.setObjectName("Sidebar")
        sb.setFixedWidth(218)
        lay = QVBoxLayout(sb)
        lay.setContentsMargins(14, 16, 14, 14)
        lay.setSpacing(8)

        # Brand
        brand = QHBoxLayout()
        brand.setSpacing(10)
        if LOGO_PATH.is_file():
            ico = QLabel()
            pix = QPixmap(str(LOGO_PATH)).scaled(
                34, 34, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            ico.setPixmap(pix)
            brand.addWidget(ico)
        tcol = QVBoxLayout()
        tcol.setSpacing(0)
        t1 = QLabel("WSFarm")
        t1.setObjectName("BrandTitle")
        t2 = QLabel("Control Center")
        t2.setObjectName("BrandSub")
        tcol.addWidget(t1)
        tcol.addWidget(t2)
        brand.addLayout(tcol)
        brand.addStretch(1)
        lay.addLayout(brand)
        lay.addSpacing(10)

        nav_items = [
            ("任務工作台", 0),
            ("代理池與純淨度體檢", 1),
            ("帳號與匯出清單", 2),
            ("系統與環境設定", 3),
        ]
        for text, idx in nav_items:
            btn = QPushButton(text)
            btn.setObjectName("NavBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked, i=idx: self.switch_page(i))
            self._nav_buttons.append(btn)
            lay.addWidget(btn)

        lay.addStretch(1)

        # Bottom status summary card
        scard = QFrame()
        scard.setObjectName("SidebarStatus")
        slay = QVBoxLayout(scard)
        slay.setContentsMargins(10, 10, 10, 10)
        slay.setSpacing(6)

        lbl_cap = QLabel("目前狀態")
        lbl_cap.setObjectName("KpiTitle")
        self.lbl_sidebar_mode = QLabel("模式：自訂代理池")
        self.lbl_sidebar_mode.setObjectName("MutedLabel")
        self.lbl_sidebar_chromium = QLabel("Chromium：檢查中...")
        self.lbl_sidebar_chromium.setObjectName("MutedLabel")
        self.lbl_sidebar_status = QLabel("● 就緒")
        self.lbl_sidebar_status.setObjectName("BadgeOk")

        slay.addWidget(lbl_cap)
        slay.addWidget(self.lbl_sidebar_mode)
        slay.addWidget(self.lbl_sidebar_chromium)
        slay.addWidget(self.lbl_sidebar_status)
        lay.addWidget(scard)

        return sb

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(18, 12, 18, 12)
        lay.setSpacing(10)

        self.lbl_page_title = QLabel("任務工作台")
        self.lbl_page_title.setObjectName("PageTitle")
        lay.addWidget(self.lbl_page_title)
        lay.addStretch(1)

        self.lbl_active_pool_badge = QLabel("代理池：自訂池 (0)")
        self.lbl_active_pool_badge.setObjectName("BadgeNeutral")
        lay.addWidget(self.lbl_active_pool_badge)

        self.lbl_chromium = QLabel("Chromium：檢查中...")
        self.lbl_chromium.setObjectName("BadgeNeutral")
        lay.addWidget(self.lbl_chromium)

        self.lbl_status = QLabel("● 就緒")
        self.lbl_status.setObjectName("BadgeOk")
        lay.addWidget(self.lbl_status)
        return bar

    def _make_mode_switcher(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(0)
        specs = [
            ("direct", "本地直連 (系統/VPN)", "SegLeft"),
            ("custom", "自訂池 (proxies.txt)", "SegMid"),
            ("exported", "反哺池 (exported)", "SegRight"),
        ]
        for mode, label, obj_name in specs:
            btn = QPushButton(label)
            btn.setObjectName(obj_name)
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked, m=mode: self.switch_proxy_pool(m))
            self._mode_buttons[mode].append(btn)
            row.addWidget(btn, stretch=1)
        return row

    def _make_kpi_card(self, title: str, value: str, value_obj: str = "KpiValue") -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setObjectName("KpiCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(2)
        t = QLabel(title)
        t.setObjectName("KpiTitle")
        v = QLabel(value)
        v.setObjectName(value_obj)
        lay.addWidget(t)
        lay.addWidget(v)
        return card, v

    # ------------------------------------------------------------------------
    # Page 0: Run Workbench
    # ------------------------------------------------------------------------
    def _build_page_run(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        # KPI Row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)
        c1, self.kpi_accounts = self._make_kpi_card("成功帳號 / 總紀錄", "0 / 0", "KpiValueGreen")
        c2, self.kpi_exported = self._make_kpi_card("已匯出代理 (exported)", "0", "KpiValueBlue")
        c3, self.kpi_mode = self._make_kpi_card("目前網路模式", "自訂池", "KpiValue")
        c4, self.kpi_cache = self._make_kpi_card("IP 純淨度快取 (24h)", "0 IP", "KpiValueAmber")
        for c in (c1, c2, c3, c4):
            kpi_row.addWidget(c, stretch=1)
        lay.addLayout(kpi_row)

        # Quick run control card
        ctrl_card = QFrame()
        ctrl_card.setObjectName("Card")
        clay = QVBoxLayout(ctrl_card)
        clay.setContentsMargins(16, 14, 16, 14)
        clay.setSpacing(10)

        top_hdr = QHBoxLayout()
        st = QLabel("網路模式與執行參數")
        st.setObjectName("SectionTitle")
        top_hdr.addWidget(st)
        top_hdr.addStretch(1)
        self.lbl_mail_hint = QLabel("")
        self.lbl_mail_hint.setObjectName("MutedLabel")
        top_hdr.addWidget(self.lbl_mail_hint)
        clay.addLayout(top_hdr)

        clay.addLayout(self._make_mode_switcher())

        # Compact params row
        prow = QHBoxLayout()
        prow.setSpacing(12)

        prow.addWidget(QLabel("數量"))
        self.spin_count = QSpinBox()
        self.spin_count.setRange(1, 999)
        self.spin_count.setValue(1)
        self.spin_count.setFixedWidth(74)
        prow.addWidget(self.spin_count)

        prow.addWidget(QLabel("起始編號"))
        self.edit_start_at = QLineEdit()
        self.edit_start_at.setPlaceholderText("自動接續")
        self.edit_start_at.setFixedWidth(96)
        prow.addWidget(self.edit_start_at)

        prow.addWidget(QLabel("信箱來源"))
        self.combo_mail = QComboBox()
        self.combo_mail.addItems(["mailtm", "manual", "zenvex"])
        self.combo_mail.setFixedWidth(115)
        self.combo_mail.currentTextChanged.connect(self._update_mode_state)
        prow.addWidget(self.combo_mail)

        self.chk_show_browser = QCheckBox("顯示瀏覽器")
        self.chk_show_browser.setChecked(True)
        self.chk_show_browser.toggled.connect(self._update_mode_state)
        prow.addWidget(self.chk_show_browser)

        self.chk_manual = QCheckBox("手動驗證")
        self.chk_manual.setChecked(True)
        self.chk_manual.toggled.connect(self._update_mode_state)
        prow.addWidget(self.chk_manual)

        self.chk_auto_feedback = QCheckBox("自動反哺代理")
        self.chk_auto_feedback.setChecked(True)
        prow.addWidget(self.chk_auto_feedback)

        prow.addStretch(1)
        clay.addLayout(prow)

        self.lbl_mode_hint = QLabel("")
        self.lbl_mode_hint.setObjectName("HintLabel")
        self.lbl_mode_hint.setWordWrap(True)
        clay.addWidget(self.lbl_mode_hint)

        # Primary action buttons
        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self.btn_start = QPushButton("▶  開始執行")
        self.btn_start.setObjectName("PrimaryBtn")
        self.btn_start.clicked.connect(self.start_farm)

        self.btn_stop = QPushButton("■  停止")
        self.btn_stop.setObjectName("DangerBtn")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_process)

        self.btn_quick_purity = QPushButton("⚡ 檢測目前出口 / 代理純淨度")
        self.btn_quick_purity.setObjectName("AccentBtn")
        self.btn_quick_purity.clicked.connect(self._quick_purity_from_home)

        self.btn_save_env_home = QPushButton("儲存 .env")
        self.btn_save_env_home.clicked.connect(lambda: self.save_env_settings(quiet=False, save_proxies=True))

        act_row.addWidget(self.btn_start)
        act_row.addWidget(self.btn_stop)
        act_row.addWidget(self.btn_quick_purity)
        act_row.addStretch(1)
        act_row.addWidget(self.btn_save_env_home)
        clay.addLayout(act_row)

        lay.addWidget(ctrl_card)

        # Live terminal card
        term_card = QFrame()
        term_card.setObjectName("Card")
        tlay = QVBoxLayout(term_card)
        tlay.setContentsMargins(14, 12, 14, 12)
        tlay.setSpacing(8)

        thdr = QHBoxLayout()
        tlbl = QLabel("即時執行日誌")
        tlbl.setObjectName("SectionTitle")
        self.chk_autoscroll = QCheckBox("自動捲底")
        self.chk_autoscroll.setChecked(True)
        btn_cp_log = QPushButton("複製")
        btn_cp_log.clicked.connect(self._copy_all_log)
        btn_clr_log = QPushButton("清空")
        btn_clr_log.clicked.connect(self.clear_log)
        thdr.addWidget(tlbl)
        thdr.addStretch(1)
        thdr.addWidget(self.chk_autoscroll)
        thdr.addWidget(btn_cp_log)
        thdr.addWidget(btn_clr_log)
        tlay.addLayout(thdr)

        self.txt_log = QPlainTextEdit()
        self.txt_log.setObjectName("LogView")
        self.txt_log.setReadOnly(True)
        tlay.addWidget(self.txt_log, stretch=1)

        stdin_row = QHBoxLayout()
        stdin_row.setSpacing(6)
        slbl = QLabel("手動輸入 (stdin)")
        slbl.setObjectName("MutedLabel")
        self.edit_stdin = QLineEdit()
        self.edit_stdin.setPlaceholderText("於手動信箱或無頭 token 提示時輸入並按 Enter 送出")
        self.edit_stdin.returnPressed.connect(self.send_stdin)
        self.btn_send_stdin = QPushButton("送出")
        self.btn_send_stdin.setEnabled(False)
        self.btn_send_stdin.clicked.connect(self.send_stdin)
        stdin_row.addWidget(slbl)
        stdin_row.addWidget(self.edit_stdin, stretch=1)
        stdin_row.addWidget(self.btn_send_stdin)
        tlay.addLayout(stdin_row)

        lay.addWidget(term_card, stretch=1)
        return page

    # ------------------------------------------------------------------------
    # Page 1: Proxy Pool & IP Purity Lab (mode-aware, zero clutter)
    # ------------------------------------------------------------------------
    def _build_page_proxies(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        # Top switcher & primary action card
        top_card = QFrame()
        top_card.setObjectName("Card")
        tlay = QVBoxLayout(top_card)
        tlay.setContentsMargins(16, 12, 16, 12)
        tlay.setSpacing(10)

        hdr_row = QHBoxLayout()
        st = QLabel("網路來源與純淨度體檢")
        st.setObjectName("SectionTitle")
        hdr_row.addWidget(st)
        hdr_row.addStretch(1)
        self.lbl_proxy_count = QLabel("0 條有效")
        self.lbl_proxy_count.setObjectName("BadgeNeutral")
        hdr_row.addWidget(self.lbl_proxy_count)
        tlay.addLayout(hdr_row)

        tlay.addLayout(self._make_mode_switcher())

        act_row = QHBoxLayout()
        act_row.setSpacing(10)
        self.btn_test_proxies = QPushButton("⚡ 純淨度體檢（優先用快取）")
        self.btn_test_proxies.setObjectName("AccentBtn")
        self.btn_test_proxies.clicked.connect(self.run_proxy_test)

        self.chk_force_refresh = QCheckBox("強制重查（略過 24h 快取）")

        self.btn_feedback_merge = QPushButton("反哺新 IP → 自訂池")
        self.btn_feedback_merge.setToolTip(
            "從 exported_proxies.txt 按出口 IP 去重後合併至自訂池（同一 IP 只留 1 組帳密，exported 原檔仍保留全部流量配額）"
        )
        self.btn_feedback_merge.clicked.connect(self.merge_exported_to_custom)

        act_row.addWidget(self.btn_test_proxies)
        act_row.addWidget(self.chk_force_refresh)
        act_row.addStretch(1)
        act_row.addWidget(self.btn_feedback_merge)
        tlay.addLayout(act_row)

        lay.addWidget(top_card)

        # Mode-synced body stack:
        #   index 0 -> Direct / System VPN Hero Card
        #   index 1 -> Proxy Pool Workspace (clean sub-view switcher: 體檢結果 <-> 編輯清單)
        self.proxy_body_stack = QStackedWidget()
        self.proxy_body_stack.addWidget(self._build_direct_purity_panel())
        self.proxy_body_stack.addWidget(self._build_pool_workspace_panel())
        lay.addWidget(self.proxy_body_stack, stretch=1)
        return page

    def _build_direct_purity_panel(self) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(16)

        hero_row = QHBoxLayout()
        hero_row.setSpacing(12)

        ip_col = QVBoxLayout()
        ip_col.setSpacing(4)
        sub_lbl = QLabel("目前系統 / VPN 真實出口 IP")
        sub_lbl.setObjectName("KpiTitle")
        self.lbl_direct_ip = QLabel("尚未檢測")
        self.lbl_direct_ip.setStyleSheet("font-size: 28px; font-weight: 800; color: #f8fafc; background: transparent;")
        ip_col.addWidget(sub_lbl)
        ip_col.addWidget(self.lbl_direct_ip)
        hero_row.addLayout(ip_col)

        self.lbl_direct_country = QLabel("--")
        self.lbl_direct_country.setObjectName("BadgeNeutral")
        self.lbl_direct_grade = QLabel("未檢測")
        self.lbl_direct_grade.setObjectName("BadgeNeutral")
        self.lbl_direct_source = QLabel("-")
        self.lbl_direct_source.setObjectName("BadgeNeutral")

        hero_row.addSpacing(8)
        hero_row.addWidget(self.lbl_direct_country)
        hero_row.addWidget(self.lbl_direct_grade)
        hero_row.addWidget(self.lbl_direct_source)
        hero_row.addStretch(1)

        self.btn_direct_now = QPushButton("⚡ 立即檢測本機 / NordVPN 出口")
        self.btn_direct_now.setObjectName("PrimaryBtn")
        self.btn_direct_now.clicked.connect(self.run_proxy_test)
        hero_row.addWidget(self.btn_direct_now)
        lay.addLayout(hero_row)

        # 4 clean metric cards
        m_row = QHBoxLayout()
        m_row.setSpacing(12)
        mc1, self.val_direct_latency = self._make_kpi_card("連線延遲 (RTT)", "-", "KpiValueBlue")
        mc2, self.val_direct_risk = self._make_kpi_card("AbuseIPDB 檢舉率", "-", "KpiValueGreen")
        mc3, self.val_direct_type = self._make_kpi_card("網路類型 / 標記", "-", "KpiValue")
        mc4, self.val_direct_org = self._make_kpi_card("歸屬組織 (ISP / Org)", "-", "KpiValue")
        for mc in (mc1, mc2, mc3, mc4):
            m_row.addWidget(mc, stretch=1)
        lay.addLayout(m_row)

        self.lbl_direct_banner = QLabel(
            "本地直連模式會直接沿用您的本機網路或桌面版 NordVPN 通道（不經 proxies.txt）。"
            "切換 VPN 節點後點右側按鈕即可立刻確認新節點純淨度，已檢過的節點自動命中 24h 快取不重複查 API。"
        )
        self.lbl_direct_banner.setObjectName("HintLabel")
        self.lbl_direct_banner.setWordWrap(True)
        lay.addWidget(self.lbl_direct_banner)
        lay.addStretch(1)
        return card

    def _build_pool_workspace_panel(self) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        # Clean header bar with sub-view switcher (體檢結果 <-> 編輯清單) + contextual actions
        hdr = QHBoxLayout()
        hdr.setSpacing(8)

        sub_seg = QHBoxLayout()
        sub_seg.setSpacing(0)
        self.btn_sub_report = QPushButton("體檢結果")
        self.btn_sub_report.setObjectName("SegLeft")
        self.btn_sub_report.setCheckable(True)
        self.btn_sub_report.setChecked(True)
        self.btn_sub_report.clicked.connect(lambda: self.switch_pool_subview(0))

        self.btn_sub_editor = QPushButton("編輯清單")
        self.btn_sub_editor.setObjectName("SegRight")
        self.btn_sub_editor.setCheckable(True)
        self.btn_sub_editor.clicked.connect(lambda: self.switch_pool_subview(1))
        sub_seg.addWidget(self.btn_sub_report)
        sub_seg.addWidget(self.btn_sub_editor)
        hdr.addLayout(sub_seg)

        self.lbl_purity_summary = QLabel("尚未體檢")
        self.lbl_purity_summary.setObjectName("BadgeNeutral")
        hdr.addWidget(self.lbl_purity_summary)
        hdr.addStretch(1)

        self.btn_dedupe_ip = QPushButton("按 IP 去重")
        self.btn_dedupe_ip.setToolTip("移除同 IP 重複條目（每個獨立 IP 只保留第一筆）")
        self.btn_dedupe_ip.clicked.connect(self._dedupe_active_proxies_by_ip)

        self.btn_copy_purity_proxy = QPushButton("複製選取")
        self.btn_copy_purity_proxy.clicked.connect(self._copy_selected_purity_proxy)

        self.btn_drop_dead = QPushButton("剔除失效")
        self.btn_drop_dead.clicked.connect(lambda: self._apply_purity_filter(drop_dead=True))

        self.btn_drop_high = QPushButton("剔除高風險")
        self.btn_drop_high.clicked.connect(lambda: self._apply_purity_filter(max_risk=65))

        hdr.addWidget(self.btn_dedupe_ip)
        hdr.addWidget(self.btn_copy_purity_proxy)
        hdr.addWidget(self.btn_drop_dead)
        hdr.addWidget(self.btn_drop_high)
        lay.addLayout(hdr)

        # Sub-view stack: 0 = Purity report (table or empty state), 1 = Full-height raw editor
        self.pool_sub_stack = QStackedWidget()

        # Sub-view 0: report container (stacked between empty state and clean 7-col table)
        self.report_inner_stack = QStackedWidget()

        empty_wrap = QWidget()
        empty_wrap.setStyleSheet("background: transparent;")
        elay_empty = QVBoxLayout(empty_wrap)
        elay_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        elay_empty.setSpacing(10)
        self.lbl_report_empty_title = QLabel("此代理池尚未執行純淨度體檢")
        self.lbl_report_empty_title.setStyleSheet("font-size: 15px; font-weight: 700; color: #cbd5e1;")
        self.lbl_report_empty_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_empty_sub = QLabel("點擊下方按鈕併發檢測此池中每條代理的延遲、出口 IP 與風險評級（24h 內同 IP 自動命中快取）。")
        lbl_empty_sub.setObjectName("MutedLabel")
        lbl_empty_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.btn_empty_run = QPushButton("⚡ 立即體檢此代理池")
        self.btn_empty_run.setObjectName("AccentBtn")
        self.btn_empty_run.clicked.connect(self.run_proxy_test)
        elay_empty.addWidget(self.lbl_report_empty_title)
        elay_empty.addWidget(lbl_empty_sub)
        elay_empty.addSpacing(4)
        elay_empty.addWidget(self.btn_empty_run, alignment=Qt.AlignmentFlag.AlignCenter)

        # Clean 7-column, no-horizontal-scroll purity table
        self.purity_table = QTableWidget(0, 7)
        self.purity_table.setHorizontalHeaderLabels(
            ["狀態", "出口 IP", "延遲", "地區 · 組織", "AbuseIPDB", "純淨評級", "戰績 / 來源"]
        )
        self.purity_table.setAlternatingRowColors(True)
        self.purity_table.setWordWrap(False)
        self.purity_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.purity_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.purity_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.purity_table.verticalHeader().setVisible(False)
        self.purity_table.verticalHeader().setDefaultSectionSize(34)
        p_hdr = self.purity_table.horizontalHeader()
        p_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        p_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for idx, w in enumerate((72, 134, 82, 220, 126, 118, 124)):
            self.purity_table.setColumnWidth(idx, w)

        self.report_inner_stack.addWidget(empty_wrap)
        self.report_inner_stack.addWidget(self.purity_table)

        # Sub-view 1: full-height editor
        ed_wrap = QWidget()
        ed_wrap.setStyleSheet("background: transparent;")
        elay = QVBoxLayout(ed_wrap)
        elay.setContentsMargins(0, 0, 0, 0)
        elay.setSpacing(8)

        path_row = QHBoxLayout()
        path_row.setSpacing(6)
        plbl = QLabel("檔案路徑")
        plbl.setObjectName("MutedLabel")
        self.edit_proxy_file = QLineEdit(str(DEFAULT_CUSTOM_PROXY_PATH))
        self.edit_proxy_file.editingFinished.connect(self._on_proxy_path_edited)
        btn_reload = QPushButton("重載")
        btn_reload.clicked.connect(self.load_proxies_into_editor)
        btn_save = QPushButton("儲存清單")
        btn_save.setObjectName("PrimaryBtn")
        btn_save.clicked.connect(self.save_proxies_from_editor)
        path_row.addWidget(plbl)
        path_row.addWidget(self.edit_proxy_file, stretch=1)
        path_row.addWidget(btn_reload)
        path_row.addWidget(btn_save)
        elay.addLayout(path_row)

        self.txt_proxies = QPlainTextEdit()
        self.txt_proxies.setFont(QFont("Consolas", 10))
        self.txt_proxies.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.txt_proxies.setPlaceholderText(
            "每行一條代理（# 開頭為註解）：\n"
            "  user:pass:host:1080\n"
            "  host:port:user:pass\n"
            "  http://user:pass@ip:port\n"
            "  socks5://ip:port"
        )
        self.txt_proxies.textChanged.connect(self._refresh_proxy_count_badge)
        elay.addWidget(self.txt_proxies, stretch=1)

        self.pool_sub_stack.addWidget(self.report_inner_stack)
        self.pool_sub_stack.addWidget(ed_wrap)
        lay.addWidget(self.pool_sub_stack, stretch=1)
        return card

    def switch_pool_subview(self, index: int) -> None:
        idx = 1 if index == 1 else 0
        self.pool_sub_stack.setCurrentIndex(idx)
        self.btn_sub_report.setChecked(idx == 0)
        self.btn_sub_editor.setChecked(idx == 1)
        is_report = idx == 0
        self.btn_copy_purity_proxy.setVisible(is_report)
        self.btn_drop_dead.setVisible(is_report)
        self.btn_drop_high.setVisible(is_report)

    # ------------------------------------------------------------------------
    # Page 2: Accounts & Exported Proxies
    # ------------------------------------------------------------------------
    def _build_page_accounts(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        card = QFrame()
        card.setObjectName("Card")
        clay = QVBoxLayout(card)
        clay.setContentsMargins(14, 14, 14, 14)
        clay.setSpacing(10)

        # Filter & action bar
        frow = QHBoxLayout()
        frow.setSpacing(8)
        self.edit_acc_search = QLineEdit()
        self.edit_acc_search.setPlaceholderText("搜尋 Email、API Key 或代理…")
        self.edit_acc_search.textChanged.connect(self._render_accounts_table)
        self.combo_acc_filter = QComboBox()
        self.combo_acc_filter.addItems(["全部狀態", "僅成功 (ok)", "僅失敗 (failed)"])
        self.combo_acc_filter.currentIndexChanged.connect(self._render_accounts_table)
        btn_refresh = QPushButton("重新整理")
        btn_refresh.clicked.connect(self.refresh_accounts_table)
        frow.addWidget(self.edit_acc_search, stretch=1)
        frow.addWidget(self.combo_acc_filter)
        frow.addWidget(btn_refresh)
        clay.addLayout(frow)

        trow = QHBoxLayout()
        trow.setSpacing(6)
        for text, cb, obj in (
            ("複製 Email", lambda: self._copy_selected_field("email"), ""),
            ("複製密碼", lambda: self._copy_selected_field("password"), ""),
            ("複製 API Key", lambda: self._copy_selected_field("api_key"), ""),
            ("複製此筆 Proxy", self._copy_selected_proxies, ""),
            ("反哺此筆 → 自訂池", self._feedback_selected_proxies, "AccentBtn"),
            ("複製 JSON", self._copy_selected_json, ""),
        ):
            b = QPushButton(text)
            if obj:
                b.setObjectName(obj)
            b.clicked.connect(cb)
            trow.addWidget(b)
        trow.addStretch(1)
        clay.addLayout(trow)

        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels(
            ["#", "Email", "Password", "API Key", "抓到 Proxy", "Verified", "Status", "使用代理", "Error"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        for col_idx, w in enumerate((44, 210, 130, 230, 82, 68, 70, 175, 220)):
            self.table.setColumnWidth(col_idx, w)
        clay.addWidget(self.table, stretch=1)

        lay.addWidget(card, stretch=1)
        return page

    # ------------------------------------------------------------------------
    # Page 3: Settings & Environment
    # ------------------------------------------------------------------------
    def _build_page_settings(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        # Card 1: Paths & Account defaults
        c1 = QFrame()
        c1.setObjectName("Card")
        g1 = QGridLayout(c1)
        g1.setContentsMargins(16, 14, 16, 14)
        g1.setHorizontalSpacing(12)
        g1.setVerticalSpacing(10)
        g1.setColumnStretch(1, 1)

        s1 = QLabel("輸出與帳號預設設定")
        s1.setObjectName("SectionTitle")
        g1.addWidget(s1, 0, 0, 1, 3)

        g1.addWidget(QLabel("輸出 JSON 檔案"), 1, 0)
        self.edit_out = QLineEdit(str(DEFAULT_OUT_PATH))
        btn_browse = QPushButton("瀏覽…")
        btn_browse.clicked.connect(self._browse_out_file)
        g1.addWidget(self.edit_out, 1, 1)
        g1.addWidget(btn_browse, 1, 2)

        g1.addWidget(QLabel("固定註冊密碼"), 2, 0)
        self.edit_password = QLineEdit()
        self.edit_password.setPlaceholderText("留空則每次自動產生 14 碼隨機密碼（含大小寫、數字、符號）")
        g1.addWidget(self.edit_password, 2, 1, 1, 2)
        lay.addWidget(c1)

        # Card 2: Verification Backend Settings (API keys & local model configuration)
        c2 = QFrame()
        c2.setObjectName("Card")
        v2 = QVBoxLayout(c2)
        v2.setContentsMargins(16, 14, 16, 14)
        v2.setSpacing(10)

        b_hdr = QHBoxLayout()
        s2 = QLabel("驗證後端設定（關閉「手動驗證」時啟用）")
        s2.setObjectName("SectionTitle")
        self.combo_backend = QComboBox()
        self.combo_backend.addItem("本地模型 (local_vision)", "local_vision")
        self.combo_backend.addItem("CapSolver API", "capsolver")
        self.combo_backend.addItem("2Captcha API", "2captcha")
        self.combo_backend.addItem("AntiCaptcha API", "anticaptcha")
        self.combo_backend.setMinimumWidth(200)
        self.combo_backend.currentIndexChanged.connect(self._update_mode_state)
        b_hdr.addWidget(s2)
        b_hdr.addStretch(1)
        b_hdr.addWidget(QLabel("後端"))
        b_hdr.addWidget(self.combo_backend)
        v2.addLayout(b_hdr)

        self.stack_backend = QStackedWidget()

        # Stack index 0: API keys page
        api_page = QWidget()
        api_page.setStyleSheet("background: transparent;")
        g_api = QGridLayout(api_page)
        g_api.setContentsMargins(0, 4, 0, 0)
        g_api.setHorizontalSpacing(12)
        g_api.setVerticalSpacing(8)
        g_api.setColumnStretch(1, 1)

        self.edit_capsolver = QLineEdit()
        self.edit_capsolver.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit_capsolver.setPlaceholderText("CAPSOLVER_API_KEY")

        self.edit_twocaptcha = QLineEdit()
        self.edit_twocaptcha.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit_twocaptcha.setPlaceholderText("TWOCAPTCHA_API_KEY")

        self.edit_anticaptcha = QLineEdit()
        self.edit_anticaptcha.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit_anticaptcha.setPlaceholderText("ANTICAPTCHA_API_KEY")

        g_api.addWidget(QLabel("CapSolver Key"), 0, 0)
        g_api.addWidget(self.edit_capsolver, 0, 1)
        g_api.addWidget(QLabel("2Captcha Key"), 1, 0)
        g_api.addWidget(self.edit_twocaptcha, 1, 1)
        g_api.addWidget(QLabel("AntiCaptcha Key"), 2, 0)
        g_api.addWidget(self.edit_anticaptcha, 2, 1)

        # Stack index 1: Local model config page
        vis_page = QWidget()
        vis_page.setStyleSheet("background: transparent;")
        g_vis = QGridLayout(vis_page)
        g_vis.setContentsMargins(0, 4, 0, 0)
        g_vis.setHorizontalSpacing(12)
        g_vis.setVerticalSpacing(8)
        g_vis.setColumnStretch(1, 1)

        self.edit_vision_model = QLineEdit("models/recaptcha_classification_57k.onnx")
        self.edit_vision_det_model = QLineEdit("")
        self.edit_vision_det_model.setPlaceholderText("選填（例如 models/yolo12x.pt）")

        self.spin_vision_conf = QDoubleSpinBox()
        self.spin_vision_conf.setRange(0.05, 0.99)
        self.spin_vision_conf.setSingleStep(0.05)
        self.spin_vision_conf.setDecimals(2)
        self.spin_vision_conf.setValue(0.70)

        self.spin_vision_rounds = QSpinBox()
        self.spin_vision_rounds.setRange(1, 30)
        self.spin_vision_rounds.setValue(10)

        self.chk_vision_invisible = QCheckBox("Invisible 模式 (VISION_INVISIBLE=1)")
        self.chk_vision_invisible.setChecked(True)

        g_vis.addWidget(QLabel("分類模型路徑"), 0, 0)
        g_vis.addWidget(self.edit_vision_model, 0, 1, 1, 3)
        g_vis.addWidget(QLabel("偵測模型路徑"), 1, 0)
        g_vis.addWidget(self.edit_vision_det_model, 1, 1, 1, 3)
        g_vis.addWidget(QLabel("信心門檻"), 2, 0)
        g_vis.addWidget(self.spin_vision_conf, 2, 1)
        g_vis.addWidget(QLabel("最大輪數"), 2, 2)
        g_vis.addWidget(self.spin_vision_rounds, 2, 3)
        g_vis.addWidget(self.chk_vision_invisible, 3, 0, 1, 4)

        self.stack_backend.addWidget(api_page)
        self.stack_backend.addWidget(vis_page)
        v2.addWidget(self.stack_backend)
        lay.addWidget(c2)

        # Card 3: AbuseIPDB Keys, Cache & Maintenance
        c3 = QFrame()
        c3.setObjectName("Card")
        v3 = QVBoxLayout(c3)
        v3.setContentsMargins(16, 14, 16, 14)
        v3.setSpacing(10)

        s3_row = QHBoxLayout()
        s3 = QLabel("AbuseIPDB 多 Key 輪替與快取維護")
        s3.setObjectName("SectionTitle")
        self.lbl_abuse_keys_badge = QLabel("0 把 Key")
        self.lbl_abuse_keys_badge.setObjectName("BadgeNeutral")
        s3_row.addWidget(s3)
        s3_row.addStretch(1)
        s3_row.addWidget(self.lbl_abuse_keys_badge)
        v3.addLayout(s3_row)

        self.txt_abuse_keys = QPlainTextEdit()
        self.txt_abuse_keys.setFont(QFont("Consolas", 9))
        self.txt_abuse_keys.setFixedHeight(78)
        self.txt_abuse_keys.setPlaceholderText("每行填入一把 AbuseIPDB API Key（自動輪替＋遇 429 切換下一把）")
        self.txt_abuse_keys.textChanged.connect(self._update_abuse_key_badge)
        v3.addWidget(self.txt_abuse_keys)

        self.lbl_cache_info = QLabel("IP 純淨度快取：0 筆（有效期 24 小時，自動避免重複查詢 API）")
        self.lbl_cache_info.setObjectName("MutedLabel")
        v3.addWidget(self.lbl_cache_info)

        mrow = QHBoxLayout()
        mrow.setSpacing(8)
        self.btn_save_env = QPushButton("儲存全部設定到 .env")
        self.btn_save_env.setObjectName("PrimaryBtn")
        self.btn_save_env.clicked.connect(lambda: self.save_env_settings(quiet=False, save_proxies=True))

        btn_clear_cache = QPushButton("清空純淨度快取")
        btn_clear_cache.clicked.connect(self.clear_purity_cache)

        self.btn_install_chromium = QPushButton("安裝 / 更新 Playwright Chromium")
        self.btn_install_chromium.clicked.connect(self.install_chromium)

        mrow.addWidget(self.btn_save_env)
        mrow.addWidget(btn_clear_cache)
        mrow.addStretch(1)
        mrow.addWidget(self.btn_install_chromium)
        v3.addLayout(mrow)
        lay.addWidget(c3)

        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------------
    # Navigation, State Sync & KPI Refresh
    # ------------------------------------------------------------------------
    def switch_page(self, index: int) -> None:
        titles = ["任務工作台", "代理池與純淨度體檢", "帳號與匯出清單", "系統與環境設定"]
        if not (0 <= index < len(titles)):
            return
        self.stack.setCurrentIndex(index)
        self.lbl_page_title.setText(titles[index])
        for i, btn in enumerate(self._nav_buttons):
            btn.setChecked(i == index)

    def _exported_proxy_path(self) -> Path:
        out = Path(self.edit_out.text().strip() or DEFAULT_OUT_PATH)
        return out.resolve().with_name("exported_proxies.txt")

    def active_proxy_path(self) -> Path:
        if self._proxy_pool_mode == "exported":
            return self._exported_proxy_path()
        return self._custom_proxy_path

    def switch_proxy_pool(self, mode: str, *, save_current: bool = True) -> None:
        if mode not in VALID_NETWORK_MODES:
            return
        if save_current and self._proxy_pool_mode in ("custom", "exported") and mode != self._proxy_pool_mode:
            self.save_proxies_from_editor(quiet=True)

        self._proxy_pool_mode = mode
        for m, btns in self._mode_buttons.items():
            for b in btns:
                b.setChecked(m == mode)

        is_direct = mode == "direct"
        is_custom = mode == "custom"
        self.proxy_body_stack.setCurrentIndex(0 if is_direct else 1)
        self.btn_test_proxies.setText(
            "⚡ 檢測本機 / VPN 出口純淨度" if is_direct else "⚡ 純淨度體檢（優先用快取）"
        )
        self.btn_feedback_merge.setVisible(not is_direct)

        path = self.active_proxy_path()
        self.edit_proxy_file.setText(str(path))
        self.edit_proxy_file.setReadOnly(not is_custom)
        self.load_proxies_into_editor()
        self._render_purity_for_active_mode()
        self._update_active_pool_badge()
        self._refresh_kpis()
        self._schedule_auto_save()

    def _on_proxy_path_edited(self) -> None:
        if self._proxy_pool_mode == "custom":
            raw = self.edit_proxy_file.text().strip()
            self._custom_proxy_path = Path(raw) if raw else DEFAULT_CUSTOM_PROXY_PATH
            self.load_proxies_into_editor()
            self._schedule_auto_save()

    def _set_badge_style(self, label: QLabel, obj_name: str) -> None:
        if label.objectName() != obj_name:
            label.setObjectName(obj_name)
            label.style().unpolish(label)
            label.style().polish(label)

    def _update_active_pool_badge(self) -> None:
        n, uniq = count_proxy_stats(self.txt_proxies.toPlainText())
        if self._proxy_pool_mode == "direct":
            self.lbl_active_pool_badge.setText("網路：本地直連 (系統/VPN)")
            self._set_badge_style(self.lbl_active_pool_badge, "BadgeOk")
            self.lbl_sidebar_mode.setText("模式：本地直連 (系統/VPN)")
        elif self._proxy_pool_mode == "exported":
            self.lbl_active_pool_badge.setText(f"代理池：反哺池 ({n} 條 / {uniq} IP)")
            self._set_badge_style(self.lbl_active_pool_badge, "BadgeRun" if n > 0 else "BadgeWarn")
            self.lbl_sidebar_mode.setText(f"模式：反哺池 ({n} 條 · {uniq} IP)")
        else:
            self.lbl_active_pool_badge.setText(f"代理池：自訂池 ({n} 條 / {uniq} IP)")
            self._set_badge_style(self.lbl_active_pool_badge, "BadgeOk" if n > 0 else "BadgeNeutral")
            self.lbl_sidebar_mode.setText(f"模式：自訂池 ({n} 條 · {uniq} IP)")

    def _refresh_proxy_count_badge(self) -> None:
        if self._loading_proxy_text:
            return
        n, uniq = count_proxy_stats(self.txt_proxies.toPlainText())
        if self._proxy_pool_mode == "direct":
            self.lbl_proxy_count.setText("直連 / 系統 VPN")
            self._set_badge_style(self.lbl_proxy_count, "BadgeOk")
        else:
            dup = max(0, n - uniq)
            if dup > 0:
                self.lbl_proxy_count.setText(f"{n} 條 · {uniq} 獨立 IP（重複 {dup}）")
                self._set_badge_style(self.lbl_proxy_count, "BadgeWarn")
            else:
                self.lbl_proxy_count.setText(f"{n} 條 · {uniq} 獨立 IP")
                self._set_badge_style(self.lbl_proxy_count, "BadgeOk" if n > 0 else "BadgeNeutral")
        self.btn_sub_editor.setText(f"編輯清單 ({n}條 / {uniq} IP)")
        self._update_active_pool_badge()
        self._refresh_kpis()

    def _refresh_kpis(self) -> None:
        total = len(self._accounts_cache)
        ok = sum(1 for r in self._accounts_cache if r.get("status") == "ok")
        self.kpi_accounts.setText(f"{ok} / {total}")

        exp_path = self._exported_proxy_path()
        exp_count, exp_uniq = (
            count_proxy_stats(exp_path.read_text(encoding="utf-8")) if exp_path.is_file() else (0, 0)
        )
        self.kpi_exported.setText(f"{exp_count} 條 · {exp_uniq} IP")

        if self._proxy_pool_mode == "direct":
            self.kpi_mode.setText("本地直連")
        elif self._proxy_pool_mode == "exported":
            self.kpi_mode.setText(f"反哺池 ({exp_uniq} IP)")
        else:
            c_count, c_uniq = (
                count_proxy_stats(self._custom_proxy_path.read_text(encoding="utf-8"))
                if self._custom_proxy_path.is_file()
                else (0, 0)
            )
            self.kpi_mode.setText(f"自訂池 ({c_uniq} IP)" if c_count == c_uniq else f"自訂池 ({c_count}條/{c_uniq} IP)")

        cache_size = tp.IpPurityCache().size()
        self.kpi_cache.setText(f"{cache_size} IP")
        self.lbl_cache_info.setText(
            f"IP 純淨度快取：{cache_size} 筆有效紀錄（TTL 24 小時，檔名 ip_purity_cache.json）"
        )

    def _load_initial_state(self) -> None:
        env_vals = read_env_file(DEFAULT_ENV_PATH)
        if "HEADLESS" in env_vals:
            self.chk_show_browser.setChecked(
                env_vals["HEADLESS"].strip().lower() in ("0", "false", "no", "off")
            )
        if "CAPTCHA_MANUAL" in env_vals:
            self.chk_manual.setChecked(
                env_vals["CAPTCHA_MANUAL"].strip().lower() in ("1", "true", "yes", "on")
            )
        if "AUTO_FEEDBACK_PROXIES" in env_vals:
            self.chk_auto_feedback.setChecked(
                env_vals["AUTO_FEEDBACK_PROXIES"].strip().lower() in ("1", "true", "yes", "on")
            )
        if env_vals.get("MAIL_PROVIDER") in ("mailtm", "manual", "zenvex"):
            self.combo_mail.setCurrentText(env_vals["MAIL_PROVIDER"])
        if env_vals.get("WEBSHARE_PASSWORD"):
            self.edit_password.setText(env_vals["WEBSHARE_PASSWORD"])
        if env_vals.get("CAPSOLVER_API_KEY"):
            self.edit_capsolver.setText(env_vals["CAPSOLVER_API_KEY"])
        if env_vals.get("TWOCAPTCHA_API_KEY"):
            self.edit_twocaptcha.setText(env_vals["TWOCAPTCHA_API_KEY"])
        if env_vals.get("ANTICAPTCHA_API_KEY"):
            self.edit_anticaptcha.setText(env_vals["ANTICAPTCHA_API_KEY"])
        abuse_raw = env_vals.get("ABUSEIPDB_API_KEYS") or env_vals.get("ABUSEIPDB_API_KEY") or ""
        abuse_list = tp.parse_abuseipdb_keys(abuse_raw)
        if abuse_list:
            self.txt_abuse_keys.setPlainText("\n".join(abuse_list))
        self._update_abuse_key_badge()
        if env_vals.get("CAPTCHA_BACKEND"):
            target_b = env_vals["CAPTCHA_BACKEND"].strip().lower()
            for idx in range(self.combo_backend.count()):
                if self.combo_backend.itemData(idx) == target_b:
                    self.combo_backend.setCurrentIndex(idx)
                    break
        if env_vals.get("VISION_MODEL_PATH"):
            self.edit_vision_model.setText(env_vals["VISION_MODEL_PATH"])
        if env_vals.get("VISION_DETECTION_MODEL_PATH"):
            self.edit_vision_det_model.setText(env_vals["VISION_DETECTION_MODEL_PATH"])
        if env_vals.get("VISION_CONF_THRESHOLD"):
            try:
                self.spin_vision_conf.setValue(float(env_vals["VISION_CONF_THRESHOLD"]))
            except ValueError:
                pass
        if env_vals.get("VISION_MAX_ROUNDS"):
            try:
                self.spin_vision_rounds.setValue(int(env_vals["VISION_MAX_ROUNDS"]))
            except ValueError:
                pass
        if "VISION_INVISIBLE" in env_vals:
            self.chk_vision_invisible.setChecked(
                env_vals["VISION_INVISIBLE"].strip().lower() in ("1", "true", "yes", "on")
            )
        if env_vals.get("GUI_COUNT"):
            try:
                self.spin_count.setValue(max(1, min(999, int(env_vals["GUI_COUNT"]))))
            except ValueError:
                pass
        if env_vals.get("GUI_OUT_PATH"):
            self.edit_out.setText(env_vals["GUI_OUT_PATH"].strip())
        if "GUI_AUTOSCROLL" in env_vals:
            self.chk_autoscroll.setChecked(
                env_vals["GUI_AUTOSCROLL"].strip().lower() in ("1", "true", "yes", "on")
            )
        if env_vals.get("GUI_WINDOW_SIZE"):
            parts = env_vals["GUI_WINDOW_SIZE"].lower().split("x", 1)
            if len(parts) == 2:
                try:
                    w, h = int(parts[0]), int(parts[1])
                    if 960 <= w <= 3840 and 600 <= h <= 2160:
                        self.resize(w, h)
                except ValueError:
                    pass

        initial_pool = env_vals.get("PROXY_POOL_MODE", "").strip().lower()
        if not initial_pool:
            if env_vals.get("USE_PROXY", "").strip().lower() in ("0", "false", "no", "off"):
                initial_pool = "direct"
            else:
                initial_pool = "custom"
        if env_vals.get("GUI_CUSTOM_PROXY_FILE"):
            cpf = Path(env_vals["GUI_CUSTOM_PROXY_FILE"])
            self._custom_proxy_path = cpf if cpf.is_absolute() else (ROOT_DIR / cpf)
        if env_vals.get("PROXY_FILE"):
            pf = Path(env_vals["PROXY_FILE"])
            resolved = pf if pf.is_absolute() else (ROOT_DIR / pf)
            if resolved.name == "exported_proxies.txt" and initial_pool != "direct":
                initial_pool = "exported"
            elif resolved.name != "exported_proxies.txt" and not env_vals.get("GUI_CUSTOM_PROXY_FILE"):
                self._custom_proxy_path = resolved

        self._update_mode_state()
        self.switch_proxy_pool(
            initial_pool if initial_pool in VALID_NETWORK_MODES else "custom",
            save_current=False,
        )
        self.refresh_accounts_table()
        self._load_last_purity_report()
        self._refresh_kpis()
        self._check_chromium_async()

    def current_backend(self) -> str:
        return str(self.combo_backend.currentData() or "local_vision")

    def _update_mode_state(self) -> None:
        manual = self.chk_manual.isChecked()
        show_browser = self.chk_show_browser.isChecked()
        backend = self.current_backend()

        self.combo_backend.setEnabled(not manual)
        self.stack_backend.setCurrentIndex(1 if backend == "local_vision" else 0)
        for w in (
            self.edit_capsolver,
            self.edit_twocaptcha,
            self.edit_anticaptcha,
            self.edit_vision_model,
            self.edit_vision_det_model,
            self.spin_vision_conf,
            self.spin_vision_rounds,
            self.chk_vision_invisible,
        ):
            w.setEnabled(not manual)

        mail_hints = {
            "mailtm": "信箱：api.mail.tm 公開 REST API（免開網頁）",
            "manual": "信箱：由下方 stdin 手動輸入信箱與啟用連結",
            "zenvex": "信箱：舊版網頁模式（可能觸發人機驗證）",
        }
        self.lbl_mail_hint.setText(mail_hints.get(self.combo_mail.currentText(), ""))

        if manual and show_browser:
            self.lbl_mode_hint.setText(
                "手動視窗模式：自動填表與勾選後，等待您在開啟的瀏覽器完成驗證並跳轉至 Dashboard，接著自動驗證信箱並抓取 Proxy。"
            )
        elif manual:
            self.lbl_mode_hint.setText("無頭手動模式：碰到驗證時請在下方手動輸入 (stdin) 貼入 token 送出。")
        elif backend == "local_vision":
            self.lbl_mode_hint.setText(
                f"本地模型模式 (local_vision)：使用「系統設定」中指定的模型路徑 ({self.edit_vision_model.text().strip() or '未設定'})。"
            )
        else:
            self.lbl_mode_hint.setText(f"API Key 模式 ({backend})：使用「系統設定」內對應的 API Key。")

    def _check_chromium_async(self) -> None:
        def worker() -> None:
            ok, info = check_chromium_installed()
            self.chromium_checked.emit(ok, info)

        threading.Thread(target=worker, daemon=True).start()

    def _on_chromium_checked(self, ok: bool, info: str) -> None:
        if ok:
            self.lbl_chromium.setText("Chromium：已就緒")
            self._set_badge_style(self.lbl_chromium, "BadgeOk")
            self.lbl_sidebar_chromium.setText("Chromium：已就緒")
        else:
            self.lbl_chromium.setText("Chromium：未安裝")
            self._set_badge_style(self.lbl_chromium, "BadgeWarn")
            self.lbl_sidebar_chromium.setText("Chromium：尚未安裝")
            self._append_log(f"[GUI] 尚未偵測到 Playwright Chromium ({info})\n")

    # ------------------------------------------------------------------------
    # Proxy Editor, Feedback & Purity Table
    # ------------------------------------------------------------------------
    def _browse_out_file(self) -> None:
        chosen, _ = QFileDialog.getSaveFileName(
            self,
            "選擇輸出 JSON 檔案",
            str(Path(self.edit_out.text().strip() or DEFAULT_OUT_PATH)),
            "JSON files (*.json);;All files (*.*)",
        )
        if chosen:
            self.edit_out.setText(chosen)
            self.refresh_accounts_table()
            if self._proxy_pool_mode == "exported":
                self.switch_proxy_pool("exported", save_current=False)
            self._schedule_auto_save()

    def load_proxies_into_editor(self) -> None:
        path = self.active_proxy_path()
        self._loading_proxy_text = True
        try:
            if path.is_file():
                self.txt_proxies.setPlainText(path.read_text(encoding="utf-8"))
            else:
                if self._proxy_pool_mode == "exported":
                    self.txt_proxies.setPlainText("# 尚無匯出代理，建立帳號抓回 Proxy 後會自動出現在這裡。\n")
                else:
                    self.txt_proxies.setPlainText("# 每行一條代理，支援 user:pass:host:port 或 host:port:user:pass\n")
        finally:
            self._loading_proxy_text = False
        self._refresh_proxy_count_badge()

    def save_proxies_from_editor(self, *, quiet: bool = False) -> Path:
        path = self.active_proxy_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        content = self.txt_proxies.toPlainText().rstrip()
        path.write_text((content + "\n") if content else "", encoding="utf-8")
        if not quiet:
            n = count_valid_proxies(content)
            self._append_log(f"[GUI] 已儲存代理清單：{path}\n")
            self.show_toast(f"✓ 已儲存 {path.name}（{n} 條有效）", "ok")
        self._refresh_proxy_count_badge()
        return path

    def merge_exported_to_custom(self) -> None:
        if self._proxy_pool_mode in ("custom", "exported"):
            self.save_proxies_from_editor(quiet=True)
        exported = self._exported_proxy_path()
        if not exported.is_file():
            QMessageBox.information(self, "尚無反哺資料", f"找不到匯出代理檔：\n{exported}")
            return
        added = feedback_proxies_to_custom(exported, self._custom_proxy_path, dedupe_by_ip=True)
        self._append_log(
            f"[GUI] 按 IP 去重反哺完成：從 {exported.name} 新增 {added} 個新獨立 IP 至 {self._custom_proxy_path.name}\n"
        )
        if self._proxy_pool_mode == "custom":
            self.load_proxies_into_editor()
        self._refresh_kpis()
        self.show_toast(
            f"✓ 已按 IP 去重合併 {added} 條新獨立 IP" if added else "✓ 自訂池已包含全部獨立 IP（無需重複加入）",
            "ok" if added else "info",
        )
        QMessageBox.information(
            self,
            "反哺完成（已按 IP 去重）",
            f"已從 {exported.name} 依出口 IP 去重，新增 {added} 個不重複 IP 至自訂池 ({self._custom_proxy_path.name})。\n"
            f"（{exported.name} 原檔仍保留各帳號完整帳密與 1 GB 流量配額。）",
        )

    def _dedupe_active_proxies_by_ip(self) -> None:
        if self._proxy_pool_mode == "direct":
            QMessageBox.information(self, "提示", "本地直連模式不需要去重代理清單。")
            return
        if self._proxy_pool_mode == "exported":
            ans = QMessageBox.question(
                self,
                "確認精簡反哺原檔？",
                "exported_proxies.txt 保存了每個帳號各自獨立的 1 GB 流量帳密。\n"
                "若只想讓輪替池不重複 IP，建議直接按上方「反哺新 IP → 自訂池」。\n\n"
                "仍要直接對 exported_proxies.txt 按 IP 去重嗎？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        new_text, removed = wf.dedupe_proxy_text_by_ip(self.txt_proxies.toPlainText())
        if removed == 0:
            self.show_toast("✓ 清單內已無重複 IP", "info")
            return
        self.txt_proxies.setPlainText(new_text)
        self.save_proxies_from_editor(quiet=True)
        kept_lines = {ln.strip() for ln in new_text.splitlines() if ln.strip() and not ln.strip().startswith("#")}
        active_report = self._active_purity_report()
        if active_report:
            self._purity_reports[self._proxy_pool_mode] = [
                rec for rec in active_report if str(rec.get("raw_line") or "").strip() in kept_lines
            ]
            self._render_purity_for_active_mode()
        n, uniq = count_proxy_stats(new_text)
        self._append_log(
            f"[GUI] 已對 {self.active_proxy_path().name} 按 IP 去重：移除 {removed} 條重複項，保留 {uniq} 個獨立 IP。\n"
        )
        self.show_toast(f"✓ 已移除 {removed} 條重複 IP，保留 {n} 條獨立 IP", "ok")

    def _active_purity_report(self) -> list[dict[str, Any]]:
        return self._purity_reports.get(self._proxy_pool_mode, [])

    def _copy_selected_purity_proxy(self) -> None:
        rows = self._active_purity_report()
        idx = self.purity_table.currentRow()
        if idx < 0 or idx >= len(rows):
            QMessageBox.information(self, "提示", "請先點選一列體檢結果。")
            return
        raw = str(rows[idx].get("raw_line") or "").strip()
        if raw:
            QApplication.clipboard().setText(raw)
            self._append_log(f"[GUI] 已複製代理：{raw}\n")
            self.show_toast("✓ 已複製選取的代理至剪貼簿", "ok")

    def _apply_purity_filter(self, *, drop_dead: bool = False, max_risk: int | None = None) -> None:
        if self._proxy_pool_mode == "direct":
            QMessageBox.information(self, "提示", "本地直連模式不需要篩選代理清單。")
            return
        active_report = self._active_purity_report()
        if not active_report:
            QMessageBox.information(self, "提示", "此代理池尚未體檢，請先執行「純淨度體檢」。")
            return
        new_text, removed = filter_proxy_text_by_report(
            self.txt_proxies.toPlainText(),
            active_report,
            drop_dead=drop_dead,
            max_risk=max_risk,
        )
        if removed == 0:
            QMessageBox.information(self, "無須變更", "目前清單中沒有符合剔除條件的條目。")
            return
        self.txt_proxies.setPlainText(new_text)
        self.save_proxies_from_editor(quiet=True)
        # Also drop removed rows from the in-memory report so the table updates immediately
        kept_lines = {ln.strip() for ln in new_text.splitlines() if ln.strip() and not ln.strip().startswith("#")}
        self._purity_reports[self._proxy_pool_mode] = [
            rec for rec in active_report if str(rec.get("raw_line") or "").strip() in kept_lines
        ]
        self._render_purity_for_active_mode()
        self._append_log(f"[GUI] 已從 {self.active_proxy_path().name} 剔除 {removed} 條代理。\n")
        QMessageBox.information(self, "清理完成", f"已剔除 {removed} 條代理並自動儲存。")

    def _load_last_purity_report(self, only_mode: str | None = None) -> None:
        modes = (only_mode,) if only_mode in VALID_NETWORK_MODES else VALID_NETWORK_MODES
        for m in modes:
            p = purity_report_path_for(m)
            if not p.is_file():
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self._purity_reports[m] = [r for r in data if isinstance(r, dict)]
            except Exception:
                pass
        self._render_purity_for_active_mode()

    def _format_purity_flags(self, rec: dict[str, Any]) -> str:
        if not rec.get("reachable"):
            return "-"
        flags: list[str] = []
        if rec.get("hosting"):
            flags.append("機房")
        if rec.get("proxy_flag") or str(rec.get("pc_proxy") or "").lower() == "yes":
            flags.append(str(rec.get("pc_type") or "Proxy"))
        if rec.get("mobile"):
            flags.append("行動網")
        return " · ".join(flags) if flags else "一般住宅"

    def _update_abuse_key_badge(self) -> None:
        keys = tp.parse_abuseipdb_keys(self.txt_abuse_keys.toPlainText())
        n = len(keys)
        self.lbl_abuse_keys_badge.setText(f"{n} 把 Key · 每日約 {n * 1000:,} 次" if n else "未設定 Key")
        self._set_badge_style(self.lbl_abuse_keys_badge, "BadgeOk" if n > 0 else "BadgeNeutral")

    def _local_proxy_history_stats(self) -> dict[str, tuple[int, int]]:
        """Aggregate local (ok_count, fail_count) per proxy host from accounts.json."""
        stats: dict[str, list[int]] = {}
        for row in self._accounts_cache:
            p = str(row.get("proxy") or "").strip()
            if not p:
                continue
            host = p.split("://", 1)[-1].split("@")[-1].split(":")[0].strip()
            if not host:
                continue
            bucket = stats.setdefault(host, [0, 0])
            if row.get("status") == "ok":
                bucket[0] += 1
            elif row.get("status") == "failed":
                bucket[1] += 1
        return {k: (v[0], v[1]) for k, v in stats.items()}

    def _render_direct_purity_card(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            self.lbl_direct_ip.setText("尚未檢測")
            self.lbl_direct_country.setText("--")
            self.lbl_direct_grade.setText("未檢測")
            self._set_badge_style(self.lbl_direct_grade, "BadgeNeutral")
            self.lbl_direct_source.setText("-")
            self._set_badge_style(self.lbl_direct_source, "BadgeNeutral")
            self.val_direct_latency.setText("-")
            self.val_direct_risk.setText("-")
            self.val_direct_type.setText("-")
            self.val_direct_org.setText("-")
            return

        rec = rows[0]
        reachable = bool(rec.get("reachable", False))
        if not reachable:
            self.lbl_direct_ip.setText("連線失敗")
            self.lbl_direct_country.setText("--")
            self.lbl_direct_grade.setText("Dead")
            self._set_badge_style(self.lbl_direct_grade, "BadgeWarn")
            self.lbl_direct_source.setText("-")
            self.val_direct_latency.setText("-")
            self.val_direct_risk.setText("-")
            self.val_direct_type.setText("-")
            self.val_direct_org.setText(str(rec.get("error") or "Error")[:40])
            return

        grade = str(rec.get("grade") or "Unknown")
        risk = rec.get("risk")
        abuse_score = rec.get("abuse_score")
        abuse_reports = rec.get("abuse_reports")
        lat = rec.get("latency_ms")
        cached = bool(rec.get("cached", False))

        self.lbl_direct_ip.setText(str(rec.get("exit_ip") or "-"))
        self.lbl_direct_country.setText(str(rec.get("country") or "--"))
        self.lbl_direct_grade.setText(grade)
        self._set_badge_style(
            self.lbl_direct_grade,
            "BadgeOk"
            if grade == "Clean"
            else ("BadgeRun" if grade == "Low Risk" else ("BadgeWarn" if grade in ("Medium", "High Risk") else "BadgeNeutral")),
        )
        self.lbl_direct_source.setText("24h 快取" if cached else "即時查詢")
        self._set_badge_style(self.lbl_direct_source, "BadgeRun" if cached else "BadgeNeutral")

        self.val_direct_latency.setText(f"{lat} ms" if lat is not None else "-")
        if abuse_score is not None:
            self.val_direct_risk.setText(f"{abuse_score}% ({abuse_reports or 0}次)")
        else:
            self.val_direct_risk.setText(f"PC: {risk}" if risk is not None else "-")
        self.val_direct_type.setText(self._format_purity_flags(rec))
        self.val_direct_org.setText(str(rec.get("org") or "-")[:28])

    def _render_purity_for_active_mode(self) -> None:
        mode = self._proxy_pool_mode
        rows = self._purity_reports.get(mode, [])

        if mode == "direct":
            self._render_direct_purity_card(rows)
            return

        pool_title = "反哺池 (exported_proxies.txt)" if mode == "exported" else f"自訂池 ({self._custom_proxy_path.name})"
        self.lbl_report_empty_title.setText(f"{pool_title} 尚未執行純淨度體檢")
        self.btn_sub_report.setText(f"體檢結果 ({len(rows)})")

        if not rows:
            self.report_inner_stack.setCurrentIndex(0)
            self.lbl_purity_summary.setText("尚未體檢")
            self._set_badge_style(self.lbl_purity_summary, "BadgeNeutral")
            self.purity_table.setRowCount(0)
            return

        self.report_inner_stack.setCurrentIndex(1)
        self.purity_table.setRowCount(len(rows))
        history_map = self._local_proxy_history_stats()

        ok_cnt = clean_cnt = low_cnt = med_cnt = high_cnt = cache_cnt = 0
        unique_exit_ips: set[str] = set()
        for r_idx, rec in enumerate(rows):
            reachable = bool(rec.get("reachable", False))
            if reachable:
                ok_cnt += 1
                eip = str(rec.get("exit_ip") or "").strip()
                if eip:
                    unique_exit_ips.add(eip)
            grade = str(rec.get("grade") or ("Unknown" if reachable else "Dead"))
            if grade == "Clean":
                clean_cnt += 1
            elif grade == "Low Risk":
                low_cnt += 1
            elif grade == "Medium":
                med_cnt += 1
            elif grade == "High Risk":
                high_cnt += 1
            cached = bool(rec.get("cached", False))
            if reachable and cached:
                cache_cnt += 1

            abuse_score = rec.get("abuse_score")
            abuse_reports = rec.get("abuse_reports")
            last_rep = str(rec.get("abuse_last_reported") or "")
            risk_val = rec.get("risk")

            if not reachable:
                abuse_display = "-"
            elif abuse_score is not None:
                abuse_display = f"{abuse_score}% ({abuse_reports or 0}次)"
            else:
                abuse_display = f"PC {risk_val}" if risk_val is not None else "-"

            cc = str(rec.get("country") or "").strip()
            org = str(rec.get("org") or "").strip()
            if reachable:
                region_org = f"{cc} · {org}" if (cc and org) else (cc or org or "-")
            else:
                region_org = str(rec.get("error") or "unreachable")

            lat = rec.get("latency_ms")
            lat_str = f"{lat} ms" if lat is not None else "-"
            raw_line = str(rec.get("raw_line") or "")
            exit_ip = str(rec.get("exit_ip") or raw_line.split(":")[0])

            src_tag = ("快取" if cached else "即時") if reachable else "-"
            hist = history_map.get(exit_ip) or history_map.get(raw_line.split(":")[0])
            if hist:
                src_display = f"{hist[0]}勝 {hist[1]}敗 · {src_tag}"
            else:
                src_display = src_tag

            tip_parts = [f"代理：{raw_line}"]
            if reachable:
                tip_parts.append(f"類型：{self._format_purity_flags(rec)}")
                if abuse_score is not None:
                    tip_parts.append(
                        f"AbuseIPDB：{abuse_score}%（近30天 {abuse_reports or 0} 次檢舉"
                        + (f"，最近 {last_rep}" if last_rep else "")
                        + "）"
                    )
                if risk_val is not None:
                    tip_parts.append(f"ProxyCheck 參考分：{risk_val}")
            tooltip = "\n".join(tip_parts)

            cells = [
                "● OK" if reachable else "● FAIL",
                exit_ip,
                lat_str,
                region_org,
                abuse_display,
                grade,
                src_display,
            ]
            for c_idx, val in enumerate(cells):
                item = QTableWidgetItem(val)
                item.setToolTip(tooltip)
                if c_idx == 0:
                    item.setForeground(QColor("#34d399" if reachable else "#f87171"))
                elif c_idx == 4 and isinstance(abuse_score, (int, float)):
                    item.setForeground(
                        QColor("#34d399" if abuse_score < 10 else ("#fbbf24" if abuse_score < 50 else "#f87171"))
                    )
                elif c_idx == 5:
                    color = {
                        "Clean": "#34d399",
                        "Low Risk": "#38bdf8",
                        "Medium": "#fbbf24",
                        "High Risk": "#f87171",
                        "Dead": "#f87171",
                    }.get(grade, "#94a3b8")
                    item.setForeground(QColor(color))
                elif c_idx == 6 and reachable:
                    item.setForeground(QColor("#38bdf8" if cached else "#a78bfa"))
                self.purity_table.setItem(r_idx, c_idx, item)

        uniq_ip_cnt = len(unique_exit_ips)
        self.lbl_purity_summary.setText(
            f"可用 {ok_cnt}/{len(rows)} · {uniq_ip_cnt} 獨立 IP · Clean {clean_cnt} · Low {low_cnt} · Med {med_cnt} · High {high_cnt} · 快取 {cache_cnt}"
        )
        self._set_badge_style(
            self.lbl_purity_summary,
            "BadgeOk" if ok_cnt == len(rows) and high_cnt == 0 else ("BadgeWarn" if ok_cnt > 0 else "BadgeNeutral"),
        )

    def clear_purity_cache(self) -> None:
        tp.IpPurityCache().clear()
        self._refresh_kpis()
        self._append_log("[GUI] 已清空 IP 純淨度本地快取 (ip_purity_cache.json)\n")
        QMessageBox.information(self, "已清空", "IP 純淨度快取已清除，下次體檢將重新查詢。")

    def save_env_settings(self, *, quiet: bool = False, save_proxies: bool = True) -> None:
        if save_proxies and self._proxy_pool_mode in ("custom", "exported"):
            self.save_proxies_from_editor(quiet=True)
        proxy_path = self.active_proxy_path()
        # Preserve any extra custom keys already present in .env
        values = read_env_file(DEFAULT_ENV_PATH)
        values.update(
            {
                "HEADLESS": "0" if self.chk_show_browser.isChecked() else "1",
                "CAPTCHA_MANUAL": "1" if self.chk_manual.isChecked() else "0",
                "CAPTCHA_BACKEND": self.current_backend(),
                "VISION_MODEL_PATH": self.edit_vision_model.text().strip(),
                "VISION_DETECTION_MODEL_PATH": self.edit_vision_det_model.text().strip(),
                "VISION_CONF_THRESHOLD": f"{self.spin_vision_conf.value():.2f}",
                "VISION_MAX_ROUNDS": str(self.spin_vision_rounds.value()),
                "VISION_INVISIBLE": "1" if self.chk_vision_invisible.isChecked() else "0",
                "MAIL_PROVIDER": self.combo_mail.currentText().strip() or "mailtm",
                "AUTO_FEEDBACK_PROXIES": "1" if self.chk_auto_feedback.isChecked() else "0",
                "USE_PROXY": "0" if self._proxy_pool_mode == "direct" else "1",
                "PROXY_POOL_MODE": self._proxy_pool_mode,
                "PROXY_FILE": str(proxy_path),
                "GUI_CUSTOM_PROXY_FILE": str(self._custom_proxy_path),
                "GUI_COUNT": str(int(self.spin_count.value())),
                "GUI_OUT_PATH": self.edit_out.text().strip() or str(DEFAULT_OUT_PATH),
                "GUI_AUTOSCROLL": "1" if self.chk_autoscroll.isChecked() else "0",
                "GUI_WINDOW_SIZE": f"{self.width()}x{self.height()}",
                "WEBSHARE_PASSWORD": self.edit_password.text().strip(),
                "CAPSOLVER_API_KEY": self.edit_capsolver.text().strip(),
                "TWOCAPTCHA_API_KEY": self.edit_twocaptcha.text().strip(),
                "ANTICAPTCHA_API_KEY": self.edit_anticaptcha.text().strip(),
                "ABUSEIPDB_API_KEYS": ",".join(tp.parse_abuseipdb_keys(self.txt_abuse_keys.toPlainText())),
            }
        )
        values.pop("ABUSEIPDB_API_KEY", None)
        write_env_file(values, DEFAULT_ENV_PATH)
        if not quiet:
            self._append_log(f"[GUI] 已寫入設定至 {DEFAULT_ENV_PATH}\n")
            self.show_toast("✓ 已儲存設定到 .env", "ok")

    # ------------------------------------------------------------------------
    # QProcess Execution
    # ------------------------------------------------------------------------
    def _set_running_state(self, running: bool, label: str) -> None:
        self.lbl_status.setText(f"● {label}")
        self.lbl_sidebar_status.setText(f"● {label}")
        badge = "BadgeRun" if running else "BadgeOk"
        self._set_badge_style(self.lbl_status, badge)
        self._set_badge_style(self.lbl_sidebar_status, badge)
        self.busy_bar.setVisible(running)

        self.btn_start.setEnabled(not running)
        self.btn_start.setText("⏳ 執行中..." if running and "執行" in label else "▶  開始執行")
        self.btn_quick_purity.setEnabled(not running)
        self.btn_test_proxies.setEnabled(not running)
        self.btn_direct_now.setEnabled(not running)
        self.btn_empty_run.setEnabled(not running)
        self.btn_install_chromium.setEnabled(not running)
        self.btn_stop.setEnabled(running)
        self.btn_send_stdin.setEnabled(running)

        if running and "體檢" in label:
            self.btn_test_proxies.setText("⏳ 體檢進行中...")
            self.btn_direct_now.setText("⏳ 正在檢測出口...")
            self.btn_empty_run.setText("⏳ 體檢進行中...")
        elif not running:
            is_direct = self._proxy_pool_mode == "direct"
            self.btn_test_proxies.setText(
                "⚡ 檢測本機 / VPN 出口純淨度" if is_direct else "⚡ 純淨度體檢（優先用快取）"
            )
            self.btn_direct_now.setText("⚡ 立即檢測本機 / NordVPN 出口")
            self.btn_empty_run.setText("⚡ 立即體檢此代理池")

    def _spawn_command(self, cmd: list[str], env_dict: dict[str, str], label: str, kind: str) -> None:
        if self._proc is not None and self._proc.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.warning(self, "執行中", "目前已有背景任務執行中，請先停止後再啟動。")
            return

        self._set_running_state(True, label)
        self._current_task_label = label
        self._current_task_kind = kind

        header = f"\n$ {' '.join(cmd)}\n"
        self._append_log(header)
        try:
            self._log_fh = LAST_LOG_PATH.open("w", encoding="utf-8")
            self._log_fh.write(header.lstrip("\n"))
            self._log_fh.flush()
        except Exception:
            self._log_fh = None

        proc = QProcess(self)
        proc.setWorkingDirectory(str(ROOT_DIR))
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)

        qenv = QProcessEnvironment.systemEnvironment()
        for k, v in env_dict.items():
            qenv.insert(k, v)
        for key_name in (
            "CAPSOLVER_API_KEY",
            "TWOCAPTCHA_API_KEY",
            "ANTICAPTCHA_API_KEY",
            "WEBSHARE_PASSWORD",
            "PROXY_FILE",
            "VISION_MODEL_PATH",
            "VISION_DETECTION_MODEL_PATH",
            "VISION_CONF_THRESHOLD",
            "VISION_MAX_ROUNDS",
            "VISION_INVISIBLE",
        ):
            if key_name not in env_dict:
                qenv.remove(key_name)
        proc.setProcessEnvironment(qenv)

        proc.readyReadStandardOutput.connect(self._on_proc_output)
        proc.finished.connect(self._on_proc_finished)
        proc.errorOccurred.connect(self._on_proc_error)

        self._proc = proc
        proc.start(cmd[0], cmd[1:])

    def _on_proc_output(self) -> None:
        if self._proc is None:
            return
        raw = bytes(self._proc.readAllStandardOutput())
        if not raw:
            return
        text = raw.decode("utf-8", errors="replace")
        self._append_log(text)
        if self._log_fh is not None:
            try:
                self._log_fh.write(text)
                self._log_fh.flush()
            except Exception:
                pass

    def _on_proc_error(self, err: QProcess.ProcessError) -> None:
        if err == QProcess.ProcessError.FailedToStart:
            self._append_log("[GUI ERROR] 無法啟動子進程，請確認 Python 路徑。\n")
            self._on_proc_finished(-1, QProcess.ExitStatus.CrashExit)

    def _on_proc_finished(self, exit_code: int, _status: QProcess.ExitStatus) -> None:
        self._on_proc_output()
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None

        label = self._current_task_label or "任務"
        kind = self._current_task_kind
        self._append_log(f"[GUI] 「{label}」已結束（exit code={exit_code}）\n")
        self._proc = None
        self._set_running_state(False, f"就緒 (code {exit_code})")

        if kind == "purity":
            self._load_last_purity_report(only_mode=self._purity_target_mode)
            self.switch_page(1)
            if self._purity_target_mode in ("custom", "exported"):
                self.switch_pool_subview(0)
            self.show_toast("✓ 純淨度體檢完成", "ok" if exit_code == 0 else "warn")
        elif kind == "farm":
            self.refresh_accounts_table()
            self.load_proxies_into_editor()
            self.show_toast("✓ 任務執行結束", "ok" if exit_code == 0 else "warn")
        elif kind == "chromium":
            self._check_chromium_async()
            self.show_toast("✓ Chromium 安裝任務結束", "ok" if exit_code == 0 else "warn")
        self._refresh_kpis()

    def start_farm(self) -> None:
        count = int(self.spin_count.value())
        start_raw = self.edit_start_at.text().strip()
        start_at: int | None = None
        if start_raw:
            try:
                start_at = int(start_raw)
            except ValueError:
                QMessageBox.critical(self, "參數錯誤", "「起始編號」必須是正整數或留空。")
                return

        is_direct = self._proxy_pool_mode == "direct"
        proxy_path = self.save_proxies_from_editor(quiet=True) if not is_direct else self._custom_proxy_path
        mail_provider = self.combo_mail.currentText().strip() or "mailtm"
        auto_feedback = self.chk_auto_feedback.isChecked()

        try:
            cmd = build_farm_command(
                python_exe=sys.executable,
                count=count,
                out_path=self.edit_out.text().strip(),
                start_at=start_at,
                mail_provider=mail_provider,
                auto_feedback=auto_feedback,
                direct=is_direct,
            )
        except ValueError as e:
            QMessageBox.critical(self, "參數錯誤", str(e))
            return

        env = build_run_env(
            headless=not self.chk_show_browser.isChecked(),
            manual=self.chk_manual.isChecked(),
            mail_provider=mail_provider,
            auto_feedback=auto_feedback,
            direct=is_direct,
            proxy_file=str(proxy_path),
            password=self.edit_password.text(),
            captcha_backend=self.current_backend(),
            vision_model_path=self.edit_vision_model.text(),
            vision_detection_model_path=self.edit_vision_det_model.text(),
            vision_conf_threshold=f"{self.spin_vision_conf.value():.2f}",
            vision_max_rounds=self.spin_vision_rounds.value(),
            vision_invisible=self.chk_vision_invisible.isChecked(),
            capsolver_key=self.edit_capsolver.text(),
            twocaptcha_key=self.edit_twocaptcha.text(),
            anticaptcha_key=self.edit_anticaptcha.text(),
        )
        mode_desc = (
            "本地直連 (系統/VPN)"
            if is_direct
            else f"{'反哺池' if self._proxy_pool_mode == 'exported' else '自訂池'} ({proxy_path})"
        )
        self._flush_auto_save()
        self._append_log(f"[GUI] 本次連線模式：{mode_desc}\n")
        self.switch_page(0)
        self.show_toast("▶ 已啟動背景任務", "info", 1800)
        self._spawn_command(cmd, env, "執行中", "farm")

    def _quick_purity_from_home(self) -> None:
        self.switch_page(1)
        self.run_proxy_test()

    def run_proxy_test(self) -> None:
        target_mode = self._proxy_pool_mode
        self._purity_target_mode = target_mode
        report_out = purity_report_path_for(target_mode)

        cmd = [sys.executable, "-u", str(ROOT_DIR / "test_proxies.py")]
        if target_mode == "direct":
            cmd.append("--direct")
        else:
            proxy_path = self.save_proxies_from_editor(quiet=True)
            cmd.append(str(proxy_path))
        if self.chk_force_refresh.isChecked():
            cmd.append("--force-refresh")
        cmd.extend(["--json-out", str(report_out)])

        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        abuse_keys = tp.parse_abuseipdb_keys(self.txt_abuse_keys.toPlainText())
        if abuse_keys:
            env["ABUSEIPDB_API_KEYS"] = ",".join(abuse_keys)
        self._flush_auto_save()
        self.show_toast("⚡ 已開始純淨度體檢…", "info", 1800)
        self._spawn_command(cmd, env, "純淨度體檢中", "purity")

    def install_chromium(self) -> None:
        cmd = [sys.executable, "-m", "playwright", "install", "chromium"]
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        self.switch_page(0)
        self._spawn_command(cmd, env, "安裝 Chromium 中", "chromium")

    def stop_process(self) -> None:
        if self._proc is None or self._proc.state() == QProcess.ProcessState.NotRunning:
            return
        self._append_log("[GUI] 正在終止背景任務...\n")
        self.show_toast("■ 正在停止背景任務…", "warn", 1800)
        self._proc.terminate()
        QTimer.singleShot(2500, self._force_kill_if_running)

    def _force_kill_if_running(self) -> None:
        if self._proc is not None and self._proc.state() != QProcess.ProcessState.NotRunning:
            self._proc.kill()

    def send_stdin(self) -> None:
        text = self.edit_stdin.text()
        if self._proc is None or self._proc.state() == QProcess.ProcessState.NotRunning:
            self._append_log("[GUI] 目前沒有執行中的任務可接收輸入。\n")
            return
        self._proc.write((text + "\n").encode("utf-8"))
        self._append_log(f"[stdin>] {text}\n")
        self.edit_stdin.clear()

    # ------------------------------------------------------------------------
    # Log & Accounts Table
    # ------------------------------------------------------------------------
    def _append_log(self, text: str) -> None:
        cursor = self.txt_log.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(text)
        if self.chk_autoscroll.isChecked():
            self.txt_log.setTextCursor(cursor)
            self.txt_log.ensureCursorVisible()

    def clear_log(self) -> None:
        self.txt_log.clear()

    def _copy_all_log(self) -> None:
        QApplication.clipboard().setText(self.txt_log.toPlainText())
        self.show_toast("✓ 已複製全部日誌", "ok")

    def refresh_accounts_table(self) -> None:
        path = Path(self.edit_out.text().strip() or DEFAULT_OUT_PATH)
        try:
            rows = load_accounts_for_table(path)
        except Exception as e:
            self._append_log(f"[GUI] 讀取 {path} 失敗：{e}\n")
            rows = []
        self._accounts_cache = rows
        self._render_accounts_table()
        self._refresh_kpis()

    def _filtered_accounts(self) -> list[dict[str, Any]]:
        query = self.edit_acc_search.text().strip().lower()
        mode_idx = self.combo_acc_filter.currentIndex()
        out: list[dict[str, Any]] = []
        for row in self._accounts_cache:
            status = str(row.get("status") or "").lower()
            if mode_idx == 1 and status != "ok":
                continue
            if mode_idx == 2 and status != "failed":
                continue
            if query:
                blob = " ".join(
                    [
                        str(row.get("email") or ""),
                        str(row.get("api_key") or ""),
                        str(row.get("proxy") or ""),
                        str(row.get("error") or ""),
                    ]
                ).lower()
                if query not in blob:
                    continue
            out.append(row)
        return out

    def _render_accounts_table(self) -> None:
        rows = self._filtered_accounts()
        self._displayed_accounts = rows
        self.table.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            fetched = row.get("proxies") or []
            p_count = len(fetched) if isinstance(fetched, list) else 0
            verified = bool(row.get("verified", False))
            status = str(row.get("status", ""))

            cells = [
                str(row.get("n", "")),
                str(row.get("email", "")),
                str(row.get("password", "")),
                str(row.get("api_key") or ""),
                f"{p_count} 條" if p_count else "0",
                "Yes" if verified else "No",
                status,
                str(row.get("proxy") or "direct"),
                str(row.get("error") or ""),
            ]
            for c_idx, val in enumerate(cells):
                item = QTableWidgetItem(val)
                if c_idx == 4 and p_count > 0:
                    item.setForeground(QColor("#38bdf8"))
                elif c_idx == 5:
                    item.setForeground(QColor("#34d399" if verified else "#94a3b8"))
                elif c_idx == 6:
                    if status == "ok":
                        item.setForeground(QColor("#34d399"))
                    elif status == "failed":
                        item.setForeground(QColor("#f87171"))
                self.table.setItem(r_idx, c_idx, item)

    def _get_selected_record(self) -> dict[str, Any] | None:
        row_idx = self.table.currentRow()
        displayed = getattr(self, "_displayed_accounts", self._accounts_cache)
        if row_idx < 0 or row_idx >= len(displayed):
            QMessageBox.information(self, "提示", "請先在表格中點選一列帳號。")
            return None
        return displayed[row_idx]

    def _copy_selected_field(self, field_name: str) -> None:
        rec = self._get_selected_record()
        if rec is None:
            return
        val = str(rec.get(field_name) or "")
        if not val:
            QMessageBox.information(self, "提示", f"該筆紀錄沒有 {field_name} 值。")
            return
        QApplication.clipboard().setText(val)
        self._append_log(f"[GUI] 已複製 {field_name}\n")
        self.show_toast(f"✓ 已複製 {field_name}", "ok")

    def _copy_selected_proxies(self) -> None:
        rec = self._get_selected_record()
        if rec is None:
            return
        proxies = rec.get("proxies") or []
        if not proxies:
            QMessageBox.information(self, "提示", "該筆紀錄沒有抓到的 Proxy 清單。")
            return
        QApplication.clipboard().setText("\n".join(str(p) for p in proxies))
        self._append_log(f"[GUI] 已複製 {len(proxies)} 條 Proxy\n")
        self.show_toast(f"✓ 已複製 {len(proxies)} 條 Proxy", "ok")

    def _feedback_selected_proxies(self) -> None:
        rec = self._get_selected_record()
        if rec is None:
            return
        proxies = rec.get("proxies") or []
        if not proxies:
            QMessageBox.information(self, "提示", "該筆紀錄沒有抓到的 Proxy 清單。")
            return
        added = wf.merge_proxies_into_file([str(p) for p in proxies], self._custom_proxy_path, dedupe_by_ip=True)
        self._append_log(
            f"[GUI] 已將第 #{rec.get('n')} 筆的 {added} 個新獨立 IP 反哺至 {self._custom_proxy_path.name}\n"
        )
        if self._proxy_pool_mode == "custom":
            self.load_proxies_into_editor()
        self._refresh_kpis()
        self.show_toast(
            f"✓ 已按 IP 去重反哺 {added} 個新 IP" if added else "✓ 此筆代理的 IP 已全數在自訂池中",
            "ok" if added else "info",
        )
        QMessageBox.information(self, "反哺完成（已按 IP 去重）", f"已將 {added} 個新獨立 IP 加入自訂池。")

    def _copy_selected_json(self) -> None:
        rec = self._get_selected_record()
        if rec is None:
            return
        QApplication.clipboard().setText(json.dumps(rec, indent=2, ensure_ascii=False))
        self._append_log("[GUI] 已複製選取列 JSON\n")
        self.show_toast("✓ 已複製選取列 JSON", "ok")

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._proc is not None and self._proc.state() != QProcess.ProcessState.NotRunning:
            ans = QMessageBox.question(
                self,
                "確認關閉",
                "背景任務仍在執行中，確定要停止並關閉視窗嗎？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._proc.kill()
            self._proc.waitForFinished(1500)
        self._flush_auto_save()
        event.accept()


def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(MODERN_QSS)
    win = WSFarmWindow()
    win.show()
    raise SystemExit(app.exec())


if __name__ == "__main__":
    main()
