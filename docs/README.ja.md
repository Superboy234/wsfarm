<div align="center">

<img src="../docs/assets/logo.png" alt="WSFarm logo" width="160" />

# WSFarm

**Webshare アカウントをエンドツーエンドで自動化 — 新規メール、登録、reCAPTCHA 解決、アクティベーション、API キー生成。**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Playwright](https://img.shields.io/badge/Playwright-1.44%2B-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![ライセンス](https://img.shields.io/badge/ライセンス-MIT-blue.svg)](../LICENSE)
[![ステータス](https://img.shields.io/badge/ステータス-安定-brightgreen.svg)](#)

[English](../README.md) · [Bahasa Indonesia](README.id.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Deutsch](README.de.md)

</div>

---

## 概要

WSFarm は実際のブラウザを操作して Webshare アカウントを最初から最後まで作成
します。各アカウントごとに使い捨て受信トレイを生成し、ランダムなパスワードで
登録し、reCAPTCHA を検出して解決し、アクティベーションリンクをたどり、ランダム
なラベルで API キーを作成し、すべてを JSON に書き出します。

**Playwright** とモジュール式の **captcha** レイヤーで構築されており、
CapSolver、2Captcha、AntiCaptcha、無料のローカル Whisper 音声ソルバー、手動
フォールバックをサポートします。

## 機能

- **アカウントごとに新規メール** — Zenvex 使い捨て受信トレイ、プレフィックス自動ランダム化
- **ランダムな資格情報** — パスワードと API キーラベルを実行ごとに生成
- **captcha の自動検出 + 解決** — reCAPTCHA v2、交換可能なソルバーバックエンド
- **トークン注入** — `g-recaptcha-response` に書き込み、サイトのコールバックを発火
- **アクティベーション** — 受信トレイからアクティベーションリンクを自動取得
- **API キー抽出** — クリップボード経由で完全なキーを作成・取得
- **プロキシローテーション** — 1 行に 1 プロキシ、アカウントごとに切替
- **再開可能な出力** — 各アカウント後に `accounts.json` を書き出し

## captcha モジュール

WSFarm には、ウィジェットを検出して解決済みトークンを注入する自己完結型の
`captcha.py` が含まれます。ライブ検出の出力:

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

| バックエンド | 環境変数 | コスト |
|---|---|---|
| CapSolver | `CAPSOLVER_API_KEY` | 約 $1–3 / 1000 |
| 2Captcha | `TWOCAPTCHA_API_KEY` | 約 $1–3 / 1000 |
| AntiCaptcha | `ANTICAPTCHA_API_KEY` | 約 $1–3 / 1000 |
| ローカル Whisper 音声 | `CAPTCHA_AUDIO=1` | 無料 |
| 手動 | `CAPTCHA_MANUAL=1` | 無料 |

> **注:** Webshare は *invisible* reCAPTCHA (0×0 ウィジェット、チェックボックスなし)
> を使用します。無料の Whisper 音声ソルバーはチェックボックス版でのみ動作します。
> Webshare にはトークンサービスか手動モードを使用してください。

## 必要要件

- Python 3.10+
- Playwright (`install.sh` がインストール)
- captcha ソルバーのキー (または `CAPTCHA_MANUAL=1`)
- オプション: 無料音声ソルバー用の `faster-whisper`

## インストール

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

または手動で:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install --with-deps chromium
```

## 使い方

```bash
# まずプロキシを確認
python test_proxies.py proxies.txt

# サービスで captcha を解決
export CAPSOLVER_API_KEY="CAP-xxxxxxxx"

# 5 アカウント作成
python webshare_farm.py --count 5 --out accounts.json
```

手動 / 無料モード:

```bash
CAPTCHA_MANUAL=1 python webshare_farm.py --count 5 --out accounts.json
```

### CLI オプション

| フラグ | 既定値 | 説明 |
|---|---|---|
| `--count` | `5` | 作成するアカウント数 |
| `--out` | `accounts.json` | 出力 JSON ファイル |
| `--start-at` | `1` | 採番の開始インデックス |

### 環境変数

| 変数 | 既定値 | 説明 |
|---|---|---|
| `CAPSOLVER_API_KEY` | – | CapSolver キー (推奨) |
| `TWOCAPTCHA_API_KEY` | – | 2Captcha キー |
| `ANTICAPTCHA_API_KEY` | – | AntiCaptcha キー |
| `CAPTCHA_AUDIO` | – | `1` で無料 Whisper 音声ソルバー |
| `CAPTCHA_MANUAL` | – | `1` で手動解決 |
| `WEBSHARE_PASSWORD` | ランダム | 全アカウント共通の固定パスワード |
| `PROXY_FILE` | `proxies.txt` | IP ローテーション用プロキシ一覧 |
| `HEADLESS` | `1` | `0` でブラウザを表示 |

## 出力形式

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

## プロジェクト構成

```
wsfarm/
├── webshare_farm.py      # オーケストレーター
├── captcha.py            # 検出 + 解決 + 注入
├── audio_solver.py       # 無料ローカル Whisper ソルバー
├── test_proxies.py       # プロキシチェッカー
├── install.sh            # ワンショットセットアップ
├── requirements.txt
├── proxies.example.txt
└── docs/                 # 翻訳 README + アセット
```

## トラブルシューティング

- **プロキシが失敗** — `python test_proxies.py proxies.txt` を実行し、`FAIL` を交換。
- **captcha が解けない** — ソルバーキーの残高を確認、または `CAPTCHA_MANUAL=1`。
- **登録がブロック** — Webshare は IP ごとにリスク評価。プロキシをローテーション (1–2 アカウント/IP)。

## コントリビューション

Issue とプルリクエストを歓迎します。変更は焦点を絞り、PR 前にライブフローで
テストしてください。

## ライセンス

MIT ライセンスの下で公開。 [LICENSE](../LICENSE) を参照。

<div align="center"><sub>Playwright で構築。責任を持って、対象サイトの規約に従って使用してください。</sub></div>
