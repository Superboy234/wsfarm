from __future__ import annotations

import json
import os
import string
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import test_proxies
import webshare_farm as wf


class TestEnvAndConfig(unittest.TestCase):
    def test_env_bool_case_insensitive(self) -> None:
        with mock.patch.dict(os.environ, {"HEADLESS": "FALSE"}, clear=False):
            self.assertFalse(wf.env_bool("HEADLESS", default=True))
        with mock.patch.dict(os.environ, {"HEADLESS": "Yes"}, clear=False):
            self.assertTrue(wf.env_bool("HEADLESS", default=False))
        with mock.patch.dict(os.environ, {"HEADLESS": "  "}, clear=False):
            self.assertTrue(wf.env_bool("HEADLESS", default=True))
        with mock.patch.dict(os.environ, {"HEADLESS": "invalid"}, clear=False):
            self.assertFalse(wf.env_bool("HEADLESS", default=False))

    def test_load_dotenv_does_not_override_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "# comment\n"
                "export FOO_TEST='bar'\n"
                'EXISTING_TEST="from_file"\n'
                "QUOTED_TEST=\"hello world\"\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"EXISTING_TEST": "from_shell"}, clear=False):
                os.environ.pop("FOO_TEST", None)
                os.environ.pop("QUOTED_TEST", None)
                wf.load_dotenv(env_file)
                self.assertEqual(os.environ.get("FOO_TEST"), "bar")
                self.assertEqual(os.environ.get("EXISTING_TEST"), "from_shell")
                self.assertEqual(os.environ.get("QUOTED_TEST"), "hello world")

    def test_rand_password_guarantees_all_classes(self) -> None:
        for _ in range(50):
            pw = wf.rand_password(14)
            self.assertEqual(len(pw), 14)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(c in "!@#$%" for c in pw))
        with self.assertRaises(ValueError):
            wf.rand_password(3)


class TestProxyParsing(unittest.TestCase):
    def test_parse_proxy_variants(self) -> None:
        self.assertEqual(
            wf.parse_proxy("1.2.3.4:8000"),
            {"server": "http://1.2.3.4:8000"},
        )
        self.assertEqual(
            wf.parse_proxy("http://user:pass@1.2.3.4:8000"),
            {"server": "http://1.2.3.4:8000", "username": "user", "password": "pass"},
        )
        self.assertEqual(
            wf.parse_proxy("socks5://my%40user:p%3Ass@9.10.11.12:1080"),
            {"server": "socks5://9.10.11.12:1080", "username": "my@user", "password": "p:ss"},
        )
        self.assertEqual(
            wf.parse_proxy("http://[::1]:8080"),
            {"server": "http://[::1]:8080"},
        )
        with self.assertRaises(ValueError):
            wf.parse_proxy("   ")
        with self.assertRaises(ValueError):
            wf.parse_proxy("http://1.2.3.4:notaport")

    def test_load_proxies_utf8_and_skips_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "proxies.txt"
            p.write_text(
                "# 中文註解行\n"
                "\n"
                "http://u1:p1@10.0.0.1:8080\n"
                "not a valid :// url\n"
                "10.0.0.2:3128\n",
                encoding="utf-8",
            )
            proxies = wf.load_proxies(str(p))
            self.assertEqual(
                proxies,
                [
                    {"server": "http://10.0.0.1:8080", "username": "u1", "password": "p1"},
                    {"server": "http://10.0.0.2:3128"},
                ],
            )


class TestPersistence(unittest.TestCase):
    def test_resumable_save_and_load_preserves_existing_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sub" / "accounts.json"
            first = [wf.Account(n=1, email="a@znvx.me", password="P1!", status="ok", verified=True)]
            wf._save(str(out), first)

            loaded = wf._load_existing_accounts(str(out))
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].email, "a@znvx.me")

            loaded.append(wf.Account(n=2, email="b@znvx.me", password="P2!", status="failed", error="boom"))
            wf._save(str(out), loaded)

            final_data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual([item["n"] for item in final_data], [1, 2])
            # ensure no stray temp files left behind
            leftovers = [f.name for f in out.parent.iterdir() if f.suffix == ".tmp"]
            self.assertEqual(leftovers, [])

    def test_load_existing_ignores_legacy_extra_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "legacy.json"
            out.write_text(
                json.dumps(
                    [
                        {
                            "n": 1,
                            "email": "old@znvx.me",
                            "password": "Pass1!",
                            "api_key": None,
                            "label": None,
                            "verified": False,
                            "status": "ok",
                            "error": None,
                            "proxy": None,
                            "extra": {"legacy": True},
                        }
                    ]
                ),
                encoding="utf-8",
            )
            loaded = wf._load_existing_accounts(str(out))
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].n, 1)

    def test_load_existing_rejects_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bad.json"
            out.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                wf._load_existing_accounts(str(out))


class TestProxyChecker(unittest.TestCase):
    def test_iter_proxy_lines_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "proxies.txt"
            p.write_text("# 測試\n1.2.3.4:8080\nsocks5://u:p@5.6.7.8:1080\n", encoding="utf-8")
            items = list(test_proxies.iter_proxy_lines(p))
            self.assertEqual(
                items,
                [
                    ("1.2.3.4:8080", "http://1.2.3.4:8080"),
                    ("socks5://u:p@5.6.7.8:1080", "socks5://u:p@5.6.7.8:1080"),
                ],
            )

    def test_check_proxy_handles_missing_pysocks(self) -> None:
        with mock.patch.object(
            test_proxies.requests,
            "get",
            side_effect=requests.exceptions.InvalidSchema("Missing dependencies for SOCKS support."),
        ):
            with self.assertRaisesRegex(RuntimeError, "PySocks"):
                test_proxies.check_proxy("socks5://127.0.0.1:1080")

    def test_check_proxy_raises_on_http_error(self) -> None:
        fake_resp = mock.Mock()
        fake_resp.raise_for_status.side_effect = requests.HTTPError("502 Bad Gateway")
        with mock.patch.object(test_proxies.requests, "get", return_value=fake_resp):
            with self.assertRaises(requests.HTTPError):
                test_proxies.check_proxy("http://127.0.0.1:8080")


if __name__ == "__main__":
    unittest.main()
