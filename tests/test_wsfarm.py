from __future__ import annotations

import importlib.util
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
import wsfarm_gui as gui

_HAS_VISION_SOLVER = importlib.util.find_spec("vision_solver") is not None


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
        self.assertEqual(
            wf.parse_proxy("1.2.3.4:6014:alice:p@ss:123"),
            {"server": "http://1.2.3.4:6014", "username": "alice", "password": "p@ss:123"},
        )
        self.assertEqual(
            wf.parse_proxy("https://1.2.3.4:6014:alice:secret"),
            {"server": "https://1.2.3.4:6014", "username": "alice", "password": "secret"},
        )
        self.assertEqual(
            wf.parse_proxy("user1:pass1:nl.socks.example.net:1080"),
            {"server": "socks5://nl.socks.example.net:1080", "username": "user1", "password": "pass1"},
        )
        self.assertEqual(
            wf.parse_proxy("user2:pass2:proxy.example.net:8080"),
            {"server": "http://proxy.example.net:8080", "username": "user2", "password": "pass2"},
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
            p.write_text("# 測試\n1.2.3.4:8080\nsocks5://u:p@5.6.7.8:1080\n9.9.9.9:6014:bob:sec\n", encoding="utf-8")
            items = list(test_proxies.iter_proxy_lines(p))
            self.assertEqual(
                items,
                [
                    ("1.2.3.4:8080", "http://1.2.3.4:8080"),
                    ("socks5://u:p@5.6.7.8:1080", "socks5://u:p@5.6.7.8:1080"),
                    ("9.9.9.9:6014:bob:sec", "http://bob:sec@9.9.9.9:6014"),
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


class TestGuiHelpersAndInit(unittest.TestCase):
    def test_env_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ".env"
            gui.write_env_file(
                {
                    "HEADLESS": "0",
                    "CAPTCHA_MANUAL": "1",
                    "PROXY_FILE": "my proxies/list.txt",
                    "EMPTY_VAL": "   ",
                },
                p,
            )
            loaded = gui.read_env_file(p)
            self.assertEqual(loaded["HEADLESS"], "0")
            self.assertEqual(loaded["CAPTCHA_MANUAL"], "1")
            self.assertEqual(loaded["PROXY_FILE"], "my proxies/list.txt")
            self.assertNotIn("EMPTY_VAL", loaded)

    def test_build_farm_command_and_env(self) -> None:
        cmd = gui.build_farm_command(
            python_exe="python",
            count=3,
            out_path="out.json",
            start_at=10,
            auto_feedback=True,
        )
        self.assertIn("--count", cmd)
        self.assertIn("3", cmd)
        self.assertIn("--start-at", cmd)
        self.assertIn("10", cmd)
        self.assertIn("--auto-feedback", cmd)
        with self.assertRaises(ValueError):
            gui.build_farm_command(python_exe="python", count=0, out_path="out.json")

        cmd_direct = gui.build_farm_command(
            python_exe="python",
            count=2,
            out_path="out.json",
            direct=True,
        )
        self.assertIn("--direct", cmd_direct)

        env_direct = gui.build_run_env(
            base_env={"PROXY_FILE": "proxies.txt"},
            direct=True,
            proxy_file="proxies.txt",
        )
        self.assertEqual(env_direct["USE_PROXY"], "0")
        self.assertNotIn("PROXY_FILE", env_direct)

        env_manual = gui.build_run_env(
            base_env={"CAPSOLVER_API_KEY": "old"},
            headless=False,
            manual=True,
            auto_feedback=True,
            proxy_file="proxies.txt",
            capsolver_key="should_be_cleared",
        )
        self.assertEqual(env_manual["HEADLESS"], "0")
        self.assertEqual(env_manual["CAPTCHA_MANUAL"], "1")
        self.assertEqual(env_manual["AUTO_FEEDBACK_PROXIES"], "1")
        self.assertEqual(env_manual["PROXY_FILE"], "proxies.txt")
        self.assertNotIn("CAPSOLVER_API_KEY", env_manual)

        env_api = gui.build_run_env(
            base_env={},
            headless=True,
            manual=False,
            capsolver_key="CAP-123",
        )
        self.assertEqual(env_api["HEADLESS"], "1")
        self.assertEqual(env_api["CAPTCHA_MANUAL"], "0")
        self.assertEqual(env_api["CAPSOLVER_API_KEY"], "CAP-123")

    def test_load_accounts_for_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "accounts.json"
            p.write_text(json.dumps([{"n": 1, "email": "x@znvx.me", "status": "ok"}]), encoding="utf-8")
            rows = gui.load_accounts_for_table(p)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["email"], "x@znvx.me")

    def test_feedback_merge_deduplicates_and_preserves_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            custom = Path(tmp) / "proxies.txt"
            exported = Path(tmp) / "exported_proxies.txt"
            custom.write_text("# custom list\n1.2.3.4:6014:u1:p1\n", encoding="utf-8")
            exported.write_text(
                "http://u1:p1@1.2.3.4:6014\n"
                "1.2.3.4:6014:other_user:other_pass\n"
                "5.6.7.8:7000:u2:p2\n"
                "5.6.7.8:7000:u3:p3\n",
                encoding="utf-8",
            )
            self.assertEqual(gui.count_proxy_stats(exported.read_text(encoding="utf-8")), (4, 2))
            added = gui.feedback_proxies_to_custom(exported, custom)
            self.assertEqual(added, 1)
            lines = custom.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines, ["# custom list", "1.2.3.4:6014:u1:p1", "5.6.7.8:7000:u2:p2"])

            deduped, removed = wf.dedupe_proxy_text_by_ip(
                "# header\n1.2.3.4:6014:a:b\n1.2.3.4:6014:c:d\n9.9.9.9:80:e:f\n"
            )
            self.assertEqual(removed, 1)
            self.assertEqual(deduped.splitlines(), ["# header", "1.2.3.4:6014:a:b", "9.9.9.9:80:e:f"])

    def test_filter_proxy_text_by_report(self) -> None:
        raw = "# keep comment\n1.1.1.1:80:u:p\n2.2.2.2:80:u:p\n3.3.3.3:80:u:p\n"
        report = [
            {"raw_line": "1.1.1.1:80:u:p", "reachable": True, "risk": 10, "grade": "Clean"},
            {"raw_line": "2.2.2.2:80:u:p", "reachable": False, "risk": None, "grade": "Dead"},
            {"raw_line": "3.3.3.3:80:u:p", "reachable": True, "risk": 66, "grade": "High Risk"},
        ]
        after_dead, rem_dead = gui.filter_proxy_text_by_report(raw, report, drop_dead=True)
        self.assertEqual(rem_dead, 1)
        self.assertNotIn("2.2.2.2", after_dead)
        self.assertIn("3.3.3.3", after_dead)

        after_high, rem_high = gui.filter_proxy_text_by_report(raw, report, max_risk=65)
        self.assertEqual(rem_high, 2)
        self.assertEqual(after_high.splitlines(), ["# keep comment", "1.1.1.1:80:u:p"])

    def test_purity_cache_avoids_duplicate_api_calls(self) -> None:
        class FakeResp:
            def __init__(self, payload):
                self._payload = payload

            def raise_for_status(self) -> None:
                return None

            def json(self):
                return self._payload

        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "ip_purity_cache.json"
            cache = test_proxies.IpPurityCache(path=cache_file, ttl_seconds=3600)

            sess = mock.Mock()
            sess.post.return_value = FakeResp(
                [
                    {
                        "query": "1.2.3.4",
                        "status": "success",
                        "countryCode": "US",
                        "org": "CleanISP",
                        "hosting": False,
                        "proxy": False,
                        "mobile": False,
                    }
                ]
            )
            sess.get.return_value = FakeResp(
                {"status": "ok", "1.2.3.4": {"proxy": "no", "type": "Residential", "risk": 0}}
            )

            res1 = test_proxies.query_ip_purity(
                ["1.2.3.4", "1.2.3.4"], cache=cache, session=sess, abuseipdb_keys=[]
            )
            self.assertEqual(res1["1.2.3.4"]["grade"], "Clean")
            self.assertFalse(res1["1.2.3.4"]["cached"])
            self.assertEqual(sess.post.call_count, 1)
            self.assertEqual(sess.get.call_count, 1)

            cache2 = test_proxies.IpPurityCache(path=cache_file, ttl_seconds=3600)
            sess2 = mock.Mock()
            res2 = test_proxies.query_ip_purity(
                ["1.2.3.4"], cache=cache2, session=sess2, abuseipdb_keys=[]
            )
            self.assertTrue(res2["1.2.3.4"]["cached"])
            self.assertEqual(res2["1.2.3.4"]["grade"], "Clean")
            sess2.post.assert_not_called()
            sess2.get.assert_not_called()

    def test_abuseipdb_keyring_rotates_and_failovers_on_429(self) -> None:
        class FakeResp:
            def __init__(self, status_code: int, payload: dict):
                self.status_code = status_code
                self._payload = payload

            def raise_for_status(self) -> None:
                if self.status_code >= 400:
                    raise requests.HTTPError(f"HTTP {self.status_code}")

            def json(self) -> dict:
                return self._payload

        parsed = test_proxies.parse_abuseipdb_keys("k1_0000000000000000\nk2_0000000000000000, k1_0000000000000000")
        self.assertEqual(parsed, ["k1_0000000000000000", "k2_0000000000000000"])

        ring = test_proxies.AbuseIPDBKeyRing(parsed)
        sess = mock.Mock()
        sess.get.side_effect = [
            FakeResp(429, {"errors": [{"detail": "rate limit"}]}),
            FakeResp(200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0, "isTor": False}}),
        ]
        data = test_proxies._query_abuseipdb_one("5.6.7.8", ring, session=sess)
        self.assertIsNotNone(data)
        self.assertEqual(data["abuseConfidenceScore"], 0)
        self.assertEqual(ring.available_count(), 1)
        self.assertEqual(
            test_proxies.compute_purity_grade(66, True, True, "yes", abuse_score=0, abuse_reports=0),
            "Low Risk",
        )
        self.assertEqual(
            test_proxies.compute_purity_grade(66, True, True, "yes", abuse_score=80, abuse_reports=12),
            "High Risk",
        )

    def test_gui_widget_construction_smoke(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            with mock.patch.object(gui, "DEFAULT_ENV_PATH", env_path):
                with mock.patch.object(
                    gui, "check_chromium_installed", return_value=(True, "mock-chrome")
                ):
                    win = gui.WSFarmWindow()
                    try:
                        app.processEvents()
                        self.assertTrue(win.chk_manual.isChecked())
                        self.assertTrue(win.chk_show_browser.isChecked())
                        self.assertEqual(win.combo_mail.currentText(), "mailtm")
                        self.assertIn("手動視窗模式", win.lbl_mode_hint.text())

                        for idx in range(4):
                            win.switch_page(idx)
                            self.assertEqual(win.stack.currentIndex(), idx)

                        win.switch_proxy_pool("direct", save_current=False)
                        self.assertEqual(win._proxy_pool_mode, "direct")
                        self.assertEqual(win.proxy_body_stack.currentIndex(), 0)
                        self.assertTrue(win.lbl_direct_banner.isVisibleTo(win.stack.widget(1)))

                        # Separate per-mode purity reports must stay isolated across switches
                        win._purity_reports["exported"] = [
                            {"raw_line": "1.2.3.4:80:u:p", "reachable": True, "exit_ip": "1.2.3.4", "grade": "Clean", "risk": 0}
                        ]
                        win._purity_reports["custom"] = []

                        win.switch_proxy_pool("exported", save_current=False)
                        self.assertEqual(win.proxy_body_stack.currentIndex(), 1)
                        self.assertEqual(win.active_proxy_path().name, "exported_proxies.txt")
                        self.assertEqual(win.report_inner_stack.currentIndex(), 1)
                        self.assertEqual(win.purity_table.rowCount(), 1)

                        win.switch_proxy_pool("custom", save_current=False)
                        self.assertEqual(win.active_proxy_path().name, "proxies.txt")
                        self.assertEqual(win.report_inner_stack.currentIndex(), 0)
                        self.assertEqual(win.purity_table.rowCount(), 0)

                        win.switch_pool_subview(1)
                        self.assertEqual(win.pool_sub_stack.currentIndex(), 1)
                    finally:
                        win.close()

    def test_gui_remembers_last_settings_across_restarts(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            custom_out = Path(tmp) / "custom_accounts.json"
            with mock.patch.object(gui, "DEFAULT_ENV_PATH", env_path):
                with mock.patch.object(gui, "check_chromium_installed", return_value=(True, "mock")):
                    win1 = gui.WSFarmWindow()
                    try:
                        win1.switch_proxy_pool("direct", save_current=False)
                        win1.spin_count.setValue(7)
                        win1.combo_mail.setCurrentText("manual")
                        win1.chk_auto_feedback.setChecked(False)
                        win1.chk_autoscroll.setChecked(False)
                        win1.chk_manual.setChecked(True)
                        win1.edit_out.setText(str(custom_out))
                        win1.resize(1360, 860)
                        app.processEvents()
                    finally:
                        win1.close()

                    self.assertTrue(env_path.is_file())

                    win2 = gui.WSFarmWindow()
                    try:
                        app.processEvents()
                        self.assertEqual(win2._proxy_pool_mode, "direct")
                        self.assertEqual(win2.spin_count.value(), 7)
                        self.assertEqual(win2.combo_mail.currentText(), "manual")
                        self.assertFalse(win2.chk_auto_feedback.isChecked())
                        self.assertFalse(win2.chk_autoscroll.isChecked())
                        self.assertTrue(win2.chk_manual.isChecked())
                        self.assertEqual(win2.edit_out.text(), str(custom_out))
                        self.assertEqual((win2.width(), win2.height()), (1360, 860))
                    finally:
                        win2.close()


class TestMailProviders(unittest.TestCase):
    def test_get_mail_provider_name(self) -> None:
        self.assertEqual(wf.get_mail_provider_name("mailtm"), "mailtm")
        self.assertEqual(wf.get_mail_provider_name("MANUAL"), "manual")
        with self.assertRaises(ValueError):
            wf.get_mail_provider_name("unknown")

    def test_extract_matching_link_html_and_text(self) -> None:
        html_body = (
            '<p>Click <a href="https://dashboard.webshare.io/activation/abc123?a=1&amp;b=2">here</a></p>'
        )
        link = wf.extract_matching_link([html_body], r"/activation/")
        self.assertEqual(link, "https://dashboard.webshare.io/activation/abc123?a=1&b=2")

        text_body = "Activate at https://dashboard.webshare.io/activation/xyz999."
        link2 = wf.extract_matching_link([text_body], r"/activation/")
        self.assertEqual(link2, "https://dashboard.webshare.io/activation/xyz999")

        sendgrid_html = (
            '<a href="https://twitter.com/webshare">Twitter</a>'
            '<a href="https://url1234.webshare.io/ls/click?upn=abc&amp;sig=9"><span>Activate Account</span></a>'
            '<a href="https://url1234.webshare.io/unsubscribe?id=1">Unsubscribe</a>'
        )
        link3 = wf.extract_matching_link([sendgrid_html], r"/(activation|verify|confirm)/|activation")
        self.assertEqual(link3, "https://url1234.webshare.io/ls/click?upn=abc&sig=9")

    def test_fetch_webshare_proxies_and_export(self) -> None:
        class FakeResp:
            def __init__(self, payload: dict):
                self._payload = payload

            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict:
                return self._payload

        sess = mock.Mock()
        sess.get.side_effect = [
            FakeResp(
                {
                    "next": "https://proxy.webshare.io/api/v2/proxy/list/?mode=direct&page=2",
                    "results": [
                        {
                            "proxy_address": "1.2.3.4",
                            "port": 6014,
                            "username": "u1",
                            "password": "p1",
                            "valid": True,
                        },
                        {
                            "proxy_address": "9.9.9.9",
                            "port": 8000,
                            "username": "bad",
                            "password": "bad",
                            "valid": False,
                        },
                    ],
                }
            ),
            FakeResp(
                {
                    "next": None,
                    "results": [
                        {
                            "proxy_address": "5.6.7.8",
                            "port": 7000,
                            "username": "u2",
                            "password": "p2",
                            "valid": True,
                        }
                    ],
                }
            ),
        ]

        proxies = wf.fetch_webshare_proxies("secret-token", session=sess)
        self.assertEqual(proxies, ["1.2.3.4:6014:u1:p1", "5.6.7.8:7000:u2:p2"])

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "accounts.json"
            acc = wf.Account(n=1, email="a@test", password="P1!", status="ok", proxies=proxies)
            wf._save(str(out_json), [acc])
            exported = out_json.with_name("exported_proxies.txt")
            self.assertTrue(exported.is_file())
            self.assertEqual(exported.read_text(encoding="utf-8").splitlines(), proxies)

    def test_mailtm_provider_mock_flow(self) -> None:
        class FakeResp:
            def __init__(self, status_code: int, payload: dict):
                self.status_code = status_code
                self._payload = payload
                self.text = json.dumps(payload)

            def raise_for_status(self) -> None:
                if self.status_code >= 400:
                    raise requests.HTTPError(f"HTTP {self.status_code}")

            def json(self) -> dict:
                return self._payload

        session = mock.Mock()
        session.get.side_effect = [
            FakeResp(200, {"hydra:member": [{"domain": "example.test", "isActive": True}]}),
            FakeResp(200, {"hydra:member": [{"id": "m1", "subject": "Activate Your Webshare Account"}]}),
            FakeResp(
                200,
                {
                    "id": "m1",
                    "html": ['<a href="https://dashboard.webshare.io/activation/tok42">Activate</a>'],
                },
            ),
        ]
        session.post.side_effect = [
            FakeResp(201, {"id": "acc1"}),
            FakeResp(200, {"token": "jwt-secret"}),
        ]

        provider = wf.MailTmProvider(session=session)
        addr = provider.new_address()
        self.assertTrue(addr.endswith("@example.test"))
        link = provider.wait_for_link(r"Activate Your Webshare", r"/activation/", timeout_s=10)
        self.assertEqual(link, "https://dashboard.webshare.io/activation/tok42")

    def test_run_one_does_not_open_target_tab_if_mail_fails(self) -> None:
        target_browser = mock.Mock()
        with mock.patch.object(wf.MailTmProvider, "new_address", side_effect=RuntimeError("mail down")):
            acc = wf.run_one(target_browser, None, n=1, proxy=None, mail_provider_name="mailtm")
        self.assertEqual(acc.status, "failed")
        self.assertIn("mail down", acc.error or "")
        target_browser.new_context.assert_not_called()

    def test_register_uses_commit_and_fills_form(self) -> None:
        page = mock.Mock()
        page.url = "https://dashboard.webshare.io/dashboard"

        email_loc = mock.Mock()
        email_loc.input_value.return_value = "u@example.test"
        pw_loc = mock.Mock()
        pw_loc.input_value.return_value = "Pass123!"
        checked = {"value": False}
        cb_loc = mock.Mock()
        cb_loc.count.return_value = 1
        cb_loc.is_checked.side_effect = lambda: checked["value"]
        cb_loc.check.side_effect = lambda **kw: checked.__setitem__("value", True)
        submit_loc = mock.Mock()
        missing_loc = mock.Mock()
        missing_loc.count.return_value = 0
        missing_loc.wait_for.side_effect = TimeoutError("not visible")

        def fake_locator(sel: str):
            wrapper = mock.Mock()
            if "email" in sel:
                wrapper.first = email_loc
            elif "password" in sel:
                wrapper.first = pw_loc
            elif sel == "input[type='checkbox']":
                wrapper.first = cb_loc
            elif "submit" in sel:
                wrapper.first = submit_loc
            else:
                wrapper.first = missing_loc
            return wrapper

        page.locator.side_effect = fake_locator
        with mock.patch.dict(os.environ, {"HEADLESS": "0", "CAPTCHA_MANUAL": "1"}, clear=False):
            with mock.patch.object(wf, "human_pause", return_value=None):
                wf.register(page, "u@example.test", "Pass123!")

        page.goto.assert_called_once_with(wf.REGISTER_URL, wait_until="commit", timeout=60_000)
        email_loc.press_sequentially.assert_called_once_with("u@example.test", delay=wf.DEFAULT_TYPE_DELAY_MS)
        pw_loc.press_sequentially.assert_called_once_with("Pass123!", delay=wf.DEFAULT_TYPE_DELAY_MS)
        self.assertTrue(checked["value"])
        submit_loc.click.assert_called_once()

    def test_type_delay_env_override_and_proxy_checker_defaults(self) -> None:
        with mock.patch.dict(os.environ, {"TYPE_DELAY_MS": "3"}, clear=False):
            self.assertEqual(wf.get_type_delay_ms(), 3)
        with mock.patch.dict(os.environ, {"TYPE_DELAY_MS": "bad"}, clear=False):
            self.assertEqual(wf.get_type_delay_ms(), wf.DEFAULT_TYPE_DELAY_MS)
        self.assertGreaterEqual(test_proxies.DEFAULT_WORKERS, 20)
        self.assertTrue(test_proxies.IPIFY_PROBE_URL.startswith("http://"))

    def test_dashboard_url_matcher_does_not_match_hostname(self) -> None:
        self.assertFalse(wf._is_dashboard_url("https://dashboard.webshare.io/register?source=login_signup_link"))
        self.assertFalse(wf._is_dashboard_url("https://dashboard.webshare.io/login"))
        self.assertTrue(wf._is_dashboard_url("https://dashboard.webshare.io/dashboard"))
        self.assertTrue(wf._is_dashboard_url("https://dashboard.webshare.io/dashboard/proxy/list"))
        self.assertTrue(wf._is_register_url("https://dashboard.webshare.io/register?source=login_signup_link"))
        self.assertTrue(wf._is_login_url("https://dashboard.webshare.io/login"))

    def test_prepare_browser_proxy_bridges_authenticated_socks5(self) -> None:
        http_proxy = {"server": "http://1.2.3.4:8080", "username": "u", "password": "p"}
        eff_http, bridge_http = wf._prepare_browser_proxy(http_proxy)
        self.assertEqual(eff_http, http_proxy)
        self.assertIsNone(bridge_http)

        anon_socks = {"server": "socks5://1.2.3.4:1080"}
        eff_anon, bridge_anon = wf._prepare_browser_proxy(anon_socks)
        self.assertEqual(eff_anon, anon_socks)
        self.assertIsNone(bridge_anon)

        auth_socks = {"server": "socks5://nl.socks.example.net:1080", "username": "u", "password": "p"}
        eff_auth, bridge_auth = wf._prepare_browser_proxy(auth_socks)
        try:
            self.assertIsNotNone(bridge_auth)
            self.assertTrue(eff_auth["server"].startswith("http://127.0.0.1:"))
            self.assertNotIn("username", eff_auth)
        finally:
            if bridge_auth is not None:
                bridge_auth.close()

    def test_accept_terms_falls_back_to_parent_click_for_mui_hidden_input(self) -> None:
        page = mock.Mock()
        checked = {"value": False}
        parent_loc = mock.Mock()
        parent_loc.click.side_effect = lambda **kw: checked.__setitem__("value", True)

        cb_loc = mock.Mock()
        cb_loc.count.return_value = 1
        cb_loc.is_checked.side_effect = lambda: checked["value"]
        cb_loc.check.side_effect = RuntimeError("hidden input")
        cb_loc.click.side_effect = RuntimeError("intercepted")
        cb_loc.locator.return_value = parent_loc

        empty_loc = mock.Mock()
        empty_loc.count.return_value = 0

        def fake_locator(sel: str):
            w = mock.Mock()
            w.first = cb_loc if sel == "input[type='checkbox']" else empty_loc
            return w

        page.locator.side_effect = fake_locator
        self.assertTrue(wf._accept_terms(page))
        self.assertTrue(checked["value"])
        parent_loc.click.assert_called_once()


class TestLocalVisionBackend(unittest.TestCase):
    """Local YOLO model backend: env wiring and GUI state."""

    def test_build_run_env_exports_local_model_settings(self) -> None:
        env = gui.build_run_env(
            base_env={"CAPSOLVER_API_KEY": "old", "VISION_MODEL_PATH": "stale.onnx"},
            headless=True,
            manual=False,
            captcha_backend="local_vision",
            vision_model_path="models/recaptcha_classification_57k.onnx",
            vision_detection_model_path="",
            vision_conf_threshold=0.65,
            vision_max_rounds=4,
            vision_invisible=True,
            capsolver_key="CAP-123",
        )
        self.assertEqual(env["CAPTCHA_MANUAL"], "0")
        self.assertEqual(env["CAPTCHA_BACKEND"], "local_vision")
        self.assertEqual(env["CAPTCHA_VISION"], "1")
        self.assertEqual(env["VISION_MODEL_PATH"], "models/recaptcha_classification_57k.onnx")
        self.assertEqual(env["VISION_CONF_THRESHOLD"], "0.65")
        self.assertEqual(env["VISION_MAX_ROUNDS"], "4")
        self.assertEqual(env["VISION_INVISIBLE"], "1")
        self.assertNotIn("CAPSOLVER_API_KEY", env)

    def test_build_run_env_api_backend_drops_vision_settings(self) -> None:
        env = gui.build_run_env(
            base_env={"VISION_MODEL_PATH": "stale.onnx", "CAPSOLVER_API_KEY": "old"},
            manual=False,
            captcha_backend="2captcha",
            twocaptcha_key="2CAP",
            capsolver_key="CAP-123",
        )
        self.assertEqual(env["CAPTCHA_BACKEND"], "2captcha")
        self.assertEqual(env["CAPTCHA_VISION"], "0")
        self.assertEqual(env["TWOCAPTCHA_API_KEY"], "2CAP")
        self.assertNotIn("CAPSOLVER_API_KEY", env)
        self.assertNotIn("VISION_MODEL_PATH", env)

    def test_manual_checkbox_wins_over_backend(self) -> None:
        env = gui.build_run_env(
            manual=True,
            captcha_backend="local_vision",
            vision_model_path="models/recaptcha_classification_57k.onnx",
        )
        self.assertEqual(env["CAPTCHA_MANUAL"], "1")
        self.assertEqual(env["CAPTCHA_BACKEND"], "")
        self.assertEqual(env["CAPTCHA_VISION"], "0")
        self.assertNotIn("VISION_MODEL_PATH", env)

    def test_captcha_backend_aliases(self) -> None:
        import captcha

        if not hasattr(captcha, "resolve_backend"):
            self.skipTest("optional resolve_backend not present in mainline captcha.py")
        self.assertEqual(captcha.resolve_backend("local"), "vision")
        self.assertEqual(captcha.resolve_backend("local_vision"), "vision")
        self.assertEqual(captcha.resolve_backend("YOLO"), "vision")
        self.assertEqual(captcha.resolve_backend("2captcha"), "2captcha")
        self.assertEqual(captcha.resolve_backend("anti-captcha"), "anticaptcha")

    @unittest.skipUnless(_HAS_VISION_SOLVER, "optional vision_solver module not present")
    def test_vision_solver_settings_read_environment(self) -> None:
        import importlib

        import vision_solver

        with mock.patch.dict(
            os.environ,
            {
                "VISION_MODEL_PATH": "models/x.onnx",
                "VISION_CONF_THRESHOLD": "0.55",
                "VISION_MAX_ROUNDS": "9",
                "VISION_INVISIBLE": "1",
            },
            clear=False,
        ):
            reloaded = importlib.reload(vision_solver)
            settings = reloaded.VisionSettings.from_env()
            self.assertEqual(settings.conf_threshold, 0.55)
            self.assertEqual(settings.max_rounds, 9)
            self.assertTrue(settings.invisible)
            self.assertEqual(str(settings.model_path).replace(os.sep, "/"), "models/x.onnx")
        importlib.reload(vision_solver)

    def test_gui_backend_switch_updates_stack_and_fields(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            with mock.patch.object(gui, "DEFAULT_ENV_PATH", env_path):
                with mock.patch.object(
                    gui, "check_chromium_installed", return_value=(True, "mock")
                ):
                    win = gui.WSFarmWindow()
                    try:
                        app.processEvents()
                        self.assertEqual(win.current_backend(), "local_vision")
                        self.assertFalse(win.edit_vision_model.isEnabled())
                        win.chk_manual.setChecked(False)
                        app.processEvents()
                        self.assertTrue(win.edit_vision_model.isEnabled())
                        self.assertEqual(win.stack_backend.currentIndex(), 1)
                        win.combo_backend.setCurrentIndex(1)
                        app.processEvents()
                        self.assertEqual(win.current_backend(), "capsolver")
                        self.assertEqual(win.stack_backend.currentIndex(), 0)
                        self.assertIn("API Key", win.lbl_mode_hint.text())
                    finally:
                        win.close()

    @unittest.skipUnless(_HAS_VISION_SOLVER, "optional vision_solver module not present")
    def test_rank_answers_matches_package_selection_rule(self) -> None:
        import vision_solver

        settings = vision_solver.VisionSettings(
            model_path="models/x.onnx",
            conf_threshold=0.7,
            min_confidence=0.2,
            fourth_cell_threshold=0.7,
        )
        pairs = [
            (1, 0.95),
            (2, 0.11),
            (3, 0.72),
            (4, 0.80),
            (5, 0.05),
            (6, 0.31),
            (7, 0.22),
            (8, 0.44),
            (9, 0.60),
        ]
        self.assertEqual(sorted(vision_solver._rank_answers(pairs, settings)), [1, 3, 4])

        weak = [(index + 1, 0.1) for index in range(9)]
        with self.assertRaises(vision_solver.LowConfidence):
            vision_solver._rank_answers(weak, settings)

    @unittest.skipUnless(_HAS_VISION_SOLVER, "optional vision_solver module not present")
    def test_solve_inpage_returns_existing_token_without_models(self) -> None:
        import vision_solver

        page = mock.Mock()
        page.evaluate.return_value = "token-" + "x" * 30
        token = vision_solver.solve(page, settings=vision_solver.VisionSettings(model_path="models/x.onnx"))
        self.assertTrue(token.startswith("token-"))
        page.frames = []

    @unittest.skipUnless(_HAS_VISION_SOLVER, "optional vision_solver module not present")
    def test_missing_model_file_raises_clear_error(self) -> None:
        import vision_solver

        with self.assertRaises(vision_solver.VisionSolverError) as ctx:
            vision_solver.TileClassifier(vision_solver.VisionSettings(model_path="models/missing.onnx"))
        self.assertIn("missing.onnx", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
