"""从仓库根目录运行 python -m unittest discover -s tests -v。"""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples" / "python"))
import tunnel_requests as app  # noqa: E402


class LocalChecks(unittest.TestCase):
    def test_single_local_request(self):
        expectations = {
            "407": ("AUTH", "CONNECT"), "timeout": ("TIMEOUT", "CONNECT"),
            "429": ("RATE", "GET"), "login": ("CONTENT", "GET"), "ok": ("OK", "GET"),
        }
        for case, (tag, method) in expectations.items():
            with self.subTest(case=case):
                result, calls = app.simulate(case)
                self.assertEqual(result.tag, tag)
                self.assertEqual(calls, [method])
                if case == "429":
                    self.assertIn("30", result.hint)

    def test_no_credentials_or_extraction_links(self):
        for entry in ["", "user:pass@proxy.test:80", "example.test:65536",
                      "http://api.test/get?key=demo", "example.test:0"]:
            with self.subTest(entry=entry), patch.dict(os.environ, {
                    "TUNNEL_ENTRY": entry, "HEALTH_URL": app.DEMO_URL}):
                with self.assertRaises(ValueError):
                    app.live_config()

    def test_https_only(self):
        for target in ["http://host.test/", "https://host.test/?key=demo",
                       "https://demo@host.test/", "https://host.test:0/"]:
            with self.subTest(target=target), patch.dict(os.environ, {
                    "TUNNEL_ENTRY": "proxy.test:80", "HEALTH_URL": target}):
                with self.assertRaises(ValueError):
                    app.live_config()

    def test_request_settings(self):
        with patch.dict(os.environ, {"TUNNEL_ENTRY": "proxy.test:8123",
                                     "HEALTH_URL": app.DEMO_URL}):
            proxy, target = app.live_config()
        self.assertEqual(proxy, "http://proxy.test:8123")
        with patch.object(app.requests, "Session") as factory:
            client = factory.return_value.__enter__.return_value
            response = client.get.return_value.__enter__.return_value
            response.status_code = 302
            self.assertEqual(app.check(proxy, target).tag, "HTTP")
            client.get.assert_called_once()
            self.assertFalse(client.trust_env)
            opts = client.get.call_args.kwargs
            self.assertEqual(opts["proxies"]["https"], proxy)
            self.assertTrue(opts["verify"])
            self.assertFalse(opts["allow_redirects"])
            self.assertEqual(opts["timeout"], (5, 10))

    def test_bad_json_and_size_limit(self):
        with patch.object(app.requests, "Session") as factory:
            client = factory.return_value.__enter__.return_value
            response = client.get.return_value.__enter__.return_value
            response.status_code = 200
            response.headers = {"Content-Type": "application/json; charset=UTF-8"}
            for data in (b'{"ok": "true"}', b'{"ok": 1}', b'{}', b'[true]',
                         b'not-json', b'{"ok":true}' + b' ' * app.LIMIT):
                response.iter_content.return_value = [data]
                self.assertEqual(app.check("http://proxy.test:80", app.DEMO_URL).tag, "CONTENT")

    def test_denied_and_rate(self):
        self.assertEqual(app.diagnose(403).tag, "DENIED")
        self.assertNotIn("secret", app.diagnose(429, "secret").hint)


if __name__ == "__main__":
    unittest.main()
