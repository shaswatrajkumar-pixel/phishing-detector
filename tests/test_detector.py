import json
import os
import unittest
from unittest.mock import patch

import scanner
import threat_feeds


class DetectorTests(unittest.TestCase):
    def test_normalize_url_requires_http_and_removes_fragment(self):
        self.assertEqual(scanner.normalize_url("example.com/path#section"), "https://example.com/path")
        with self.assertRaises(ValueError):
            scanner.normalize_url("file:///C:/Windows/win.ini")
        with self.assertRaises(ValueError):
            scanner.normalize_url("https://user:password@example.com/")
        with self.assertRaises(ValueError):
            scanner.normalize_url("https://example.com:8443/")

    def test_private_and_reserved_ip_targets_are_blocked(self):
        for host in ("127.0.0.1", "192.0.2.1", "::1"):
            with self.subTest(host=host):
                with self.assertRaises(scanner.UnsafeTarget):
                    scanner._resolve_public(host)

    def test_dom_forensics_reports_credential_and_cross_host_form_signals(self):
        html = (
            '<form action="https://collector.example"><input type="password">'
            '<input name="credit_card"><iframe width="0"></iframe>'
            '<script>eval(atob("payload"))</script></form>'
        )
        report = scanner._dom_forensics(html, "https://landing.example/")
        self.assertEqual(report["password_inputs"], 1)
        self.assertEqual(report["payment_inputs"], 1)
        self.assertEqual(len(report["external_forms"]), 1)
        self.assertEqual(report["hidden_iframes"], 1)
        self.assertEqual(report["obfuscated_js"], ["eval", "atob"])

    def test_urlhaus_import_keeps_only_active_malware_urls(self):
        payload = {
            "query_status": "ok",
            "urls": [
                {"url": "https://active.example/payload", "url_status": "online", "threat": "malware_download"},
                {"url": "https://offline.example/payload", "url_status": "offline", "threat": "malware_download"},
                {"url": "https://other.example/payload", "url_status": "online", "threat": "other"},
            ],
        }

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return None

            def raise_for_status(self):
                return None

            def iter_content(self, _):
                yield json.dumps(payload).encode()

        with patch.dict(os.environ, {"URLHAUS_AUTH_KEY": "test-key"}):
            with patch.object(threat_feeds.requests, "get", return_value=FakeResponse()) as get:
                urls = threat_feeds._download("URLhaus", threat_feeds.URLHAUS_URL)
        self.assertEqual(urls, ["https://active.example/payload"])
        self.assertEqual(get.call_args.kwargs["headers"]["Auth-Key"], "test-key")

    def test_verified_feed_match_returns_without_network_resolution(self):
        match = {"source": "OpenPhish", "matched_url": "https://example.com/", "matched_domain": "example.com"}
        with patch.object(scanner.threat_feeds, "lookup", return_value=[match]):
            with patch.object(scanner, "_resolve_public", side_effect=AssertionError("feed hit must short-circuit")):
                report = scanner.scan_url("https://example.com/")
        self.assertEqual(report["verdict"], "VERIFIED PHISHING")
        self.assertEqual(report["threat_score"], 100)
        self.assertTrue(report["verified"])

    def test_urlhaus_only_match_is_not_mislabeled_as_phishing(self):
        match = {"source": "URLhaus", "matched_url": "https://example.com/payload", "matched_domain": "example.com"}
        with patch.object(scanner.threat_feeds, "lookup", return_value=[match]):
            report = scanner.scan_url("https://example.com/payload")
        self.assertEqual(report["verdict"], "VERIFIED MALICIOUS")

    def test_certificate_wildcards_match_only_one_hostname_label(self):
        self.assertTrue(scanner._certificate_hostname_matches("login.example.com", ["*.example.com"], [], None))
        self.assertFalse(scanner._certificate_hostname_matches("a.login.example.com", ["*.example.com"], [], None))
        self.assertTrue(scanner._certificate_hostname_matches("203.0.113.1", [], ["203.0.113.1"], None))

    def test_brand_spoofing_evidence_uses_levenshtein_distance(self):
        evidence = scanner._brand_evidence("secure-paypa1-login.com")
        self.assertTrue(any("paypal.com" in item and "Levenshtein distance" in item for item in evidence))


if __name__ == "__main__":
    unittest.main()
