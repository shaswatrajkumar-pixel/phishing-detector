import asyncio
import os
import unittest
from unittest.mock import patch

import app
import scanner


class BulkScanApiTests(unittest.TestCase):
    def test_bulk_scan_preserves_per_url_failure_reasons(self):
        def fake_scan(url):
            if "127.0.0.1" in url:
                raise scanner.UnsafeTarget("Private destination is not scannable.")
            if "timeout" in url:
                raise TimeoutError("DNS lookup timed out after 2 seconds.")
            return {"scan_id": 12, "url": url, "verdict": "NO KNOWN THREAT", "threat_score": 4}

        payload = app.BulkScanRequest(urls=[
            "https://example.com/",
            "http://127.0.0.1/",
            "https://timeout.example/",
        ])
        with patch.object(app, "_scan_and_save", side_effect=fake_scan):
            result = asyncio.run(app.bulk_scan_endpoint(payload))

        self.assertEqual((result["successful"], result["failed"]), (1, 2))
        self.assertEqual(result["results"][1]["status_code"], 400)
        self.assertEqual(result["results"][1]["error"], "Private destination is not scannable.")
        self.assertEqual(result["results"][2]["status_code"], 502)
        self.assertIn("TimeoutError: DNS lookup timed out", result["results"][2]["error"])

    def test_unexpected_error_details_redact_configured_secrets(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_KEY": "test-secret"}):
            detail = app._bulk_scan_error(RuntimeError("request failed for ?key=test-secret"))
        self.assertIn("[redacted]", detail)
        self.assertNotIn("test-secret", detail)


if __name__ == "__main__":
    unittest.main()
