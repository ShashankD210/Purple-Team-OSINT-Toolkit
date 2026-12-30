"""Security regression tests for outbound URL validation and dashboard rendering."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import osint_recon as recon  # noqa: E402


class TestPublicDestinationValidation(unittest.TestCase):
    def test_blocks_loopback_private_link_local_and_reserved_literals(self):
        for url in (
            "http://127.0.0.1/",
            "http://10.0.0.8/",
            "http://192.168.1.10/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://0.0.0.0/",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                recon.validate_public_url(url)

    @mock.patch("osint_recon.safe_public_urlopen")
    def test_retry_logs_never_include_url_credentials(self, safe_open):
        request_url = "https://analyst:super-secret@example.com/api"
        safe_open.side_effect = urllib.error.HTTPError(
            request_url, 401, "Unauthorized", {}, None
        )
        with self.assertLogs(recon.LOGGER, level="WARNING") as captured:
            with self.assertRaises(urllib.error.HTTPError):
                recon.http_get_json(request_url, retries=0)
        output = "\\n".join(captured.output)
        self.assertNotIn("super-secret", output)
        self.assertNotIn("analyst:", output)
        self.assertIn("example.com", output)

    def test_rejects_non_http_schemes_and_credentials(self):
        for url in ("file:///etc/passwd", "ftp://example.com/a", "https://user:pass@example.com/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                recon.validate_public_url(url)

    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_rejects_hostname_resolving_to_private_address(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, "", ("10.1.2.3", 443))]
        with self.assertRaises(ValueError):
            recon.validate_public_url("https://attacker.example/")

    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_accepts_hostname_with_public_addresses_only(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        self.assertEqual(recon.validate_public_url("https://example.com/"), "https://example.com/")

    def test_redirect_handler_rejects_private_redirect_target(self):
        handler = recon.PublicOnlyRedirectHandler()
        with self.assertRaises(ValueError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1/admin")

    @mock.patch("osint_recon.socket.create_connection")
    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_connection_uses_the_validated_numeric_address(self, getaddrinfo, create_connection):
        getaddrinfo.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        create_connection.return_value = mock.sentinel.socket

        result = recon._connect_public_socket("example.com", 443, 5)

        self.assertIs(result, mock.sentinel.socket)
        create_connection.assert_called_once_with(
            ("93.184.216.34", 443), timeout=5, source_address=None
        )

    @mock.patch("osint_recon.socket.create_connection")
    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_rebinding_to_private_address_is_blocked_at_connect_time(self, getaddrinfo, create_connection):
        getaddrinfo.side_effect = [
            [(2, 1, 6, "", ("93.184.216.34", 443))],
            [(2, 1, 6, "", ("10.1.2.3", 443))],
        ]

        recon.validate_public_url("https://attacker.example/")

        with self.assertRaises(ValueError):
            recon._connect_public_socket("attacker.example", 443, 5)
        create_connection.assert_not_called()

    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_mixed_public_and_private_dns_answers_are_rejected(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("192.168.1.20", 443)),
        ]
        with self.assertRaises(ValueError):
            recon._public_ip_addresses("mixed.example", 443)


class TestCensysAndRiskMetadata(unittest.TestCase):
    def test_censys_is_optional_without_credentials(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = recon.run_censys_module(["8.8.8.8"])
        self.assertIn("CENSYS_API_ID", result["note"])

    def test_censys_skips_non_public_ip(self):
        with mock.patch.dict(os.environ, {"CENSYS_API_ID": "id", "CENSYS_API_SECRET": "secret"}):
            result = recon.run_censys_module(["127.0.0.1"])
        self.assertIn("Non-public", result["results"]["127.0.0.1"]["error"])

    def test_risk_findings_include_confidence_and_evidence_type(self):
        result = recon.build_risk_summary({"buckets": {"findings": [
            {"provider": "s3", "name": "example-backup", "publicly_listable": True}
        ]}})
        finding = result["findings"][0]
        self.assertEqual(finding["confidence"], "high")
        self.assertTrue(finding["evidence_type"])


class TestStructuredExports(unittest.TestCase):
    def test_csv_and_sarif_exports(self):
        report = {"risk_summary": {"findings": [{
            "severity": "medium", "confidence": "low", "evidence_type": "heuristic",
            "title": "Possible exposure", "detail": "Review manually"
        }]}}
        with tempfile.TemporaryDirectory() as directory:
            csv_path = os.path.join(directory, "findings.csv")
            sarif_path = os.path.join(directory, "findings.sarif")
            recon.write_csv_output(report, csv_path)
            recon.write_sarif_output(report, sarif_path)
            with open(csv_path, encoding="utf-8") as handle:
                self.assertIn("Possible exposure", handle.read())
            import json
            with open(sarif_path, encoding="utf-8") as handle:
                sarif = json.load(handle)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["confidence"], "low")


@unittest.skipUnless(shutil.which("node"), "Node.js is required for dashboard JavaScript regression tests")
class TestDashboardHostileInput(unittest.TestCase):
    def test_report_strings_and_object_keys_are_escaped_before_innerhtml(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        with open(os.path.join(root, "dashboard.html"), encoding="utf-8") as handle:
            source = handle.read()

        def extract_function(name):
            marker = "function " + name + "("
            start = source.index(marker)
            brace = source.index("{", start)
            depth, quote, escaped = 0, None, False
            for index in range(brace, len(source)):
                char = source[index]
                if quote:
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == quote:
                        quote = None
                    continue
                if char in ("'", '"', "`"):
                    quote = char
                elif char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        return source[start:index + 1]
            raise AssertionError("Unclosed function " + name)

        functions = extract_function("escapeHtml") + "\n" + extract_function("escapeReportData")
        script = functions + """
const payload = {title: '<img src=x onerror=alert(1)>', nested: ['<script>alert(1)</script>'],
  '<svg onload=alert(2)>': 'javascript:alert(3)'};
const safe = escapeReportData(payload);
if (safe.title.includes('<') || safe.nested[0].includes('<') ||
    Object.keys(safe).some(key => key.includes('<'))) {
  process.exit(2);
}
"""
        result = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class TestTargetNetworkEgressGuard(unittest.TestCase):
    @mock.patch("osint_recon.socket.create_connection")
    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_portscan_rejects_private_dns_before_connect(self, getaddrinfo, create_connection):
        getaddrinfo.return_value = [(2, 1, 6, "", ("10.20.30.40", 443))]
        self.assertEqual(recon._tcp_connect("private-target.example", 443, 1), (False, None))
        create_connection.assert_not_called()

    @mock.patch("osint_recon.socket.create_connection")
    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_tls_module_rejects_private_dns_before_connect(self, getaddrinfo, create_connection):
        getaddrinfo.return_value = [(2, 1, 6, "", ("192.168.1.5", 443))]
        result = recon.run_tls_module("private-target.example")
        self.assertFalse(result["available"])
        create_connection.assert_not_called()

    @mock.patch("osint_recon.socket.create_connection")
    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_techstack_http_fetch_rejects_private_dns(self, getaddrinfo, create_connection):
        getaddrinfo.return_value = [(2, 1, 6, "", ("127.0.0.1", 443))]
        scheme, headers = recon.fetch_headers("private-target.example")
        self.assertIsNone(scheme)
        self.assertEqual(headers, {})
        create_connection.assert_not_called()

    @mock.patch("osint_recon.socket.create_connection")
    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_bucket_http_status_rejects_private_dns(self, getaddrinfo, create_connection):
        getaddrinfo.return_value = [(2, 1, 6, "", ("169.254.169.254", 443))]
        self.assertEqual(recon.http_status("https://metadata.example/"), (None, ""))
        create_connection.assert_not_called()


    @mock.patch("osint_recon.socket.getaddrinfo")
    def test_redirect_to_hostname_with_private_dns_is_rejected(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, "", ("10.0.0.7", 80))]
        handler = recon.PublicOnlyRedirectHandler()
        with self.assertRaises(ValueError):
            handler.redirect_request(None, None, 302, "Found", {},
                                     "http://internal-redirect.example/admin")


class TestDashboardAccessibility(unittest.TestCase):
    def test_tabs_and_file_picker_expose_keyboard_accessible_semantics(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        with open(os.path.join(root, "dashboard.html"), encoding="utf-8") as handle:
            source = handle.read()
        self.assertIn('role="tablist"', source)
        self.assertIn('role="tab"', source)
        self.assertIn('aria-selected=', source)
        self.assertIn('role="tabpanel"', source)
        self.assertIn("event.key === 'ArrowRight'", source)
        self.assertIn('aria-label="Choose or drop a JSON report file"', source)
        self.assertIn("event.key === 'Enter' || event.key === ' '", source)


if __name__ == "__main__":
    unittest.main()
