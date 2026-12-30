"""Regression tests for strict CLI input validation and transient API retries."""

import email.message
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, ".")
import osint_recon as recon  # noqa: E402


class TestStrictTargetValidation(unittest.TestCase):
    def test_rejects_unsupported_schemes_credentials_and_bad_ports(self):
        invalid = (
            "ftp://example.com", "file:///etc/passwd",
            "https://user:pass@example.com", "https://example.com:99999",
            "https://example.com:notaport", "https://",
        )
        for target in invalid:
            with self.subTest(target=target), self.assertRaises(ValueError):
                recon.normalize_target(target)

    def test_rejects_malformed_domains_and_control_characters(self):
        invalid = ("-bad.example.com", "bad_.example.com", "bad..example.com",
                   "localhost", "example.com\n", "example.com?x=1",
                   "example.com#fragment", "example.com\\evil")
        for target in invalid:
            with self.subTest(target=target), self.assertRaises(ValueError):
                recon.normalize_target(target)

    def test_accepts_idna_and_normalizes_trailing_dot(self):
        kind, host, _ = recon.normalize_target("BÜCHER.example.")
        self.assertEqual(kind, "domain")
        self.assertEqual(host, "xn--bcher-kva.example")

    def test_normalizes_ip_literals(self):
        self.assertEqual(recon.normalize_target("[2001:4860:4860::8888]")[1],
                         "2001:4860:4860::8888")


class TestAdditionalInputValidation(unittest.TestCase):
    def test_email_validation_rejects_malformed_and_oversized_values(self):
        self.assertEqual(recon.validate_email_addresses(["analyst@example.com"]),
                         ["analyst@example.com"])
        for value in ("not-an-email", "a@b", "x@example.com\n", "a" * 255):
            with self.subTest(value=value), self.assertRaises(ValueError):
                recon.validate_email_addresses([value])

    def test_port_list_validation(self):
        self.assertEqual(recon.parse_port_list("80,443,8443"), [80, 443, 8443])
        for value in ("0", "65536", "80,,443", "80,abc", "80,80"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                recon.parse_port_list(value)

    def test_portscan_bounds(self):
        args = mock.Mock(ports="443", concurrency=8, timeout=2.0)
        self.assertEqual(recon.validate_portscan_options(args), [443])
        args.concurrency = 257
        with self.assertRaises(ValueError):
            recon.validate_portscan_options(args)


class TestHttpRetryPolicy(unittest.TestCase):
    @mock.patch("osint_recon.time.sleep")
    @mock.patch("osint_recon.safe_public_urlopen")
    def test_retries_transient_transport_failure(self, urlopen, sleep):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ok": true}'
        urlopen.side_effect = [urllib.error.URLError("temporary"), response]
        self.assertEqual(recon.http_get_json("https://api.example.test/data"), {"ok": True})
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once()

    @mock.patch("osint_recon.time.sleep")
    @mock.patch("osint_recon.safe_public_urlopen")
    def test_retries_rate_limit_and_honors_retry_after(self, urlopen, sleep):
        headers = email.message.Message()
        headers["Retry-After"] = "2"
        error = urllib.error.HTTPError("https://api.example.test", 429, "rate limited", headers, None)
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ok": true}'
        urlopen.side_effect = [error, response]
        self.assertEqual(recon.http_get_json("https://api.example.test/data"), {"ok": True})
        sleep.assert_called_once_with(2.0)

    @mock.patch("osint_recon.time.sleep")
    @mock.patch("osint_recon.safe_public_urlopen")
    def test_does_not_retry_non_transient_http_errors(self, urlopen, sleep):
        error = urllib.error.HTTPError("https://api.example.test", 404, "missing",
                                       email.message.Message(), None)
        urlopen.side_effect = error
        with self.assertRaises(urllib.error.HTTPError):
            recon.http_get_json("https://api.example.test/missing")
        self.assertEqual(urlopen.call_count, 1)
        sleep.assert_not_called()


class TestStructuredLogging(unittest.TestCase):
    def test_json_log_formatter_emits_machine_readable_fields(self):
        import json
        import logging
        record = logging.LogRecord("purple_team_osint", logging.WARNING, __file__,
                                   12, "request failed host=%s", ("api.example.test",), None)
        payload = json.loads(recon.JsonLogFormatter().format(record))
        self.assertEqual(payload["level"], "WARNING")
        self.assertEqual(payload["logger"], "purple_team_osint")
        self.assertIn("api.example.test", payload["message"])


    def test_cli_version_uses_canonical_version_file(self):
        import contextlib
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as raised:
            recon.build_parser().parse_args(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn(recon.__version__, output.getvalue())


    def test_tls_port_range(self):
        self.assertEqual(recon.validate_tcp_port(443), 443)
        for port in (0, 65536, -1, "443", True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                recon.validate_tcp_port(port)


if __name__ == "__main__":
    unittest.main()
