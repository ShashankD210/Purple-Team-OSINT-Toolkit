"""
Offline unit tests for osint_recon.py

These tests deliberately avoid the network — they cover the pure parsing,
generation, redaction, and scoring logic so the tool's core behavior can
be verified in CI or in a locked-down environment with no egress at all.

Run with:
    python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import osint_recon as recon  # noqa: E402


class TestBucketNameGeneration(unittest.TestCase):
    def test_includes_domain_stub_and_org_name(self):
        names = recon.candidate_bucket_names("example.com", org_name="Example Corp")
        self.assertIn("example", names)
        self.assertIn("example-corp", names)

    def test_includes_common_suffixes(self):
        names = recon.candidate_bucket_names("example.com")
        self.assertIn("example-backup", names)
        self.assertIn("example-dev", names)
        self.assertIn("example-staging", names)

    def test_no_duplicates(self):
        names = recon.candidate_bucket_names("example.com")
        self.assertEqual(len(names), len(set(names)))


class TestTyposquatGeneration(unittest.TestCase):
    def test_does_not_include_original_domain(self):
        candidates = recon.generate_typosquat_domains("example.com")
        self.assertNotIn("example.com", candidates)

    def test_includes_omission_variant(self):
        candidates = recon.generate_typosquat_domains("example.com")
        self.assertIn("xample.com", candidates)

    def test_includes_tld_swap(self):
        candidates = recon.generate_typosquat_domains("example.com")
        self.assertTrue(any(c.startswith("example.") and not c.endswith(".com") for c in candidates))

    def test_respects_limit_ordering(self):
        candidates = recon.generate_typosquat_domains("example.com", limit=5)
        # limit applies to the core typo set; TLD swaps are appended on top of it
        core = [c for c in candidates if c.endswith(".com")]
        self.assertLessEqual(len(core), 5)


class TestSecretRedaction(unittest.TestCase):
    def test_short_strings_fully_masked(self):
        self.assertEqual(recon.redact("abcdef"), "*" * 6)

    def test_long_strings_show_only_edges(self):
        result = recon.redact("AKIAABCDEFGHIJKLMNOP")
        self.assertTrue(result.startswith("AKIA"))
        self.assertTrue(result.endswith("MNOP"))
        self.assertIn("…", result)
        self.assertNotIn("ABCDEFGHIJKL", result)


class TestSecretPatternScanning(unittest.TestCase):
    def test_detects_aws_key(self):
        text = "const key = 'AKIAABCDEFGHIJKLMNOP';"
        hits = recon.scan_js_for_secrets(text)
        self.assertTrue(any(h["type"] == "aws_access_key_id" for h in hits))

    def test_detects_generic_secret_assignment(self):
        text = 'const apiKey = "sk_test_or_generic_looking_secret_value_1234";'
        hits = recon.scan_js_for_secrets(text)
        self.assertTrue(len(hits) >= 1)

    def test_no_false_positive_on_clean_code(self):
        text = "function add(a, b) { return a + b; }"
        hits = recon.scan_js_for_secrets(text)
        self.assertEqual(hits, [])

    def test_redacted_match_never_contains_full_secret(self):
        secret = "AKIAABCDEFGHIJKLMNOP"
        text = f"var k = '{secret}';"
        hits = recon.scan_js_for_secrets(text)
        for h in hits:
            self.assertNotEqual(h["redacted_match"], secret)


class TestScriptSrcExtraction(unittest.TestCase):
    def test_extracts_and_resolves_relative_srcs(self):
        html = '<html><script src="/static/app.js"></script></html>'
        srcs = recon.extract_script_srcs(html, "https://example.com/")
        self.assertEqual(srcs, ["https://example.com/static/app.js"])

    def test_extracts_absolute_srcs_unchanged(self):
        html = '<script src="https://cdn.example.com/lib.js"></script>'
        srcs = recon.extract_script_srcs(html, "https://example.com/")
        self.assertEqual(srcs, ["https://cdn.example.com/lib.js"])

    def test_no_scripts_returns_empty_list(self):
        self.assertEqual(recon.extract_script_srcs("<html></html>", "https://example.com/"), [])


class TestSpfAnalysis(unittest.TestCase):
    def test_missing_spf_flagged(self):
        result = recon.analyze_spf([])
        self.assertFalse(result["present"])
        self.assertTrue(result["issues"])

    def test_pass_all_flagged_as_issue(self):
        result = recon.analyze_spf(['"v=spf1 include:_spf.example.com +all"'])
        self.assertTrue(result["present"])
        self.assertTrue(any("+all" in i for i in result["issues"]))

    def test_hard_fail_no_issues(self):
        result = recon.analyze_spf(['"v=spf1 -all"'])
        self.assertTrue(result["present"])
        self.assertEqual(result["issues"], [])


class TestRiskSummary(unittest.TestCase):
    def test_empty_report_scores_zero(self):
        summary = recon.build_risk_summary({})
        self.assertEqual(summary["score"], 0)
        self.assertEqual(summary["findings"], [])

    def test_breach_hit_scores_high(self):
        report = {"breach": {"results": {"a@example.com": {"breached": True, "breaches": ["X"]}}}}
        summary = recon.build_risk_summary(report)
        severities = [f["severity"] for f in summary["findings"]]
        self.assertIn("high", severities)
        self.assertGreater(summary["score"], 0)

    def test_open_bucket_scores_high(self):
        report = {"buckets": {"findings": [{"provider": "s3", "name": "example-backup", "publicly_listable": True}]}}
        summary = recon.build_risk_summary(report)
        self.assertTrue(any(f["severity"] == "high" for f in summary["findings"]))

    def test_score_is_capped_at_100(self):
        many_findings_report = {
            "breach": {"results": {f"user{i}@example.com": {"breached": True, "breaches": ["X"]} for i in range(10)}},
            "jsfiles": {"findings": [{"file": "a.js", "hits": [{"type": "x", "redacted_match": "y"}]}]},
        }
        summary = recon.build_risk_summary(many_findings_report)
        self.assertLessEqual(summary["score"], 100)


class TestTargetNormalization(unittest.TestCase):
    def test_plain_domain(self):
        kind, host, original = recon.normalize_target("example.com")
        self.assertEqual(kind, "domain")
        self.assertEqual(host, "example.com")
        self.assertEqual(original, "example.com")

    def test_uppercase_domain_is_lowercased(self):
        kind, host, _ = recon.normalize_target("Example.COM")
        self.assertEqual(kind, "domain")
        self.assertEqual(host, "example.com")

    def test_url_with_scheme_path_and_port(self):
        kind, host, original = recon.normalize_target("https://example.com:8443/admin/login?x=1")
        self.assertEqual(kind, "domain")
        self.assertEqual(host, "example.com")
        self.assertEqual(original, "https://example.com:8443/admin/login?x=1")

    def test_http_url(self):
        kind, host, _ = recon.normalize_target("http://foo.example.com/")
        self.assertEqual(kind, "domain")
        self.assertEqual(host, "foo.example.com")

    def test_url_with_bracketed_ipv6(self):
        kind, host, _ = recon.normalize_target("https://[2606:4700:8d75::1]/foo")
        self.assertEqual(kind, "ip")
        self.assertEqual(host, "2606:4700:8d75::1")

    def test_ipv4_literal(self):
        kind, host, _ = recon.normalize_target("203.0.113.10")
        self.assertEqual(kind, "ip")
        self.assertEqual(host, "203.0.113.10")

    def test_ipv4_with_path(self):
        kind, host, _ = recon.normalize_target("203.0.113.10:8080/admin")
        self.assertEqual(kind, "ip")
        self.assertEqual(host, "203.0.113.10")

    def test_bare_ipv6(self):
        kind, host, _ = recon.normalize_target("::1")
        self.assertEqual(kind, "ip")
        self.assertEqual(host, "::1")

    def test_empty_target_raises(self):
        with self.assertRaises(ValueError):
            recon.normalize_target("")

    def test_garbage_url_raises(self):
        with self.assertRaises(ValueError):
            recon.normalize_target("https://")


class TestPortscanMetadata(unittest.TestCase):
    def test_default_port_list_is_nonempty(self):
        self.assertGreater(len(recon.DEFAULT_PORTSCAN_PORTS), 20)

    def test_every_default_port_has_a_service_hint(self):
        for p in recon.DEFAULT_PORTSCAN_PORTS:
            self.assertIn(p, recon.PORTSCAN_SERVICE_HINTS)

    def test_risky_ports_are_a_proper_subset_of_probed(self):
        self.assertTrue(recon.PORTSCAN_RISKY_PORTS.issubset(set(recon.DEFAULT_PORTSCAN_PORTS)))

    def test_http_port_overlap(self):
        # All HTTP-shaped ports we banner-grab from must be in the probed set.
        for p in recon.HTTP_PORTS:
            self.assertIn(p, recon.DEFAULT_PORTSCAN_PORTS)


class TestPortscanRiskScoring(unittest.TestCase):
    def test_risky_open_port_scores_high(self):
        report = {
            "portscan": {
                "target": "203.0.113.10",
                "ports_probed": 80,
                "open_ports": [{"port": 22, "service_hint": "ssh", "risky": True, "banner": None}],
                "open_count": 1,
                "risky_open_count": 1,
            }
        }
        summary = recon.build_risk_summary(report)
        self.assertTrue(any(f["severity"] == "high" for f in summary["findings"]))

    def test_only_normal_ports_score_info(self):
        report = {
            "portscan": {
                "target": "203.0.113.10",
                "ports_probed": 80,
                "open_ports": [
                    {"port": 80, "service_hint": "http", "risky": False, "banner": "HTTP/1.1"},
                    {"port": 443, "service_hint": "https", "risky": False, "banner": "HTTP/1.1"},
                ],
                "open_count": 2,
                "risky_open_count": 0,
            }
        }
        summary = recon.build_risk_summary(report)
        self.assertTrue(any(f["severity"] == "info" for f in summary["findings"]))
        self.assertFalse(any(f["severity"] == "high" for f in summary["findings"]))

    def test_no_portscan_means_no_finding(self):
        summary = recon.build_risk_summary({"portscan": None})
        self.assertEqual(summary["findings"], [])


class TestHtmlOutput(unittest.TestCase):
    def setUp(self):
        self.tmpdir = self._mk_tmp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _mk_tmp(self):
        import tempfile
        return tempfile.mkdtemp()

    def test_write_html_embeds_json_and_bundles_dashboard(self):
        html_path = os.path.join(self.tmpdir, "report.html")
        json_path = os.path.join(self.tmpdir, "report.json")
        report = {"target": "example.com", "generated_at": recon.now_iso(), "note": "hi"}
        recon.write_html_output(report, html_path, json_path)
        recon.write_dashboard_copy(html_path, json_path)
        self.assertTrue(os.path.exists(html_path))
        with open(html_path) as f:
            html = f.read()
        self.assertIn("window.__EMBEDDED_REPORT__", html)
        self.assertIn("example.com", html)
        # The JSON literal inside the embed must not contain a raw </script>
        # that would terminate the host <script> block prematurely. We check
        # the segment between the embedded payload assignment and its closing
        # tag for any such terminator that was not part of the embed itself.
        seg = html.split("window.__EMBEDDED_REPORT__", 1)[1]
        end = seg.find(";</script>")
        json_seg = seg[:end]
        self.assertNotIn("</script>", json_seg)
        # Sanity: dashboard.html was also copied next to the report.
        self.assertTrue(os.path.exists(os.path.join(self.tmpdir, "dashboard.html")))


if __name__ == "__main__":
    unittest.main()
