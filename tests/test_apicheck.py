"""Tests for apicheck. No network access required.

    python -m unittest discover -s tests -t . -v
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import apicheck  # noqa: E402


GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
    "Content-Type": "application/json",
}


class HeaderTests(unittest.TestCase):
    def test_clean_headers_produce_no_findings(self):
        self.assertEqual(apicheck.analyze_headers(GOOD_HEADERS), [])

    def test_missing_hsts_is_high(self):
        headers = {k: v for k, v in GOOD_HEADERS.items()
                   if k.lower() != "strict-transport-security"}
        findings = apicheck.analyze_headers(headers)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("Strict-Transport-Security", findings[0].fix)

    def test_hsts_max_age_zero_is_still_high(self):
        headers = dict(GOOD_HEADERS)
        headers["Strict-Transport-Security"] = "max-age=0"
        titles = [f.title for f in apicheck.analyze_headers(headers)]
        self.assertIn("HSTS is present but disabled", titles)

    def test_header_names_are_case_insensitive(self):
        headers = {k.lower(): v for k, v in GOOD_HEADERS.items()}
        self.assertEqual(apicheck.analyze_headers(headers), [])

    def test_unsafe_inline_csp_is_flagged(self):
        headers = dict(GOOD_HEADERS)
        headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"
        findings = apicheck.analyze_headers(headers)
        self.assertEqual([f.severity for f in findings], ["low"])

    def test_server_disclosure_is_info_only(self):
        headers = dict(GOOD_HEADERS)
        headers["Server"] = "nginx/1.18.0"
        headers["X-Powered-By"] = "FastAPI"
        findings = apicheck.analyze_headers(headers)
        self.assertEqual({f.severity for f in findings}, {"info"})
        self.assertEqual(len(findings), 2)

    def test_wildcard_cors_with_credentials_is_high(self):
        headers = dict(GOOD_HEADERS)
        headers["Access-Control-Allow-Origin"] = "*"
        headers["Access-Control-Allow-Credentials"] = "true"
        findings = apicheck.analyze_headers(headers)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "cors:wildcard-credentials")

    def test_wildcard_cors_without_credentials_is_low(self):
        headers = dict(GOOD_HEADERS)
        headers["Access-Control-Allow-Origin"] = "*"
        findings = apicheck.analyze_headers(headers)
        self.assertEqual(findings[0].severity, "low")


class CookieTests(unittest.TestCase):
    def test_fully_flagged_cookie_passes(self):
        cookie = "session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"
        self.assertEqual(apicheck.analyze_cookies([cookie]), [])

    def test_missing_secure_and_httponly(self):
        findings = apicheck.analyze_cookies(["session=abc123; Path=/"])
        checks = {f.check for f in findings}
        self.assertIn("cookie:session:secure", checks)
        self.assertIn("cookie:session:httponly", checks)
        self.assertIn("cookie:session:samesite", checks)
        self.assertTrue(all(f.severity in {"high", "medium"} for f in findings))

    def test_samesite_none_without_secure(self):
        findings = apicheck.analyze_cookies(
            ["token=xyz; SameSite=None; HttpOnly"]
        )
        checks = {f.check for f in findings}
        self.assertIn("cookie:token:samesite-none", checks)

    def test_garbage_cookie_line_is_ignored(self):
        self.assertEqual(apicheck.analyze_cookies(["not-a-cookie", ""]), [])

    def test_multiple_cookies_are_all_checked(self):
        findings = apicheck.analyze_cookies(
            ["a=1; Secure; HttpOnly; SameSite=Lax", "b=2"]
        )
        self.assertTrue(all(f.check.startswith("cookie:b:") for f in findings))


class TransportTests(unittest.TestCase):
    def test_http_url_is_high(self):
        findings = apicheck.analyze_transport("http://example.com/api")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_https_url_is_clean(self):
        self.assertEqual(apicheck.analyze_transport("https://example.com"), [])


class GradeTests(unittest.TestCase):
    def _finding(self, severity: str) -> apicheck.Finding:
        return apicheck.Finding("check", severity, "t", "d", "f")

    def test_perfect_score_is_a(self):
        letter, score = apicheck.grade([])
        self.assertEqual((letter, score), ("A", 100))

    def test_one_high_drop_to_b(self):
        letter, score = apicheck.grade([self._finding("high")])
        self.assertEqual(score, 85)
        self.assertEqual(letter, "B")

    def test_floor_at_zero(self):
        letter, score = apicheck.grade([self._finding("high")] * 10)
        self.assertEqual((letter, score), ("F", 0))

    def test_info_findings_do_not_lower_score(self):
        letter, score = apicheck.grade([self._finding("info")] * 5)
        self.assertEqual((letter, score), ("A", 100))

    def test_score_is_monotonic(self):
        scores = [
            apicheck.grade([self._finding("medium")] * n)[1] for n in range(5)
        ]
        self.assertEqual(scores, sorted(scores, reverse=True))


class ReportTests(unittest.TestCase):
    def test_findings_are_sorted_by_severity(self):
        report = apicheck.build_report(
            url="https://api.example.com",
            status=200,
            headers={"Server": "nginx"},
            cookies=["session=1"],
        )
        severities = [f["severity"] for f in report["findings"]]
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        self.assertEqual(severities, sorted(severities, key=order.__getitem__))
        self.assertEqual(report["findings"][0]["severity"], "high")

    def test_report_counts_match_findings(self):
        report = apicheck.build_report("http://x.test", 200, {}, [])
        self.assertEqual(sum(report["counts"].values()), len(report["findings"]))
        self.assertEqual(report["grade"], apicheck.grade(
            [apicheck.Finding(**{k: v for k, v in f.items() if k != "points"})
             for f in report["findings"]]
        )[0])

    def test_render_contains_every_fix(self):
        report = apicheck.build_report("https://x.test", 200, {"Server": "nginx"}, [])
        text = apicheck.render_text(report)
        for finding in report["findings"]:
            self.assertIn(finding["fix"], text)
            self.assertIn(finding["title"], text)
        self.assertTrue(text.endswith("\n"))

    def test_clean_site_render_message(self):
        report = apicheck.build_report("https://x.test", 200, GOOD_HEADERS, [])
        text = apicheck.render_text(report)
        self.assertIn("No issues found", text)
        self.assertEqual(report["grade"], "A")


if __name__ == "__main__":
    unittest.main(verbosity=2)
