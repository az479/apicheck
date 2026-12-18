#!/usr/bin/env python3
"""apicheck — audit the HTTP security posture of an API endpoint.

Checks the response headers, cookie flags and transport security of a URL and
grades the result A–F. Every finding comes with the reason and the exact fix.

Use it on systems you own or have written permission to test.

Usage:
    python apicheck.py https://example.com
    python apicheck.py https://api.example.com --json report.json --timeout 8
"""

from __future__ import annotations

import argparse
import http.client
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Iterable, Mapping

__all__ = [
    "Finding",
    "analyze_headers",
    "analyze_cookies",
    "analyze_transport",
    "grade",
    "build_report",
    "render_text",
    "check_url",
]

# severity weights used by the grade
WEIGHTS = {"high": 15, "medium": 8, "low": 3, "info": 0}

# header -> (severity, why it matters, what to send)
HEADER_RULES: dict[str, tuple[str, str, str]] = {
    "strict-transport-security": (
        "high",
        "Without HSTS a single plain-HTTP request leaks tokens or a session cookie.",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "content-security-policy": (
        "medium",
        "CSP is the last line of defence when output escaping misses something.",
        "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
    ),
    "x-content-type-options": (
        "medium",
        "Without nosniff, browsers may execute an uploaded file as a script.",
        "X-Content-Type-Options: nosniff",
    ),
    "x-frame-options": (
        "medium",
        "Clickjacking: the API's HTML pages can be framed by any site.",
        "X-Frame-Options: DENY  (or frame-ancestors in CSP)",
    ),
    "referrer-policy": (
        "low",
        "Tokens in URLs leak to third parties through the Referer header.",
        "Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "permissions-policy": (
        "low",
        "Browser features stay enabled for embedded content you don't control.",
        "Permissions-Policy: geolocation=(), microphone=(), camera=()",
    ),
}


@dataclass(frozen=True)
class Finding:
    """One issue with enough context to fix it without asking a question."""

    check: str
    severity: str  # "high" | "medium" | "low" | "info"
    title: str
    detail: str
    fix: str

    @property
    def points(self) -> int:
        return WEIGHTS[self.severity]


def _headers_lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def analyze_headers(headers: Mapping[str, str]) -> list[Finding]:
    """Check the security headers every public HTTP service should send."""
    lowered = _headers_lower(headers)
    findings: list[Finding] = []

    for name, (severity, why, fix) in HEADER_RULES.items():
        value = lowered.get(name)
        if value is None:
            findings.append(
                Finding(
                    check=f"header:{name}",
                    severity=severity,
                    title=f"Missing {name}",
                    detail=why,
                    fix=fix,
                )
            )
            continue

        # a header that exists but says nothing useful is still a gap
        if name == "strict-transport-security" and "max-age=0" in value.replace(" ", ""):
            findings.append(
                Finding(
                    check=f"header:{name}",
                    severity="high",
                    title="HSTS is present but disabled",
                    detail=f"max-age=0 tells browsers to forget HSTS. Value: {value!r}",
                    fix="Strict-Transport-Security: max-age=31536000; includeSubDomains",
                )
            )
        if name == "content-security-policy" and "unsafe-inline" in value:
            findings.append(
                Finding(
                    check=f"header:{name}",
                    severity="low",
                    title="CSP allows inline scripts",
                    detail="'unsafe-inline' cancels most of CSP's protection against XSS.",
                    fix="Move inline script to files and use a nonce or hash instead.",
                )
            )

    # information disclosure — cheap to fix, always noticed by reviewers
    for leak in ("server", "x-powered-by"):
        if leak in lowered:
            findings.append(
                Finding(
                    check=f"disclosure:{leak}",
                    severity="info",
                    title=f"{leak} header reveals the stack",
                    detail=f"Value disclosed: {lowered[leak]!r}",
                    fix=f"Remove the {leak} header at the proxy, or set a generic value.",
                )
            )

    # CORS: wildcard plus credentials is the classic API mistake
    origin = lowered.get("access-control-allow-origin", "")
    credentials = lowered.get("access-control-allow-credentials", "").strip().lower()
    if origin.strip() == "*" and credentials == "true":
        findings.append(
            Finding(
                check="cors:wildcard-credentials",
                severity="high",
                title="CORS allows any origin with credentials",
                detail="Any site can read authenticated responses from your API. "
                       "The wildcard with credentials is also a browser error.",
                fix="Echo only an allow-list of exact origins; never '*' with credentials.",
            )
        )
    elif origin.strip() == "*":
        findings.append(
            Finding(
                check="cors:wildcard",
                severity="low",
                title="CORS is open to all origins",
                detail="Fine for a public read-only API, risky for anything authenticated.",
                fix="Restrict to known origins unless the endpoint is intentionally public.",
            )
        )

    return findings


def analyze_cookies(set_cookie_values: Iterable[str]) -> list[Finding]:
    """Check the flags on every Set-Cookie header."""
    findings: list[Finding] = []

    for raw in set_cookie_values:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        attributes = {p.split("=", 1)[0].strip().lower(): p for p in parts[1:]}

        if "secure" not in flags:
            findings.append(
                Finding(
                    check=f"cookie:{name}:secure",
                    severity="high",
                    title=f"Cookie '{name}' is not marked Secure",
                    detail="It will be sent over plain HTTP and can be captured on the wire.",
                    fix=f"Set-Cookie: {name}=...; Secure; HttpOnly; SameSite=Lax",
                )
            )
        if "httponly" not in flags:
            findings.append(
                Finding(
                    check=f"cookie:{name}:httponly",
                    severity="high",
                    title=f"Cookie '{name}' is readable by JavaScript",
                    detail="Any XSS on the site can steal the session directly.",
                    fix=f"Set-Cookie: {name}=...; HttpOnly",
                )
            )

        samesite = attributes.get("samesite", "").split("=", 1)[-1].strip().lower()
        if not samesite:
            findings.append(
                Finding(
                    check=f"cookie:{name}:samesite",
                    severity="medium",
                    title=f"Cookie '{name}' has no SameSite attribute",
                    detail="Without it, cross-site POSTs carry the cookie (CSRF).",
                    fix=f"Set-Cookie: {name}=...; SameSite=Lax  (Strict for auth cookies)",
                )
            )
        elif samesite == "none" and "secure" not in flags:
            findings.append(
                Finding(
                    check=f"cookie:{name}:samesite-none",
                    severity="high",
                    title=f"Cookie '{name}' says SameSite=None without Secure",
                    detail="Browsers reject it, and the fallback behaviour is inconsistent.",
                    fix="Add Secure, or use SameSite=Lax where cross-site sending isn't needed.",
                )
            )

    return findings


def analyze_transport(url: str) -> list[Finding]:
    """Scheme-level checks. No network access — just the URL you passed in."""
    findings: list[Finding] = []
    scheme = urllib.parse.urlparse(url).scheme.lower()

    if scheme != "https":
        findings.append(
            Finding(
                check="transport:scheme",
                severity="high",
                title="The endpoint is served over plain HTTP",
                detail="Credentials and tokens travel in clear text on every request.",
                fix="Serve over TLS and redirect HTTP to HTTPS with HSTS.",
            )
        )
    return findings


def grade(findings: list[Finding]) -> tuple[str, int]:
    """Return (letter, score). 100 minus weighted penalties, floored at 0."""
    score = max(0, 100 - sum(f.points for f in findings))
    if score >= 90:
        letter = "A"
    elif score >= 75:
        letter = "B"
    elif score >= 60:
        letter = "C"
    elif score >= 40:
        letter = "D"
    elif score >= 20:
        letter = "E"
    else:
        letter = "F"
    return letter, score


@dataclass(frozen=True)
class Response:
    """What we managed to observe from the wire."""

    url: str
    status: int
    headers: dict[str, str]
    cookies: tuple[str, ...]
    tls_version: str | None


def check_url(
    url: str,
    timeout: float = 10.0,
    ca_bundle: str | None = None,
    verify: bool = True,
) -> Response:
    """Fetch a URL and capture status, headers, cookies and TLS version.

    `ca_bundle` is for corporate proxies with their own root CA. `verify=False`
    exists for throwaway lab hosts only — the report will say so.
    """
    if verify:
        context = (
            ssl.create_default_context(cafile=ca_bundle)
            if ca_bundle
            else ssl.create_default_context()
        )
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    tls_version: str | None = None
    request = urllib.request.Request(
        url, headers={"User-Agent": "apicheck/1.0 (+security posture check)"}
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as resp:
            if resp.fp is not None and hasattr(resp.fp, "raw"):
                sock = getattr(resp.fp.raw, "_sock", None)
                if sock is not None and hasattr(sock, "version"):
                    tls_version = sock.version()
            headers = dict(resp.headers.items())
            status = resp.status
    except urllib.error.HTTPError as exc:  # 4xx/5xx still carries headers
        headers = dict(exc.headers.items()) if exc.headers else {}
        status = exc.code
        if exc.fp is not None and hasattr(exc.fp, "raw"):
            sock = getattr(exc.fp.raw, "_sock", None)
            if sock is not None and hasattr(sock, "version"):
                tls_version = sock.version()
    except (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, OSError) as exc:
        raise RuntimeError(f"could not reach {url}: {exc}") from exc

    cookies = [v for k, v in headers.items() if k.lower() == "set-cookie"]
    return Response(url=url, status=status, headers=headers,
                    cookies=tuple(cookies), tls_version=tls_version)


def build_report(
    url: str,
    status: int | None,
    headers: Mapping[str, str],
    cookies: Iterable[str],
    tls_version: str | None = None,
    verified: bool = True,
) -> dict:
    """Run every check and assemble a JSON-friendly report."""
    findings = [
        *analyze_transport(url),
        *analyze_headers(headers),
        *analyze_cookies(cookies),
    ]
    if not verified:
        findings.append(
            Finding(
                check="tls:unverified",
                severity="info",
                title="TLS verification was disabled for this run",
                detail="Certificate findings below are incomplete — rerun with a CA bundle.",
                fix="apicheck <url> --ca-bundle /path/to/corp-ca.pem",
            )
        )
    findings.sort(key=lambda f: (-f.points, f.check))
    letter, score = grade(findings)
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    return {
        "url": url,
        "status": status,
        "tls_version": tls_version,
        "tls_verified": verified,
        "grade": letter,
        "score": score,
        "counts": counts,
        "findings": [asdict(f) | {"points": f.points} for f in findings],
    }


def render_text(report: dict) -> str:
    """Human-readable output, ordered by severity."""
    lines = [
        f"apicheck — {report['url']}",
        f"status {report['status']} · {report['tls_version'] or 'no TLS'} "
        f"· grade {report['grade']} ({report['score']}/100)",
        "",
    ]

    if not report["findings"]:
        lines.append("No issues found by these checks. Run a manual review too.")
        return "\n".join(lines) + "\n"

    counts = report["counts"]
    lines.append(
        " · ".join(f"{counts[s]} {s}" for s in ("high", "medium", "low", "info")
                   if s in counts)
    )
    lines.append("")

    for index, finding in enumerate(report["findings"], start=1):
        lines += [
            f"{index}. [{finding['severity'].upper()}] {finding['title']}",
            f"   why: {finding['detail']}",
            f"   fix: {finding['fix']}",
            "",
        ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Grade the HTTP security posture of an endpoint you own."
    )
    parser.add_argument("url", help="target URL, e.g. https://api.example.com")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--ca-bundle", default=None,
                        help="PEM file with extra CAs (corporate proxy)")
    parser.add_argument("--insecure", action="store_true",
                        help="skip certificate verification (lab hosts only)")
    parser.add_argument("--json", dest="json_path", default=None,
                        help="write the full report as JSON")
    parser.add_argument("--quiet", action="store_true",
                        help="only print the grade line")
    args = parser.parse_args(argv)

    if not args.url.lower().startswith(("http://", "https://")):
        parser.error("url must start with http:// or https://")

    try:
        response = check_url(
            args.url,
            timeout=args.timeout,
            ca_bundle=args.ca_bundle,
            verify=not args.insecure,
        )
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            print(
                "hint: you are probably behind a proxy with its own root CA.\n"
                "      use --ca-bundle /path/to/corp-ca.pem, or --insecure for a lab host.",
                file=sys.stderr,
            )
        return 2

    if args.insecure:
        print("warning: TLS verification disabled — certificate findings are incomplete.",
              file=sys.stderr)

    report = build_report(
        url=response.url,
        status=response.status,
        headers=response.headers,
        cookies=response.cookies,
        tls_version=response.tls_version,
        verified=not args.insecure,
    )

    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
    if args.quiet:
        print(f"{report['grade']} {report['score']}/100")
    else:
        sys.stdout.write(render_text(report))

    return 0 if report["grade"] in {"A", "B"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
