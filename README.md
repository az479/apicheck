# apicheck

![tests](https://github.com/az479/apicheck/actions/workflows/tests.yml/badge.svg)

**Grade the HTTP security posture of an API endpoint in one command.**

Point it at a URL. It reads the response headers, the cookie flags and the transport, then gives the endpoint an A–F grade and a list of findings — each with the reason it matters and the exact header to send.

Pure Python standard library. No dependencies.

> Use it on systems you own or have written permission to test. It sends one `GET` and reads what comes back.

---

## Why this exists

Scanner output like *"missing security header"* is a checklist, not a fix. The questions a developer actually has are: does this matter for my app, and what do I paste into Nginx?

Every finding here carries `why` and `fix` for exactly that reason, and the grade gives a non-technical founder one number to track between audits.

---

## Demo

```
$ python apicheck.py https://example.com
```

```
apicheck — https://example.com
status 200 · TLSv1.3 · grade D (55/100)

1 high · 3 medium · 2 low · 2 info

1. [HIGH] Missing strict-transport-security
   why: Without HSTS a single plain-HTTP request leaks tokens or a session cookie.
   fix: Strict-Transport-Security: max-age=31536000; includeSubDomains

2. [MEDIUM] Missing content-security-policy
   why: CSP is the last line of defence when output escaping misses something.
   fix: Content-Security-Policy: default-src 'none'; frame-ancestors 'none'

3. [MEDIUM] Missing x-content-type-options
   why: Without nosniff, browsers may execute an uploaded file as a script.
   fix: X-Content-Type-Options: nosniff
...
```

Exit code is `0` for grade A/B and `1` otherwise — drop it straight into CI.

---

## Usage

```
python apicheck.py URL [options]

  --timeout SECONDS     request timeout (default 10)
  --json report.json    full report as JSON
  --quiet               print only "A 100/100"
  --ca-bundle PATH      extra CA for corporate proxies
  --insecure            skip certificate verification (lab hosts only)
```

---

## What gets checked

| Check | Severity | Why it's here |
| --- | --- | --- |
| Missing `Strict-Transport-Security` | high | one plain-HTTP request leaks the token |
| `HSTS: max-age=0` | high | present but actively disabled |
| Missing `Content-Security-Policy` | medium | last line of defence against XSS |
| CSP with `'unsafe-inline'` | low | cancels most of CSP's value |
| Missing `X-Content-Type-Options` | medium | uploaded file executed as script |
| Missing `X-Frame-Options` | medium | clickjacking |
| Missing `Referrer-Policy` | low | URL tokens leak via `Referer` |
| Missing `Permissions-Policy` | low | unneeded browser features stay on |
| `Access-Control-Allow-Origin: *` **with** credentials | high | any site reads authenticated responses |
| `Access-Control-Allow-Origin: *` | low | fine for public reads, risky otherwise |
| Cookie without `Secure` | high | session travels over plain HTTP |
| Cookie without `HttpOnly` | high | any XSS steals the session |
| Cookie without `SameSite` | medium | CSRF |
| `SameSite=None` without `Secure` | high | inconsistent browser behaviour |
| `Server` / `X-Powered-By` present | info | free reconnaissance for an attacker |
| Plain `http://` URL | high | everything is in clear text |

Grading: start at 100, subtract 15/8/3 per high/medium/low. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, E ≥ 20, F below.

---

## Design decisions

**Findings are data, not strings.** `Finding` is a frozen dataclass with `severity`, `detail` and `fix`, so the same object renders to text, JSON, or a CI annotation. A scan that can only print is a script; this is a library with a CLI on top.

**Body never read.** It judges the response envelope, not the application — that keeps it fast, safe to run in CI, and honest about its scope. It will not find your IDOR; that needs a human with a proxy.

**`--insecure` is loud.** Behind a corporate proxy the chain won't verify. Rather than silently disabling TLS checks, the report gains an explicit "TLS verification was disabled" finding, so nobody mistakes a clean result for a verified one.

**Severity is weighted, not counted.** A missing HSTS header and a missing `Permissions-Policy` are not the same problem; a flat "4 issues" count hides that.

---

## Tests

```
python -m unittest discover -s tests -t . -v
```

24 tests. All network-free: the analysers are pure functions over header dicts, so the suite runs in 4 ms and never flakes on someone's DNS.

---

## What it doesn't do

- **Doesn't test business logic** — no IDOR, no auth bypass, no rate-limit probing.
- **Doesn't parse the body** — no CORS preflight simulation, no JS analysis.
- **Doesn't crawl** — one URL per run.
- **One request per run** — a WAF that serves a different header set on the skill's second request won't be noticed.

For those, put a human with Burp Suite in front of it. This tool's job is to make the mechanical 80% visible in three seconds so the human spends their time on the 20% that pays.

## License

MIT
