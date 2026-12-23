# HTTP Security Headers Checker

> Safe use: scan only systems you own or have permission to test.

A small, dependency-free Python CLI tool (standard library only) that
fetches a site's response headers and grades it on the security headers
that matter most, with a concrete fix for every gap it finds.

It reads headers only. It never submits forms, never follows a login,
and never sends credentials, so it is safe to point at a site you have
permission to audit.

## Demo

![Terminal demo: grading https://example.com, score 0/100 with a fix for every missing header](docs/demo.png)

Actual run against `https://example.com` (23 Dec 2026). The example
domain sets no security headers, so every check fails and every gap
gets a fix:

```text
$ python3 http_headers_checker.py https://example.com
URL:    https://example.com
Status: 200
Score:  0/100 (grade F)
Checks:
  - [FAIL] Strict-Transport-Security (0/20) Missing
      Fix: Add: Strict-Transport-Security: max-age=31536000; includeSubDomains
  - [FAIL] Content-Security-Policy (0/20) Missing
      Fix: Add a Content-Security-Policy that allow-lists script, style, and connect sources instead of '*'.
  - [FAIL] X-Frame-Options (0/20) Missing
      Fix: Add: X-Frame-Options: DENY (or SAMEORIGIN), or a CSP frame-ancestors directive.
  - [FAIL] X-Content-Type-Options (0/15) Missing
      Fix: Add: X-Content-Type-Options: nosniff
  - [FAIL] Referrer-Policy (0/15) Missing
      Fix: Add: Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for maximum privacy).
  - [FAIL] Permissions-Policy (0/10) Missing
      Fix: Add: Permissions-Policy: camera=(), microphone=(), geolocation=() (plus any feature the site truly uses).
```

## Run it

```bash
# Grade a site (include https://)
python3 http_headers_checker.py https://example.com

# Machine-readable output for lab reports and scripts
python3 http_headers_checker.py https://example.com --json
```

### SARIF output

```bash
python3 http_headers_checker.py https://example.com --sarif > results.sarif
```

Emits SARIF 2.1.0 for GitHub code scanning or any SARIF viewer. FAIL checks map to SARIF level `error`, WARN to `warning`, and INFO disclosures to `note` (PASS checks produce no result); exit codes are unchanged.

## What it checks

This is a web security tool. The checks map to the OWASP Application
Security Verification Standard (ASVS) 4.0.3, section 14.4 (HTTP
Security Headers), plus the OWASP Secure Headers guidance where ASVS
has no direct requirement:

| Header | Points | What a good value looks like | OWASP mapping |
|--------|--------|------------------------------|---------------|
| Strict-Transport-Security | 20 | `max-age=31536000; includeSubDomains` | ASVS 14.4.5 |
| Content-Security-Policy | 20 | An allow-list policy, no `unsafe-inline` / `unsafe-eval` | ASVS 14.4.3 |
| X-Frame-Options | 20 | `DENY` or `SAMEORIGIN` (a CSP `frame-ancestors` directive also counts) | ASVS 14.4.7 |
| X-Content-Type-Options | 15 | `nosniff` | ASVS 14.4.4 |
| Referrer-Policy | 15 | `strict-origin-when-cross-origin` (not `unsafe-url`) | ASVS 14.4.6 |
| Permissions-Policy | 10 | Unused powerful features disabled, e.g. `camera=(), microphone=()` | OWASP Secure Headers guidance (no direct ASVS 4.0.3 requirement) |

Version-disclosing `Server` and `X-Powered-By` headers are reported as
INFO only (ASVS 14.3.3, unintended security disclosure): they cost no
points, but they hand an attacker free reconnaissance.

Scope notes, so the mapping stays honest:

- The HSTS check requires `max-age` of at least one year (31536000),
  which is stricter than the ASVS 14.4.5 example value.
- ASVS 14.4.1 (Content-Type with a safe charset) and 14.4.2
  (Content-Disposition on API responses) are not checked by this tool.

Each check is PASS, WARN (present but weak, partial points), or FAIL
(missing, zero points). Scores map to grades: 90+ = A, 75-89 = B,
60-74 = C, 40-59 = D, below 40 = F.

Four worked examples (perfect, bare, half-configured, weak) are in
`examples.txt`, generated offline by `generate_examples.py`.

## Tests

```bash
python3 test_checker.py
```

20 self-check tests, all offline: full and empty header sets, weak
values (short HSTS, `unsafe-inline` CSP, `unsafe-url` referrer),
`frame-ancestors` covering a missing `X-Frame-Options`, case-insensitive
header names, INFO-only disclosures, grade boundaries, and a mocked
HEAD fetch. 20/20 pass. A GitHub Actions workflow
(`.github/workflows/tests.yml`) runs the same suite on Python 3.11
and 3.12.

## Files

- `http_headers_checker.py` - the checker (CLI + importable `evaluate()`).
- `examples.txt` - four worked examples, generated offline.
- `generate_examples.py` - regenerates `examples.txt` with no network.
- `test_checker.py` - offline self-checks.
- `docs/demo.png` - terminal screenshot of the demo above.

## Limitations

A good grade here is not a secure site: headers are one layer, and this
tool does not test the application itself (injection, authentication,
access control), the TLS configuration, or whether a CSP is actually
strict enough for the site's real scripts. It also trusts the headers
of whatever URL it is pointed at, so only audit sites you own or have
permission to test, and re-check after every deployment: headers are
easy to lose in a server migration.

## Security and contributing

See [SECURITY.md](SECURITY.md) for reporting a vulnerability and
[CONTRIBUTING.md](CONTRIBUTING.md) for contributing.

## Security practices

- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), by email to info@cyberlegends.org. Please do not open a public issue for a security report.
- No secrets, API keys, tokens or credentials are committed to this repository. Use environment variables or a local secrets store for any credentials your own deployment needs.
- Dependencies are kept minimal to reduce supply-chain risk.
- Tests are run before a release is tagged.
- Responsible use only: run this tool only against systems you own or have explicit written permission to test.

## License

MIT. See [LICENSE](LICENSE).
