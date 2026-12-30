# Purple Team OSINT Toolkit

A recon toolkit for **authorized** purple team exercises and attack-surface
management. Fourteen recon modules, a consolidated scored report, a visual
dashboard, and a methodology playbook.

> **Read first:** [`PURPLE_TEAM_OSINT_PLAYBOOK.md`](PURPLE_TEAM_OSINT_PLAYBOOK.md)
> for authorization requirements, the full methodology, and how findings
> map to blue-team detections. This README is the technical quickstart.

The toolkit is designed to be:

- **Auditable** — one CLI, no third-party runtime dependencies beyond
  `dnspython` (which is optional). All network calls are visible in the
  source.
- **Source-attributed** — every finding comes from a public, named
  service (WHOIS, BGPView, crt.sh, HaveIBeenPwned, Wayback CDX, GitHub
  Code Search, Shodan) and the report records which one.
- **Authorization-gated** — every invocation requires `--authorized`.
  The flag is a reminder, not a control: the real control is your
  rules-of-engagement document.

## Contents

| File | Purpose |
|---|---|
| `osint_recon.py` | CLI — 14 recon modules + the `full` orchestrator |
| `dashboard.html` | Visual viewer — drop any report JSON onto it, or open the standalone HTML the tool emits via `--html` |
| `PURPLE_TEAM_OSINT_PLAYBOOK.md` | Methodology, authorization checklist, red→blue mapping, active vs. passive lanes |
| `CHANGELOG.md` | Versioned release history |
| `requirements.txt` | The one optional dependency (`dnspython`) |
| `tests/test_offline.py` | 41 unit tests for parsing, normalization, and risk-scoring logic — no network needed |

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The tool runs without `dnspython` too — it just falls back to basic
A-record-only DNS resolution and skips DMARC lookups.

## Quickstart

```bash
python3 osint_recon.py --authorized \
    -o report.json \
    --html report.html \
    full example.com \
    --emails alice@example.com bob@example.com \
    --org-name "Example Corp"
```

That single command writes:

- `report.json` — the structured report
- `report.html` — a self-contained, single-file HTML report (the JSON is
  embedded; opens directly in any browser with no extra files needed)
- `dashboard.html` — a copy of the viewer, placed next to the JSON so
  you can drag-and-drop other JSON files into it later

Then either:

- open `report.html` directly in a browser, **or**
- open `dashboard.html` and drop `report.json` onto it

> **Flag ordering.** `--authorized`, `-o` and `--html` are *global*
> flags — they must appear **before** the subcommand name (`full`,
> `domain`, `portscan`, …). Module-specific flags like `--emails` or
> `--with-portscan` go **after** the subcommand. See the per-section
> examples below for the exact order.

## Targets

Every positional target argument accepts three forms:

| Form | Example | Notes |
|---|---|---|
| domain | `example.com` | All applicable modules run |
| URL | `https://example.com:8443/admin?x=y` | Scheme/port/path/query are stripped; the host is used |
| IPv4 / IPv6 | `203.0.113.10`, `::1`, `2606:4700:8d75::1` | Domain-only modules are skipped; the active portscan becomes useful |

```bash
# Domain — every applicable module
python3 osint_recon.py --authorized -o r.json full example.com

# URL form — same as above; the host is extracted
python3 osint_recon.py --authorized -o r.json full https://example.com/admin

# IP target — domain-only modules are skipped, IP-relevant ones run
python3 osint_recon.py --authorized -o r.json full 203.0.113.10

# IP target + active port scan (see "Active vs. passive" below)
python3 osint_recon.py --authorized -o r.json full 203.0.113.10 --with-portscan
```

## Modules

| Module | Needs a key? | Domain / IP / both | What it checks |
|---|---|---|---|
| `domain` | no | domain | WHOIS, DNS records, subdomains via certificate transparency (crt.sh) |
| `exposure` | no | domain | SPF / DMARC posture, cert-transparency email leaks, manual OSINT dork suggestions |
| `techstack` | no | both | HTTP response headers, server / framework banners, missing security headers |
| `tls` | no | both | Cert expiry, issuer, SANs, self-signed / weak-cipher flags |
| `buckets` | no | domain | Passive S3 / GCS / Azure bucket existence + public-listing check |
| `typosquat` | no | domain | Which common lookalike / typosquat domains are actually registered |
| `wayback` | no | domain | Historically archived admin / config / backup-looking paths (Wayback CDX) |
| `asn` | no | both | Network ownership (ASN) for resolved IPs, via BGPView |
| `jsfiles` | no | domain | Linked JS files scanned for hardcoded secret patterns (redacted output) |
| `breach` | `HIBP_API_KEY` | n/a | Supplied org emails checked against HaveIBeenPwned |
| `repos` | `GITHUB_TOKEN` (recommended) | domain | Public GitHub code referencing the domain + secret-like terms |
| `shodan` | `SHODAN_API_KEY` | both | Open ports / CVEs on resolved IPs — opt-in via `--with-shodan` |
| `censys` | `CENSYS_API_ID`, `CENSYS_API_SECRET` | both | Censys host/service metadata — opt-in via `--with-censys` |
| `portscan` | no | **IP only** | **Active** TCP-connect probe of a curated port list — opt-in via `--with-portscan` or `portscan` subcommand |

### Restricted container deployment

For an optional non-root, read-only Docker runtime with per-container outbound
filtering, see [deploy/EGRESS.md](deploy/EGRESS.md). The wrapper installs a
Docker `DOCKER-USER` policy before running the toolkit, allowing public DNS
and TCP 80/443 by default while blocking private/reserved IPv4 ranges and
other outbound ports. It does not change the host-wide OUTPUT policy.

The profile disables IPv6 and requires Docker's iptables `DOCKER-USER` chain.
Active port scanning needs an explicitly expanded TCP allowlist. Review the
deployment guide and firewall script before use.

### Outbound request safety

The JavaScript discovery module validates the homepage and each linked script
before fetching it. It rejects non-HTTP(S) URLs, embedded credentials, and
hostnames or IP literals resolving to loopback, private, link-local, multicast,
or other non-global address ranges. Redirect destinations are revalidated too.
Each connection resolves the hostname, rejects the complete answer set if any
address is non-public, and opens the socket to the validated numeric IP (not
the hostname). HTTPS still verifies the original hostname through SNI and
certificate checks. Proxy environment settings are disabled for this restricted
fetcher so a proxy cannot perform an independent DNS lookup. Network-level
outbound egress filtering remains recommended as defense in depth.

API calls log provider failures and HTTP 429 rate-limit responses without
printing API credentials. Censys is optional and only queries public IPs
resolved for the authorized target.

### Active vs. passive

Thirteen of the fourteen modules are **passive** — they only consume data
that's already published. `portscan` is the exception: it opens TCP
connections to the target. Concretely:

- TCP `connect()` only — no UDP, no raw SYN / scan-tool evasion tricks.
- A single `HEAD /` request is sent on HTTP-shaped ports (80, 443, 8080,
  8443, etc.) to capture the server banner; nothing else is transmitted.
- No authentication, no payload beyond that HEAD request, no exploit
  attempts.

It is **opt-in** (never runs unless you pass `--with-portscan` to `full`
or invoke the `portscan` subcommand), **IP-only** (rejects domain
names), and **rate-limited** by default (32 parallel, 2s timeout — both
configurable).

> **Authorization reminder.** If your rules-of-engagement say "passive
> only", do not run `portscan`. Treat any system you haven't been told
> to probe as off-limits. See the playbook §2b for the rationale.

### Running a single module

```bash
python3 osint_recon.py --authorized -o out.json <module> <target> [flags]
```

Every module accepts the same global flags and the same target forms:

```bash
python3 osint_recon.py --authorized -o tls.json tls example.com
python3 osint_recon.py --authorized -o ps.json portscan 203.0.113.10 --ports 22,80,443,3389
python3 osint_recon.py --authorized -o ts.json tls https://example.com:8443 --port 8443
```

### Global flags

All global flags go **before** the subcommand name:

| Flag | Description |
|---|---|
| `--authorized` | Required. Confirms you own the target or have written authorization to assess it. |
| `-o`, `--output PATH` | Write JSON report to this path. |
| `--html PATH` | Also write a self-contained HTML report to this path (auto-loads in browser) and bundle a `dashboard.html` copy next to it. |
| `--csv PATH` | Export scored findings with severity, confidence, evidence type and detail to CSV. |
| `--sarif PATH` | Export findings in SARIF 2.1.0 for compatible security tooling. |

## Output formats

### JSON

Always available via `-o`. The shape is:

```json
{
  "target": "example.com",
  "target_kind": "domain",
  "generated_at": "2026-09-03T09:54:07+00:00",
  "domain":  { "whois": {...}, "dns": {...}, "subdomains": {...} },
  "exposure": { "spf": {...}, "dmarc": {...}, "cert_leaked_emails": [...], "manual_dork_suggestions": [...] },
  "breach":  { "results": { "alice@example.com": {"breached": true, "breaches": ["..."]} } },
  "techstack": { "reachable": true, "banners": {...}, "missing_security_headers": [...] },
  "tls":      { "available": true, "subject": "...", "issuer": "...", "not_after": "...", "days_until_expiry": 42, "subject_alt_names": [...], "issues": [] },
  "buckets":  { "findings": [{"provider": "s3", "name": "example-backup", "status": "exists", "publicly_listable": true}] },
  "repos":    { "hits": [...] },
  "wayback":  { "total_archived_urls": 1234, "interesting": [...] },
  "typosquat":{ "checked": 60, "registered": [...] },
  "asn":      { "results": { "1.2.3.4": {"prefixes": [{"prefix": "1.2.3.0/24", "asn": 13335, "name": "CLOUDFLARENET", "country": "US"}]} } },
  "jsfiles":  { "reachable": true, "files_scanned": 8, "findings": [...] },
  "shodan":   { "results": { "1.2.3.4": {"ports": [80, 443], "vulns": ["CVE-..."]} } },
  "portscan": { "target": "203.0.113.10", "ports_probed": 83, "open_ports": [{"port": 22, "service_hint": "ssh", "risky": true, "banner": null}], "open_count": 1, "risky_open_count": 1 },
  "_skipped_modules": ["domain", "exposure", ...],
  "risk_summary": { "score": 50, "findings": [{"severity": "high", "title": "...", "detail": "..."}] }
}
```

When `full` is run against an IP literal, the keys for domain-only
modules are still present but contain a `{"note": "Skipped: ..."}`
payload, and `_skipped_modules` lists which ones were skipped so the
dashboard can surface that.

### HTML — two options

| Option | What you get |
|---|---|
| `--html PATH` | A single self-contained `.html` file with the JSON embedded. Open it directly — no other files required. A copy of `dashboard.html` is also written next to it for future drag-and-drop use. |
| Drag JSON onto `dashboard.html` | The viewer reads the file locally in your browser — nothing is uploaded anywhere. |

The dashboard has 12 tabs:

1. **Risk Summary** — composite score + sorted findings (with a banner
   when target is an IP)
2. **Domain & DNS** — WHOIS, DNS records, certificate-transparency subdomains
3. **Exposure** — SPF / DMARC, leaked cert emails, manual dork suggestions
4. **Breach Check** — HIBP results per address
5. **Tech & TLS** — HTTP banners, missing headers, certificate details
6. **Cloud & Repos** — S3 / GCS / Azure buckets, GitHub hits
7. **Wayback** — historically archived sensitive-looking paths
8. **Typosquats** — registered lookalike domains
9. **ASN / Network** — network ownership per resolved IP
10. **JS Secrets** — redacted secret-pattern hits in linked JS files
11. **Shodan** — open ports and CVEs (when keyed)
12. **Port Scan (active)** — TCP-connect probe results (when run)

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

73 tests. None touch the network. They cover:

- bucket-name and typosquat generation
- secret-pattern detection and redaction
- SPF parsing
- risk-summary scoring (including the new portscan contribution)
- strict target, email and port validation
- SSRF/DNS-rebinding and redirect regression coverage
- API retry/backoff and structured logging
- portscan metadata (curated port list, service hints, risky subset)
- HTML output embedding

## Security engineering and maintenance

Check the installed CLI version with `python3 osint_recon.py --version`. For machine-readable operational logs, set `LOG_FORMAT=json`; use `LOG_LEVEL=INFO` to enable informational messages.

- **Target validation:** CLI targets must be valid fully-qualified domains, IP literals, or HTTP(S) URLs. Credentials, unsupported schemes, malformed ports, control characters, and malformed host labels are rejected before modules run. Email and TCP port inputs are validated as well.
- **SSRF defenses:** outbound HTTP(S) destinations are restricted to public IP addresses, DNS answers are pinned at connect time, and redirects are validated before following.
- **API resilience:** transient HTTP 429/5xx and transport failures use bounded exponential backoff; non-transient HTTP errors fail immediately. The numeric `Retry-After` header is honored up to a 10-second cap.
- **Structured logs:** set `LOG_FORMAT=json` for JSON Lines logs and `LOG_LEVEL=INFO` (or DEBUG/WARNING/ERROR/CRITICAL) to control verbosity. Logs avoid including request bodies or credentials.
- **Automated checks:** GitHub Actions runs offline tests, branch coverage reporting, dependency auditing with `pip-audit`, and full-history secret scanning with Gitleaks. Dependabot checks Python and GitHub Actions dependencies weekly.
- **Release process:** the `VERSION` file is the canonical version. The CLI exposes `--version`; publishing a matching `vVERSION` tag creates a GitHub release with generated notes.

To report coverage locally, install `coverage` and run:

```bash
python -m pip install coverage
coverage run --branch -m unittest discover -s tests -v
coverage report --show-missing
```

To publish a release, update `VERSION`, commit the change, create and push a matching tag (for example `v0.2.0`), and let the Release workflow publish the GitHub release.

## What this tool deliberately does not do

- No active exploitation, brute forcing, or login attempts — see the
  playbook's "Extending the tool" section for where the passive/active
  line sits. `portscan` is the single intentional exception and is
  opt-in.
- No automated scraping of social media or other platforms whose ToS
  prohibits it — the `exposure` module gives you manual search
  suggestions instead.
- Secret-looking matches (`repos`, `jsfiles`) are always reported as
  file / location + redacted match only. The tool never reconstructs or
  prints a usable credential.

## Environment / API keys

| Variable | Used by | Effect when unset |
|---|---|---|
| `HIBP_API_KEY` | `breach` | Module runs but the report contains `{"note": "Set HIBP_API_KEY ..."}` and no results |
| `GITHUB_TOKEN` | `repos` | Module runs but GitHub's unauthenticated rate limit (~10 req/min) is severely restrictive |
| `SHODAN_API_KEY` | `shodan` / `--with-shodan` | Module runs but the report contains `{"note": "Set SHODAN_API_KEY ..."}` |

| `CENSYS_API_ID`, `CENSYS_API_SECRET` | `censys` / `--with-censys` | Module reports that credentials are required and skips the lookup |

No other credentials are required.