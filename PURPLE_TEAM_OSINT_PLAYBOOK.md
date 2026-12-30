# Purple Team OSINT Playbook

A methodology for using open-source intelligence (OSINT) to drive purple
team exercises: red-side recon feeds blue-side detection engineering, and
both sides work from the same evidence.

This playbook pairs with two tools in this kit:
- `osint_recon.py` — recon CLI (domain, exposure, breach, full, plus an
  active `portscan` module — see §2b)
- `dashboard.html` — loads a report JSON and renders it visually; or
  write a self-contained HTML report with `--html`

---

## 1. Scope and authorization first

Before any lookup runs:

1. Get written authorization identifying the exact domains, IP ranges,
   and email addresses in scope. Passive OSINT still needs sign-off —
   "it's public data" is not a substitute for a signed rules-of-engagement
   (RoE) document.
2. Confirm legal/compliance has cleared any third-party API use (e.g.
   HaveIBeenPwned) against your data-handling policies.
3. Set a review date — attack surfaces change. A dossier from six months
   ago is a historical record, not a current state.
4. `osint_recon.py` will refuse to run without `--authorized`. That flag
   is a reminder, not a control — the real control is your RoE.

## 2. The passive OSINT lanes

| Lane | What it answers | Tool module | Credentials needed |
|---|---|---|---|
| Domain & DNS | What infrastructure is publicly attached to this domain? | `domain` | none |
| Exposure | Is email spoofable? Did anything leak into public metadata? | `exposure` | none |
| Tech stack | What server/framework is exposed, and are basic security headers set? | `techstack` | none |
| TLS posture | Is the cert expiring soon, self-signed, or on a weak cipher? | `tls` | none |
| Breach | Do our people's org emails show up in known breach dumps? | `breach` | `HIBP_API_KEY` |
| Cloud buckets | Do predictable S3/GCS/Azure bucket names exist and allow public listing? | `buckets` | none |
| Public repos | Do public GitHub repos reference this domain alongside secret-like strings? | `repos` | `GITHUB_TOKEN` (recommended) |
| Historical paths | Did old admin panels, `.git`, `.env`, or backups ever get archived? | `wayback` | none |
| Lookalike domains | Are common typosquat/homoglyph variants of our domain actually registered? | `typosquat` | none |
| Network ownership | Whose ASN/network block are our resolved IPs actually sitting in? | `asn` | none |
| JS secret exposure | Do our own linked JS files contain hardcoded keys/tokens? | `jsfiles` | none |
| Exposed services | What ports/banners/CVEs show up on the domain's resolved IPs? | `shodan` (opt-in) | `SHODAN_API_KEY` |
| Host intelligence | What host and service metadata is indexed for the target's public IPs? | `censys` (opt-in) | `CENSYS_API_ID`, `CENSYS_API_SECRET` |
| **Active port scan** | Are any well-known services (SSH/RDP/DB/cache/admin) listening on a host we own? | `portscan` (opt-in, **active**) | none |
| Human/manual | What can a search engine or LinkedIn's own search surface? | manual dorks (see §5) | none |

## 2b. The active lane: `portscan`

`portscan` is the only module in this kit that is **active** rather
than passive. It performs a TCP `connect()` against a curated set of
common service ports on a target host and, for HTTP-shaped ports, sends
a single `HEAD /` request to capture the server banner. It does not
authenticate, does not send payloads beyond that, does no UDP, and does
no raw-packet SYN scan.

This is outside the tool's passive-only mission and is therefore:

- **opt-in** — never runs unless you pass `--with-portscan` to `full`,
  or invoke the `portscan` subcommand directly;
- **IP-only** — domain-name modules reject IP targets, and `portscan`
  rejects domain names;
- **rate-limited** — defaults to 32 parallel probes with a 2-second
  per-port timeout (configurable via `--concurrency` and `--timeout`);
- **explicit in the report** — the dashboard highlights a "12 · Port
  Scan (active)" tab and shows the count of high-risk open ports as a
  high-severity risk finding.

Use it only against hosts you own or are explicitly authorized to
probe. If your RoE is "passive only", do not run this module.

Run domain, exposure, techstack, tls, buckets, and wayback first — they're
fully passive and need no credentials. Breach and repos checks are more
useful with API credentials (HIBP and GitHub both rate-limit
unauthenticated requests heavily). Shodan is opt-in (`--with-shodan` on
the `full` command) since it's the one lane that reflects a third party's
active scanning of your IPs, not your own passive lookup. The human/manual
lane is deliberately **not automated** — see §5 for why.

A note on the `buckets` module: it only checks whether a predictable
bucket name exists and whether its root is publicly listable (an HTTP
status + a listing-format check). It never enumerates, downloads, or
prints object names or contents — if you find an open bucket, treat that
finding itself as sensitive and route it straight to the asset owner
rather than browsing further.

A note on the `repos` module: it reports repo/file locations only, never
the matched text. Treat every hit as "needs a human to look," not a
confirmed leak — plenty of matches will be false positives (docs,
examples, test fixtures).

A note on the `jsfiles` module: same principle — it reports a pattern
type and a redacted match (first/last few characters only) per hit,
never the full string. If a hit turns out to be real, rotate the
credential through your normal process; don't paste the redacted
fragment into a ticket and assume that's enough context — pull the live
file yourself to confirm.

A note on the `typosquat` module: a registered lookalike domain is not
automatically malicious — plenty are defensive registrations by the
brand itself, parked pages, or unrelated third parties. Treat it as a
lead: check whether it has MX records (mail-capable = phishing-ready),
a certificate, or content mimicking your site before escalating.

## 3. Step-by-step workflow

```bash
# 1. Passive domain + DNS + certificate-transparency subdomain sweep
python3 osint_recon.py domain example.com --authorized -o domain.json

# 2. Mail-spoofing posture + cert metadata leakage + dork suggestions
python3 osint_recon.py exposure example.com --authorized -o exposure.json

# 3. Breach exposure for a specific, authorized list of org addresses
export HIBP_API_KEY=xxxx
python3 osint_recon.py breach example.com --authorized \
    --emails alice@example.com bob@example.com -o breach.json

# 4. Individual lanes for tech stack, TLS, cloud buckets, public repos,
#    and historical (Wayback) exposure
python3 osint_recon.py techstack example.com --authorized -o techstack.json
python3 osint_recon.py tls example.com --authorized -o tls.json
python3 osint_recon.py buckets example.com --authorized --org-name "Example Corp" -o buckets.json
export GITHUB_TOKEN=ghp_xxxx   # recommended — unauthenticated search is heavily rate-limited
python3 osint_recon.py repos example.com --authorized -o repos.json
python3 osint_recon.py wayback example.com --authorized -o wayback.json

# 5. Or run everything at once and get one consolidated, scored report
export HIBP_API_KEY=xxxx
export GITHUB_TOKEN=ghp_xxxx
python3 osint_recon.py full example.com --authorized \
    --emails alice@example.com bob@example.com \
    --org-name "Example Corp" \
    -o report.json

# Optional: also enrich resolved IPs via Shodan (needs SHODAN_API_KEY)
python3 osint_recon.py full example.com --authorized --with-shodan -o report.json
```

Then open `dashboard.html` in a browser and load `report.json` (or any
of the individual module files — the dashboard renders whatever sections
are present). Nothing is uploaded; the file is read locally via the
browser's File API.

## 4. Turning findings into purple team value

The point of purple teaming is the hand-off between offense and defense.
For every finding in the risk summary, run this loop:

1. **Red interprets**: what would an attacker actually do with this?
   (e.g., a wide-open SPF record → spoof a phishing email as
   billing@example.com)
2. **Red simulates** (in a separate, explicitly-scoped exercise): send a
   controlled test through the identified weakness.
3. **Blue checks visibility**: did the SIEM/EDR/mail gateway generate an
   alert? If not, that's the real finding — not the OSINT fact itself.
4. **Both sides close the loop**: write the detection rule or config fix,
   then re-run the relevant `osint_recon.py` module to confirm the
   exposure is gone.

A sample mapping:

| OSINT finding | Attacker use | Detection to validate |
|---|---|---|
| SPF `+all` or missing | Domain spoofing in phishing | Mail gateway spoof/SPF-fail alerting |
| DMARC `p=none` | Spoofed mail is delivered, not quarantined | DMARC aggregate report review process exists |
| Large/forgotten subdomain footprint | Old staging/dev host = weak entry point | Asset inventory catches unmanaged hosts |
| Email in breach dump | Credential stuffing / password reuse | MFA enforced; breached-password screening on SSO |
| Emails in cert metadata | Target list for phishing pretexting | Awareness training references realistic pretexts |
| Missing security headers | Clickjacking, XSS, MIME-sniffing attacks | WAF/CDN config enforces headers; regression test on deploy |
| TLS cert expiring soon / self-signed | Outage risk; MITM opportunity if self-signed is unexpected | Cert expiry monitoring/alerting exists |
| Publicly listable cloud bucket | Direct data exposure, no exploit needed | CSPM/cloud config scanning catches public buckets before OSINT does |
| Secret-like string in public repo | Direct credential compromise | Pre-commit secret scanning + git history scrubbing; key rotation runbook |
| Sensitive path in Wayback history | Reveals old admin/API routes that may still work | Decommissioned endpoints actually return 404, not a working (if outdated) app |
| Open port / CVE flagged on IP | Direct exploitation path | Vuln management SLA; EDR/IDS coverage on that host |
| Registered typosquat domain (esp. with MX) | Phishing infrastructure already stood up | Brand-monitoring/takedown process exists and is actually used |
| Secret pattern in linked JS file | Anyone can read your source-visible frontend | Secrets never ship client-side; server-side proxy for third-party API calls |

## 5. Why the human/OSINT lane isn't automated

`osint_recon.py` prints manual search-query *suggestions* instead of
scraping LinkedIn, X, or other platforms directly. Reasons:

- Automated scraping of most social platforms violates their terms of
  service, independent of what your own RoE says.
- Bulk-harvesting employee personal profiles quickly crosses from
  "attack surface mapping" into building dossiers on individuals, which
  raises harassment/doxing risk if the output ever leaks or is misused.
- The defensible version of this lane is: an analyst manually runs a
  search inside the platform's own search bar, looks at what's already
  public, and stops there. That's what the suggested dork list is for.

If your engagement genuinely needs deeper social-media OSINT (e.g. a
red-team phishing pretext exercise), treat that as its own scoped,
individually-authorized activity with its own legal review — not a
default feature of a recon script.

## 6. Reporting checklist

- [ ] RoE reference and authorization date included in the report header
- [ ] Scope (domains/emails) matches what was actually authorized
- [ ] Each finding has a severity, a plain-language "so what," and an owner
- [ ] Detection gaps (not just exposures) are called out explicitly
- [ ] Re-test date scheduled for after remediation
- [ ] Report distribution restricted (this document is sensitive by nature)

## 7. Extending the tool

`osint_recon.py` is intentionally modular. Reasonable further additions
that stay in the "passive, source-attributed" lane:
- Censys integration alongside Shodan for a second exposed-service view
- Running the `tls` module against every subdomain the `domain` module
  discovers, not just the apex domain
- Pastebin/paste-site monitoring APIs (where a legitimate API exists —
  avoid scraping paste sites directly, since most prohibit it)
- Slack/Discord invite-link discovery via search engines (manual dork,
  not automated — same reasoning as §5)

Anything that starts *interacting* with discovered systems beyond a
single read-only request (port scanning live hosts, brute-forcing bucket
*contents*, attempting logins, fuzzing endpoints found via Wayback)
moves out of passive OSINT and into active testing — that needs its own,
narrower authorization and should live in a separate tool/phase.
