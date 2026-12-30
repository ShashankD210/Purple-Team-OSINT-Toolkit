# Changelog

Notable changes to the Purple Team OSINT Toolkit are documented here.

## [0.2.0] - 2026-12-30

### Security
- Validate target domains, URLs, IP literals, email addresses, TLS ports, and port-scan options before use.
- Route target-driven HTTP, TLS, and TCP connections through public-address validation and pinned destination connections.
- Reject private or mixed public/private DNS answers and unsafe redirect destinations.
- Retry transient HTTP failures with bounded backoff and support numeric `Retry-After` values.

### Operations and quality
- Add optional JSON structured logging.
- Add regression coverage for input validation, SSRF, redirects, retries, and dashboard accessibility.
- Add CI branch-coverage reporting, dependency auditing, full-history secret scanning, and weekly Dependabot updates.
- Add a canonical `VERSION` file, CLI `--version`, and a tag-driven GitHub release workflow.

### Dashboard and documentation
- Improve keyboard navigation and ARIA semantics for report tabs and file selection.
- Correct the documented module inventory and add safer virtual-environment installation guidance.
- Document the Censys module and its required credentials.
- Remove a previously tracked Python bytecode artifact.
