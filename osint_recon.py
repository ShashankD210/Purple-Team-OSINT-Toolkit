#!/usr/bin/env python3
"""
Purple Team OSINT Recon Tool
============================

Passive, source-attributed reconnaissance for AUTHORIZED purple team
exercises and attack-surface management. Every module only touches
public infrastructure metadata (DNS, certificate transparency, WHOIS)
or opt-in breach-lookup APIs you supply credentials for. It does not
scrape social media, personal profiles, or any site's private data,
and it will not run without an explicit authorization flag.

Modules
-------
  domain     WHOIS + DNS records + subdomain enumeration (crt.sh)
  exposure   SPF/DMARC posture, cert-transparency email leakage,
             manual OSINT dork suggestions (no automated scraping)
  breach     Checks a supplied list of org email addresses against the
             HaveIBeenPwned API (requires HIBP_API_KEY env var)
  techstack  HTTP response headers, server banners, missing security
             headers (HSTS, CSP, X-Frame-Options, etc.)
  tls        Certificate expiry, issuer, subject-alt-names, self-signed
             detection
  buckets    Passive existence/public-listing check for common S3 / GCS /
             Azure Blob bucket name patterns derived from the org name
  repos      GitHub code search for domain-referencing secrets/config
             leaked in public repos (flags hits, never prints secret
             values) — requires GITHUB_TOKEN for a useful rate limit
  wayback    Wayback Machine CDX lookup for historically archived paths
             (admin panels, .git, .env, backups, API routes)
  shodan     Open ports / service banners for the domain's resolved IPs
             (requires SHODAN_API_KEY env var)
  typosquat  Generates common typosquat/lookalike domains and checks
             which ones are actually registered (passive DNS only)
  asn        ASN / network ownership lookup for the domain's resolved
             IPs via the public BGPView API
  jsfiles    Fetches the homepage, finds linked JS files, and scans them
             for likely hardcoded secret patterns (redacted in output —
             flags matches, never prints the secret value)
  full       Runs domain, exposure, breach, techstack, tls, buckets,
             repos, wayback, typosquat, asn and jsfiles, and writes one
             consolidated, scored report (shodan is opt-in — see
             --with-shodan)

Output is a single JSON report that can be loaded directly into
dashboard.html for a visual read-out.

Usage
-----
  export HIBP_API_KEY=xxxx        # only needed for the breach module
  export GITHUB_TOKEN=ghp_xxxx    # optional, raises repos module rate limit
  export SHODAN_API_KEY=xxxx      # only needed for --with-shodan
  python3 osint_recon.py full example.com --authorized \
      --emails alice@example.com bob@example.com \
      --org-name "Example Corp" \
      -o report.json

Legal / ethical note
---------------------
Only run this against domains and email addresses you own or have
written authorization to assess. Passive OSINT is still subject to
your organization's rules of engagement and local law.
"""

import argparse
import base64
import csv
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timezone

try:
    import dns.resolver  # dnspython
    HAVE_DNSPYTHON = True
except ImportError:
    HAVE_DNSPYTHON = False

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
GITHUB_SEARCH_URL = "https://api.github.com/search/code?q={query}&per_page=20"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}?key={key}"
WAYBACK_CDX_URL = (
    "https://web.archive.org/cdx/search/cdx"
    "?url={domain}/*&output=json&fl=original,timestamp&collapse=urlkey&limit=500"
)
BGPVIEW_IP_URL = "https://api.bgpview.io/ip/{ip}"
CENSYS_HOST_URL = "https://api.platform.censys.io/v2/hosts/{ip}"
LOGGER = logging.getLogger("purple_team_osint")
try:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION"), encoding="utf-8") as _version_file:
        __version__ = _version_file.read().strip()
except OSError:
    __version__ = "0.2.0"

SECRET_PATTERNS = {
    "aws_access_key_id": re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    "stripe_live_key": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    "generic_bearer_token": re.compile(r"Bearer\s+[A-Za-z0-9\-_\.]{20,}"),
    "generic_secret_assignment": re.compile(
        r"(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][0-9A-Za-z\-_]{16,}['\"]",
        re.IGNORECASE,
    ),
}

TYPOSQUAT_TLD_SWAPS = ["net", "org", "co", "io", "info"]
KEYBOARD_ADJACENT = {
    "a": "qsz", "b": "vghn", "c": "xdfv", "d": "serfcx", "e": "wsdr",
    "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb", "i": "ujko", "j": "huikmn",
    "k": "jiolm", "l": "kop", "m": "njk", "n": "bhjm", "o": "iklp",
    "p": "ol", "q": "wa", "r": "edft", "s": "awedxz", "t": "rfgy",
    "u": "yhji", "v": "cfgb", "w": "qesa", "x": "zsdc", "y": "tghu", "z": "asx",
}

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]
INTERESTING_PATH_KEYWORDS = [
    "admin", ".git", ".env", "backup", ".bak", "config", "wp-admin",
    "phpmyadmin", "swagger", "actuator", ".sql", "debug", "staging",
    "internal", ".zip", ".tar", "credentials", "secrets",
]
USER_AGENT = "purple-team-osint-recon/1.0 (authorized-assessment)"
REQUEST_TIMEOUT = 15

# Curated TCP port list for the (active) portscan module. Connection-only,
# no payload, no auth attempts, no UDP, no raw SYN. Operator-overridable via
# --ports. Numbers chosen to cover common internet-facing admin/dev/db/cache
# services without attempting to enumerate stealthy ports.
DEFAULT_PORTSCAN_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 512, 513, 514, 587, 631, 873, 993, 995, 1080, 1433, 1521, 1723,
    1883, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2375, 2376, 3000,
    3306, 3389, 4505, 4506, 4848, 5000, 5001, 5060, 5222, 5432, 5601, 5672,
    5900, 5984, 5985, 5986, 6379, 6443, 7001, 7474, 8000, 8008, 8009, 8080,
    8081, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 11211,
    15672, 26379, 27017, 27018, 27019, 28017,
]
PORTSCAN_BANNER_PORTS = {80, 81, 443, 1080, 2082, 2083, 2086, 2087, 2095, 2096,
                         3000, 5000, 5001, 5222, 5601, 5984, 6379, 7001, 7474,
                         8000, 8008, 8009, 8080, 8081, 8443, 8500, 8888, 9000,
                         9090, 9092, 9200, 9300, 15672, 26379}
PORTSCAN_SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    81: "http-alt", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 512: "rexec", 513: "rlogin", 514: "rsh", 631: "ipp",
    873: "rsync", 587: "smtp-submission", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    2049: "nfs", 2082: "cpanel-http", 2083: "cpanel-https",
    2086: "whm-http", 2087: "whm-https", 2095: "webmail-http",
    2096: "webmail-https", 2181: "zookeeper", 2375: "docker-api",
    2376: "docker-api-tls", 3000: "dev-http", 3306: "mysql", 3389: "rdp",
    4505: "salt-api", 4506: "salt-publish", 4848: "glassfish",
    5000: "upnp-or-flask", 5001: "flask-tls", 5060: "sip", 5222: "xmpp",
    5432: "postgres", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    5984: "couchdb", 5985: "winrm-http", 5986: "winrm-https",
    6379: "redis", 6443: "kube-api", 7001: "weblogic", 7474: "neo4j-http",
    8000: "http-alt", 8008: "http-alt", 8009: "ajp13", 8080: "http-proxy",
    8081: "http-alt", 8443: "https-alt", 8500: "consul", 8888: "http-alt",
    9000: "http-alt", 9042: "cassandra", 9090: "prometheus-or-web",
    9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch-cluster",
    9418: "git-daemon", 11211: "memcached", 15672: "rabbitmq-mgmt",
    26379: "redis-sentinel", 27017: "mongodb", 27018: "mongodb-shard",
    27019: "mongodb-config", 28017: "mongodb-web",
}
# Service ports that warrant a medium-severity risk finding if reachable
# (unauthenticated internet-facing admin/db/cache services).
PORTSCAN_RISKY_PORTS = {
    21, 22, 23, 25, 110, 111, 135, 139, 143, 161, 389, 445, 512, 513, 514,
    873, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3306, 3389, 4848,
    5432, 5601, 5672, 5900, 5984, 5985, 5986, 6379, 6443, 7001, 7474, 8009,
    9042, 9090, 9092, 9200, 9300, 11211, 15672, 26379, 27017,
}

# Common HTTP-shaped ports where a passive HEAD is safe and informative.
HTTP_PORTS = {80, 81, 443, 1080, 2082, 2083, 2086, 2087, 2095, 2096, 3000,
              5000, 5001, 5222, 5601, 5984, 6379, 7001, 7474, 8000, 8008,
              8009, 8080, 8081, 8443, 8500, 8888, 9000, 9090, 9092, 9200,
              9300, 15672, 26379}


def normalize_target(raw):
    """Validate and normalize a domain, HTTP(S) URL, or IP literal.

    URL paths are accepted for convenience, but downstream modules receive
    only the validated host. Bare host:port and bracketed IPv6 are supported.
    """
    if not isinstance(raw, str):
        raise ValueError("target must be a string")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("target contains control characters")
    value = raw.strip()
    if not value:
        raise ValueError("target is empty")
    if any(char.isspace() for char in value) or "\\" in value:
        raise ValueError("target contains unsupported whitespace or URL characters")
    if "://" not in value and any(char in value for char in ("@", "?", "#")):
        raise ValueError("bare targets must not contain URL credentials, queries, or fragments")

    port = None
    if "://" in value:
        try:
            parsed = urllib.parse.urlsplit(value)
            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError("only HTTP(S) target URLs are allowed")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("target URLs must not contain credentials")
            host = parsed.hostname
            port = parsed.port  # validates numeric range and malformed ports
        except ValueError as exc:
            raise ValueError("invalid target URL or port") from exc
        if not host:
            raise ValueError("target URL must contain a hostname")
    else:
        candidate = value.split("/", 1)[0]
        if candidate.startswith("["):
            closing = candidate.find("]")
            if closing < 0:
                raise ValueError("unbalanced IPv6 brackets in target")
            host = candidate[1:closing]
            suffix = candidate[closing + 1:]
            if suffix:
                if not suffix.startswith(":") or not suffix[1:].isdigit():
                    raise ValueError("invalid port suffix after bracketed IPv6 target")
                port = int(suffix[1:])
        else:
            host = candidate
            # A single colon followed by digits is a host:port suffix.
            if host.count(":") == 1:
                possible_host, possible_port = host.rsplit(":", 1)
                if possible_port.isdigit():
                    host, port = possible_host, int(possible_port)

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("target port must be between 1 and 65535")
    host = host.rstrip(".").lower()
    if not host:
        raise ValueError("target hostname is empty")

    try:
        address = ipaddress.ip_address(host)
        if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
            raise ValueError("scoped IPv6 target literals are not supported")
        return "ip", address.compressed, raw
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("target hostname is not valid IDNA") from exc
    if len(ascii_host) > 253:
        raise ValueError("target hostname exceeds 253 characters")
    labels = ascii_host.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("target must be a valid fully-qualified domain name")
    if labels[-1].isdigit():
        raise ValueError("target domain must have a non-numeric top-level label")
    return "domain", ascii_host, raw

def validate_email_addresses(emails):
    """Validate analyst-supplied email targets before any external API calls."""
    if not isinstance(emails, (list, tuple)):
        raise ValueError("emails must be supplied as a list")
    for email in emails:
        if not isinstance(email, str) or len(email) > 254 or not EMAIL_RE.fullmatch(email):
            raise ValueError("one or more email targets are invalid")
    return list(emails)



def validate_tcp_port(port):
    """Validate one TCP port number."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("TCP port must be an integer between 1 and 65535")
    return port

def parse_port_list(raw):
    """Parse and validate a comma-separated TCP port list."""
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise ValueError("ports must be a comma-separated string")
    parts = [part.strip() for part in raw.split(",")]
    if not parts or any(not part.isdigit() for part in parts):
        raise ValueError("ports must contain comma-separated integers")
    ports = [int(part) for part in parts]
    if any(port < 1 or port > 65535 for port in ports):
        raise ValueError("ports must be between 1 and 65535")
    if len(ports) != len(set(ports)):
        raise ValueError("ports must not contain duplicates")
    return ports


def validate_portscan_options(args):
    ports = parse_port_list(args.ports) if isinstance(args.ports, str) or args.ports is None else args.ports
    if ports is not None and (not ports or any(not isinstance(p, int) or p < 1 or p > 65535 for p in ports)):
        raise ValueError("ports must be integers between 1 and 65535")
    if not 1 <= args.concurrency <= 256:
        raise ValueError("portscan concurrency must be between 1 and 256")
    if not 0.1 <= args.timeout <= 30:
        raise ValueError("portscan timeout must be between 0.1 and 30 seconds")
    return ports


class JsonLogFormatter(logging.Formatter):
    """Emit one machine-readable JSON object per log record."""
    def format(self, record):
        return json.dumps({
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }, ensure_ascii=False)


def configure_logging():
    level_name = os.environ.get("LOG_LEVEL", "WARNING").upper()
    level = getattr(logging, level_name, None)
    if not isinstance(level, int):
        raise ValueError("LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR, or CRITICAL")
    handler = logging.StreamHandler()
    if os.environ.get("LOG_FORMAT", "text").lower() == "json":
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=level, handlers=[handler], force=True)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def banner():
    print("=" * 62)
    print(" PURPLE TEAM OSINT RECON — authorized use only")
    print("=" * 62)


def require_authorization(args):
    if not args.authorized:
        sys.exit(
            "Refusing to run: pass --authorized to confirm you own this "
            "target or have written permission to assess it."
        )


def http_get_json(url, headers=None, retries=2, backoff=0.5):
    """GET JSON with bounded retries for transient transport and API failures."""
    req = urllib.request.Request(url, headers=headers or {"User-Agent": USER_AGENT})
    # Never log netloc: URL userinfo may contain API credentials or passwords.
    parsed_url = urllib.parse.urlsplit(url)
    host = parsed_url.hostname or "<invalid-host>"
    for attempt in range(retries + 1):
        try:
            with safe_public_urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            retryable = exc.code == 429 or exc.code in (500, 502, 503, 504)
            retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
            LOGGER.warning("API request failed host=%s status=%s attempt=%s", host, exc.code, attempt + 1)
            if not retryable or attempt >= retries:
                raise
            try:
                delay = min(float(retry_after), 10.0) if retry_after else min(backoff * (2 ** attempt), 4.0)
            except (TypeError, ValueError):
                delay = min(backoff * (2 ** attempt), 4.0)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            LOGGER.warning("API transport failure host=%s attempt=%s error_type=%s", host, attempt + 1, type(exc).__name__)
            if attempt >= retries:
                raise
            delay = min(backoff * (2 ** attempt), 4.0)
        time.sleep(max(0.0, delay))
    raise RuntimeError("unreachable retry state")

def validate_public_url(url):
    """Reject non-HTTP(S), credential-bearing, and non-public URL destinations."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only absolute HTTP(S) URLs are allowed")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")
    host = parsed.hostname.rstrip(".")
    _public_ip_addresses(
        host, parsed.port or (443 if parsed.scheme == "https" else 80)
    )
    return url

class PublicOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _public_ip_addresses(host, port):
    """Resolve once for a connection and reject the entire answer set if any IP is non-public."""
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError("Destination hostname did not resolve") from exc
        addresses = list(dict.fromkeys(
            ipaddress.ip_address(item[4][0].split("%", 1)[0]) for item in answers
        ))
    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Destination resolves to a non-public IP address")
    return addresses


def _connect_public_socket(host, port, timeout, source_address=None):
    """Connect only to a validated numeric address, so the socket performs no second DNS lookup."""
    addresses = _public_ip_addresses(host, port)
    errors = []
    for address in addresses:
        try:
            return socket.create_connection(
                (address.compressed, port), timeout=timeout, source_address=source_address
            )
        except OSError as exc:
            errors.append(exc)
    raise OSError("Could not connect to any validated public destination") from (errors[-1] if errors else None)


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that pins the TCP socket to its validated DNS answer."""

    def connect(self):
        self.sock = _connect_public_socket(
            self.host, self.port, self.timeout, self.source_address
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection with IP pinning and normal hostname/certificate verification."""

    def connect(self):
        self.sock = _connect_public_socket(
            self.host, self.port, self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(
            self.sock, server_hostname=server_hostname
        )


class PublicOnlyHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        validate_public_url(req.full_url)
        return self.do_open(PinnedHTTPConnection, req)


class PublicOnlyHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        validate_public_url(req.full_url)
        return self.do_open(
            PinnedHTTPSConnection, req,
            context=self._context, check_hostname=self._check_hostname
        )


def safe_public_urlopen(request, timeout=REQUEST_TIMEOUT, context=None):
    """Fetch public HTTP(S) URLs with per-connection IP pinning and redirect validation.

    Environment-configured proxies are deliberately disabled: a proxy could resolve
    the destination independently and bypass the socket-level address pinning here.
    """
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        PublicOnlyHTTPHandler(),
        PublicOnlyHTTPSHandler(context=context),
        PublicOnlyRedirectHandler(),
    )
    return opener.open(request, timeout=timeout)


# ---------------------------------------------------------------------------
# domain module
# ---------------------------------------------------------------------------

def get_whois(domain):
    """Best-effort WHOIS via the `whois` binary if present; otherwise skip."""
    import shutil
    import subprocess

    if not shutil.which("whois"):
        return {"available": False, "note": "whois binary not installed on this host"}
    try:
        out = subprocess.run(
            ["whois", domain], capture_output=True, text=True, timeout=REQUEST_TIMEOUT
        ).stdout
        fields = {}
        for line in out.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                k, v = k.strip().lower(), v.strip()
                if k and v and k not in fields:
                    fields[k] = v
        return {"available": True, "raw_fields": fields}
    except Exception as e:  # noqa: BLE001
        return {"available": False, "note": f"whois lookup failed: {e}"}


def get_dns_records(domain):
    records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}
    if not HAVE_DNSPYTHON:
        # fallback to socket for A records only
        try:
            records["A"] = list({addr[4][0] for addr in socket.getaddrinfo(domain, None)})
        except socket.gaierror as e:
            records["_error"] = str(e)
        records["_note"] = "install dnspython for full record coverage (pip install dnspython)"
        return records

    resolver = dns.resolver.Resolver()
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            answers = resolver.resolve(domain, rtype)
            for a in answers:
                records[rtype].append(a.to_text())
        except Exception:  # noqa: BLE001  (NXDOMAIN, NoAnswer, Timeout, etc.)
            continue
    return records


def enumerate_subdomains_crtsh(domain):
    """Certificate Transparency log lookup — fully passive, public data."""
    try:
        data = http_get_json(CRTSH_URL.format(domain=domain))
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as e:
        return {"error": str(e), "subdomains": []}

    seen = set()
    entries = []
    for row in data:
        name_value = row.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name and name.endswith(domain) and name not in seen:
                seen.add(name)
                entries.append(
                    {
                        "name": name,
                        "source": "crt.sh",
                        "issuer": row.get("issuer_name"),
                        "not_before": row.get("not_before"),
                    }
                )
    entries.sort(key=lambda e: e["name"])
    return {"count": len(entries), "subdomains": entries}


def run_domain_module(domain):
    print(f"[domain] WHOIS lookup for {domain} ...")
    whois_data = get_whois(domain)
    print(f"[domain] DNS record lookup for {domain} ...")
    dns_data = get_dns_records(domain)
    print(f"[domain] Certificate transparency subdomain search for {domain} ...")
    subs = enumerate_subdomains_crtsh(domain)
    return {"whois": whois_data, "dns": dns_data, "subdomains": subs}


# ---------------------------------------------------------------------------
# exposure module
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


def analyze_spf(txt_records):
    spf = next((t for t in txt_records if t.strip('"').lower().startswith("v=spf1")), None)
    if not spf:
        return {"present": False, "issues": ["No SPF record found — spoofing risk"]}
    issues = []
    if "+all" in spf:
        issues.append("SPF ends in '+all' (pass-all) — allows any sender, effectively no protection")
    elif spf.strip().endswith("?all"):
        issues.append("SPF uses neutral '?all' — provides little anti-spoofing value")
    return {"present": True, "record": spf, "issues": issues}


def analyze_dmarc(domain):
    if not HAVE_DNSPYTHON:
        return {"present": False, "note": "dnspython not installed, DMARC not checked"}
    resolver = dns.resolver.Resolver()
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        record = " ".join(a.to_text().strip('"') for a in answers)
    except Exception:
        return {"present": False, "issues": ["No DMARC record found — spoofed mail cannot be enforced/rejected"]}

    issues = []
    policy_match = re.search(r"p=(\w+)", record)
    policy = policy_match.group(1) if policy_match else None
    if policy == "none":
        issues.append("DMARC policy is 'p=none' — monitoring only, spoofed mail is not blocked")
    elif policy is None:
        issues.append("DMARC record present but no 'p=' policy tag found")
    return {"present": True, "record": record, "policy": policy, "issues": issues}


def extract_cert_emails(subdomain_entries):
    """Certificate issuer/subject strings occasionally leak internal emails."""
    found = set()
    for entry in subdomain_entries:
        for field in (entry.get("issuer") or "",):
            found.update(EMAIL_RE.findall(field))
    return sorted(found)


def manual_dork_suggestions(domain, org_name=None):
    """
    Suggested MANUAL search strings for an analyst to run themselves in a
    search engine or LinkedIn's own search bar. This tool does not execute
    these automatically — automated scraping of social platforms typically
    violates their terms of service and can enable harassment/doxing.
    """
    org = org_name or domain.split(".")[0]
    return [
        f'site:{domain} filetype:pdf ("confidential" OR "internal use only")',
        f'site:linkedin.com/in "{org}"  (run manually inside LinkedIn search, not scraped)',
        f'"{domain}" site:pastebin.com',
        f'"{domain}" site:github.com filename:.env OR filename:config',
        f'intitle:"index of" "{domain}"',
    ]


def run_exposure_module(domain, subdomain_entries):
    print(f"[exposure] Reviewing SPF/DMARC posture for {domain} ...")
    dns_data = get_dns_records(domain)
    spf = analyze_spf(dns_data.get("TXT", []))
    dmarc = analyze_dmarc(domain)
    cert_emails = extract_cert_emails(subdomain_entries)
    dorks = manual_dork_suggestions(domain)
    return {
        "spf": spf,
        "dmarc": dmarc,
        "cert_leaked_emails": cert_emails,
        "manual_dork_suggestions": dorks,
    }


# ---------------------------------------------------------------------------
# breach module
# ---------------------------------------------------------------------------

def check_hibp(email, api_key):
    headers = {"hibp-api-key": api_key, "User-Agent": USER_AGENT}
    url = HIBP_URL.format(email=urllib.request.quote(email)) + "?truncateResponse=true"
    try:
        breaches = http_get_json(url, headers=headers)
        return {"breached": True, "breaches": [b.get("Name") for b in breaches]}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"breached": False, "breaches": []}
        return {"error": f"HTTP {e.code}"}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def run_breach_module(emails):
    api_key = os.environ.get("HIBP_API_KEY")
    if not api_key:
        return {
            "note": (
                "Set HIBP_API_KEY to enable this module "
                "(https://haveibeenpwned.com/API/Key). Skipped."
            ),
            "results": {},
        }
    results = {}
    for email in emails:
        print(f"[breach] Checking {email} against HaveIBeenPwned ...")
        results[email] = check_hibp(email, api_key)
        time.sleep(1.6)  # respect HIBP rate limit
    return {"results": results}


# ---------------------------------------------------------------------------
# techstack module — HTTP headers, server banners, missing security headers
# ---------------------------------------------------------------------------

def fetch_headers(domain):
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
            ctx = ssl.create_default_context() if scheme == "https" else None
            with safe_public_urlopen(req, timeout=REQUEST_TIMEOUT, context=ctx) as resp:
                return scheme, dict(resp.getheaders())
        except Exception:  # noqa: BLE001
            continue
    return None, {}


def run_techstack_module(domain):
    print(f"[techstack] Fetching HTTP response headers for {domain} ...")
    scheme, headers = fetch_headers(domain)
    lower_headers = {k.lower(): v for k, v in headers.items()}
    if not scheme:
        return {"reachable": False, "note": "Could not connect over HTTPS or HTTP"}

    missing = [h for h in SECURITY_HEADERS if h not in lower_headers]
    banners = {
        k: lower_headers[k]
        for k in ("server", "x-powered-by", "via", "x-aspnet-version")
        if k in lower_headers
    }
    return {
        "reachable": True,
        "scheme_used": scheme,
        "banners": banners,
        "missing_security_headers": missing,
        "headers": lower_headers,
    }


# ---------------------------------------------------------------------------
# tls module — certificate posture
# ---------------------------------------------------------------------------

def run_tls_module(domain, port=443):
    print(f"[tls] Inspecting TLS certificate for {domain}:{port} ...")
    ctx = ssl.create_default_context()
    try:
        with _connect_public_socket(domain, port, REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
    except Exception as e:  # noqa: BLE001
        return {"available": False, "note": str(e)}

    def dn_to_str(dn_tuples):
        return ", ".join(f"{k}={v}" for rdn in dn_tuples for k, v in rdn)

    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
        except ValueError:
            pass

    subject = dn_to_str(cert.get("subject", []))
    issuer = dn_to_str(cert.get("issuer", []))
    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]

    issues = []
    if days_left is not None and days_left < 30:
        issues.append(f"Certificate expires in {days_left} day(s)")
    if subject and issuer and subject == issuer:
        issues.append("Certificate appears self-signed (subject == issuer)")

    return {
        "available": True,
        "subject": subject,
        "issuer": issuer,
        "not_after": not_after,
        "days_until_expiry": days_left,
        "subject_alt_names": sans,
        "cipher_suite": cipher[0] if cipher else None,
        "protocol": cipher[1] if cipher else None,
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# buckets module — passive cloud storage exposure check (existence + public
# listing only; never enumerates or downloads object contents)
# ---------------------------------------------------------------------------

def candidate_bucket_names(domain, org_name=None):
    base = (org_name or domain.split(".")[0]).lower().replace(" ", "-")
    domain_stub = domain.split(".")[0].lower()
    names = {base, domain_stub}
    suffixes = ["backup", "backups", "dev", "staging", "assets", "static",
                "media", "data", "files", "uploads", "internal", "private", "logs"]
    for s in suffixes:
        names.add(f"{base}-{s}")
        names.add(f"{domain_stub}-{s}")
    return sorted(names)


def http_status(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
        with safe_public_urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:  # noqa: BLE001
        return None, ""


def run_buckets_module(domain, org_name=None):
    names = candidate_bucket_names(domain, org_name)
    print(f"[buckets] Checking {len(names)} candidate bucket names across S3/GCS/Azure ...")
    providers = {
        "s3": "https://{name}.s3.amazonaws.com",
        "gcs": "https://storage.googleapis.com/{name}",
        "azure": "https://{name}.blob.core.windows.net/{name}",
    }
    findings = []
    for name in names:
        for provider, template in providers.items():
            url = template.format(name=name)
            status, body = http_status(url)
            if status is None or status == 404:
                continue
            publicly_listable = status == 200 and (
                "<ListBucketResult" in body or "<EnumerationResults" in body or body.strip().startswith("[")
            )
            findings.append(
                {
                    "provider": provider,
                    "name": name,
                    "url": url,
                    "status": status,
                    "publicly_listable": publicly_listable,
                }
            )
            time.sleep(0.2)
    return {"checked": len(names) * len(providers), "findings": findings}


# ---------------------------------------------------------------------------
# repos module — GitHub public code search for domain-referencing secrets
# (flags hits only; never fetches or prints the actual secret content)
# ---------------------------------------------------------------------------

def github_code_search(query, token=None):
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = GITHUB_SEARCH_URL.format(query=urllib.parse.quote(query))
    try:
        return http_get_json(url, headers=headers)
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}", "message": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def run_repos_module(domain):
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("[repos] No GITHUB_TOKEN set — GitHub search API is heavily rate-limited unauthenticated.")
    queries = [
        f'"{domain}" password',
        f'"{domain}" api_key',
        f'"{domain}" secret',
        f'"{domain}" filename:.env',
    ]
    hits = []
    for q in queries:
        print(f"[repos] GitHub code search: {q}")
        result = github_code_search(q, token)
        if isinstance(result, dict) and result.get("error"):
            hits.append({"query": q, "error": result["error"]})
            continue
        for item in result.get("items", [])[:10]:
            hits.append(
                {
                    "query": q,
                    "repo": item.get("repository", {}).get("full_name"),
                    "path": item.get("path"),
                    "url": item.get("html_url"),
                }
            )
        time.sleep(2)  # GitHub search API is tightly rate-limited
    return {"hits": hits, "note": "Hits show file locations only — review manually, never auto-extracted secret values."}


# ---------------------------------------------------------------------------
# wayback module — historically archived paths that may reveal old/forgotten
# admin panels, config files, or API routes
# ---------------------------------------------------------------------------

def run_wayback_module(domain):
    print(f"[wayback] Querying Wayback Machine CDX index for {domain} ...")
    url = WAYBACK_CDX_URL.format(domain=domain)
    try:
        data = http_get_json(url)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e), "total_archived_urls": 0, "interesting": []}

    if not data:
        return {"total_archived_urls": 0, "interesting": []}

    rows = data[1:] if data and data[0] == ["original", "timestamp"] else data
    interesting = []
    for row in rows:
        if not row:
            continue
        original = row[0]
        low = original.lower()
        if any(k in low for k in INTERESTING_PATH_KEYWORDS):
            interesting.append({"url": original, "timestamp": row[1] if len(row) > 1 else None})

    return {"total_archived_urls": len(rows), "interesting": interesting[:100]}


# ---------------------------------------------------------------------------
# shodan module (optional) — open ports / banners for resolved IPs
# ---------------------------------------------------------------------------

def run_censys_module(ip_list):
    """Optional Censys host lookup using CENSYS_API_ID and CENSYS_API_SECRET."""
    api_id, api_secret = os.environ.get("CENSYS_API_ID"), os.environ.get("CENSYS_API_SECRET")
    if not api_id or not api_secret:
        return {"note": "Set CENSYS_API_ID and CENSYS_API_SECRET to enable this module. Skipped.", "results": {}}
    auth = base64.b64encode(f"{api_id}:{api_secret}".encode()).decode()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "Authorization": f"Basic {auth}"}
    results = {}
    for ip in ip_list:
        try:
            if not ipaddress.ip_address(ip).is_global:
                results[ip] = {"error": "Non-public IP skipped"}
                continue
            data = http_get_json(CENSYS_HOST_URL.format(ip=urllib.parse.quote(ip, safe=":")), headers=headers)
            host = data.get("result", {})
            results[ip] = {"last_updated_at": host.get("last_updated_at"), "services": [
                {"port": svc.get("port"), "service_name": svc.get("service_name"), "transport_protocol": svc.get("transport_protocol")}
                for svc in host.get("services", [])[:100]
            ]}
        except urllib.error.HTTPError as exc:
            results[ip] = {"error": f"HTTP {exc.code}"}
        except Exception as exc:  # noqa: BLE001
            results[ip] = {"error": str(exc)}
    return {"results": results}


def run_shodan_module(ip_list):
    api_key = os.environ.get("SHODAN_API_KEY")
    if not api_key:
        return {"note": "Set SHODAN_API_KEY to enable this module. Skipped.", "results": {}}
    results = {}
    for ip in ip_list:
        print(f"[shodan] Looking up {ip} ...")
        try:
            data = http_get_json(SHODAN_HOST_URL.format(ip=ip, key=api_key))
            results[ip] = {
                "ports": data.get("ports", []),
                "org": data.get("org"),
                "os": data.get("os"),
                "vulns": list(data.get("vulns", {}).keys()) if isinstance(data.get("vulns"), dict) else [],
                "services": [
                    {"port": s.get("port"), "product": s.get("product"), "banner": (s.get("data") or "")[:200]}
                    for s in data.get("data", [])
                ],
            }
        except urllib.error.HTTPError as e:
            results[ip] = {"error": f"HTTP {e.code}"}
        except Exception as e:  # noqa: BLE001
            results[ip] = {"error": str(e)}
        time.sleep(1)
    return {"results": results}


# ---------------------------------------------------------------------------
# typosquat module — lookalike domain detection (passive DNS resolution only)
# ---------------------------------------------------------------------------

def generate_typosquat_domains(domain, limit=60):
    parts = domain.split(".")
    name, tld = parts[0], ".".join(parts[1:]) if len(parts) > 1 else "com"
    candidates = set()

    # character omission: "example" -> "exampl", "xample"
    for i in range(len(name)):
        candidates.add(name[:i] + name[i + 1:])

    # character transposition: swap adjacent letters
    for i in range(len(name) - 1):
        swapped = list(name)
        swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
        candidates.add("".join(swapped))

    # character doubling
    for i in range(len(name)):
        candidates.add(name[:i] + name[i] + name[i:])

    # adjacent-key substitution (fat-finger typos)
    for i, ch in enumerate(name):
        for adj in KEYBOARD_ADJACENT.get(ch, ""):
            candidates.add(name[:i] + adj + name[i + 1:])

    # hyphenation
    for i in range(1, len(name)):
        candidates.add(name[:i] + "-" + name[i:])

    candidates.discard(name)
    candidates = {c for c in candidates if c}
    domains = [f"{c}.{tld}" for c in sorted(candidates)][:limit]

    # common TLD swaps on the original name are checked separately, unlimited
    for swap_tld in TYPOSQUAT_TLD_SWAPS:
        if swap_tld != tld:
            domains.append(f"{name}.{swap_tld}")

    return domains


def resolve_domain(domain):
    try:
        return sorted({addr[4][0] for addr in socket.getaddrinfo(domain, None)})
    except socket.gaierror:
        return None


def run_typosquat_module(domain):
    candidates = generate_typosquat_domains(domain)
    print(f"[typosquat] Checking {len(candidates)} lookalike domains for {domain} ...")
    registered = []
    for cand in candidates:
        ips = resolve_domain(cand)
        if ips:
            registered.append({"domain": cand, "resolved_ips": ips})
    return {"checked": len(candidates), "registered": registered}


# ---------------------------------------------------------------------------
# asn module — network ownership lookup via BGPView (public, passive)
# ---------------------------------------------------------------------------

def run_asn_module(ip_list):
    print(f"[asn] Looking up network ownership for {len(ip_list)} resolved IP(s) ...")
    results = {}
    for ip in ip_list:
        try:
            data = http_get_json(BGPVIEW_IP_URL.format(ip=ip))
            payload = data.get("data", {})
            prefixes = payload.get("prefixes", [])
            results[ip] = {
                "prefixes": [
                    {
                        "prefix": p.get("prefix"),
                        "asn": (p.get("asn") or {}).get("asn"),
                        "name": (p.get("asn") or {}).get("name"),
                        "country": (p.get("asn") or {}).get("country_code"),
                    }
                    for p in prefixes
                ],
            }
        except Exception as e:  # noqa: BLE001
            results[ip] = {"error": str(e)}
        time.sleep(0.5)
    return {"results": results}


# ---------------------------------------------------------------------------
# jsfiles module — scan linked JS for hardcoded secret patterns
# (reports pattern type + redacted match only, never the full secret)
# ---------------------------------------------------------------------------

def redact(match_text):
    if len(match_text) <= 8:
        return "*" * len(match_text)
    return match_text[:4] + "…" + match_text[-4:]


def extract_script_srcs(html, base_url):
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
    return [urllib.parse.urljoin(base_url, s) for s in srcs]


def scan_js_for_secrets(text):
    hits = []
    for label, pattern in SECRET_PATTERNS.items():
        for m in pattern.finditer(text):
            hits.append({"type": label, "redacted_match": redact(m.group(0))})
    return hits


def run_jsfiles_module(domain, max_files=15, max_bytes=300_000):
    for scheme in ("https", "http"):
        base_url = f"{scheme}://{domain}/"
        try:
            validate_public_url(base_url)
            req = urllib.request.Request(base_url, headers={"User-Agent": USER_AGENT})
            ctx = ssl.create_default_context() if scheme == "https" else None
            with safe_public_urlopen(req, context=ctx) as resp:
                html = resp.read(max_bytes).decode("utf-8", errors="replace")
            break
        except Exception as exc:  # noqa: BLE001
            LOGGER.info("Homepage request blocked or failed (%s): %s", scheme, exc)
            html, base_url = None, None
    if html is None:
        return {"reachable": False, "note": "Could not fetch homepage (unsafe/private destinations are blocked)"}

    candidates = extract_script_srcs(html, base_url)[:max_files]
    script_urls = []
    for url in candidates:
        try:
            script_urls.append(validate_public_url(url))
        except ValueError as exc:
            LOGGER.warning("Blocked linked script destination: host=%s reason=%s", urllib.parse.urlsplit(url).netloc, exc)
    print(f"[jsfiles] Scanning {len(script_urls)} safe linked JS file(s) for secret patterns ...")
    findings = []
    for url in script_urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with safe_public_urlopen(req) as resp:
                content = resp.read(max_bytes).decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            LOGGER.info("Skipped JS resource host=%s reason=%s", urllib.parse.urlsplit(url).netloc, exc)
            continue
        hits = scan_js_for_secrets(content)
        if hits:
            findings.append({"file": url, "hits": hits})
    return {"reachable": True, "files_scanned": len(script_urls), "findings": findings}


# ---------------------------------------------------------------------------
# portscan module — ACTIVE TCP-connect only, no payload, no auth attempts.
# Use only on hosts you own or are explicitly authorized to probe.
# ---------------------------------------------------------------------------


def _tcp_connect(host, port, timeout):
    """Single TCP connect. Returns (open: bool, banner: str|None).

    For HTTP-shaped ports, sends a minimal HEAD request and captures the
    Server / status-line. For everything else, attempts a short recv to
    capture any server-initiated banner. No payload beyond that.
    """
    try:
        # Resolve once, reject private/mixed DNS answers, and connect to the
        # validated numeric address to prevent DNS rebinding at connect time.
        sock = _connect_public_socket(host, port, timeout)
    except (socket.timeout, OSError, ValueError):
        return False, None
    banner = None
    try:
        if port in HTTP_PORTS:
            scheme = "https" if port in {443, 8443, 5986} else "http"
            req = (
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii", errors="replace")
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(req)
            data = b""
            while True:
                chunk = sock.recv(512)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 2048 or b"\r\n\r\n" in data:
                    break
            banner = data.decode("latin-1", errors="replace").strip()[:400]
        else:
            try:
                chunk = sock.recv(256)
                if chunk:
                    banner = chunk.decode("latin-1", errors="replace").strip()[:200]
            except socket.timeout:
                pass
    except (socket.timeout, OSError, ssl.SSLError):
        banner = None
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return True, banner


def run_portscan_module(target, ports=None, concurrency=32, timeout=2.0):
    """Active TCP-connect portscan against a single host.

    `target` should be an IP literal. Caller is responsible for the
    authorization gate and for deciding when to invoke this module.
    """
    ports = ports or DEFAULT_PORTSCAN_PORTS
    print(f"[portscan] Probing {len(ports)} TCP port(s) on {target} "
          f"(concurrency={concurrency}, timeout={timeout}s) ...")
    results = []
    from concurrent.futures import ThreadPoolExecutor

    def probe(p):
        open_, banner = _tcp_connect(target, p, timeout)
        return p, open_, banner

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        for port, open_, banner in ex.map(probe, ports):
            if not open_:
                continue
            entry = {
                "port": port,
                "service_hint": PORTSCAN_SERVICE_HINTS.get(port, "unknown"),
                "risky": port in PORTSCAN_RISKY_PORTS,
                "banner": banner,
            }
            results.append(entry)

    results.sort(key=lambda r: r["port"])
    risky_count = sum(1 for r in results if r["risky"])
    return {
        "target": target,
        "ports_probed": len(ports),
        "open_ports": results,
        "open_count": len(results),
        "risky_open_count": risky_count,
    }


# ---------------------------------------------------------------------------
# risk summary
# ---------------------------------------------------------------------------

def build_risk_summary(report):
    findings = []

    exposure = report.get("exposure", {})
    if exposure.get("spf", {}).get("issues"):
        for issue in exposure["spf"]["issues"]:
            findings.append({"severity": "medium", "title": "SPF issue", "detail": issue})
    if exposure.get("dmarc", {}).get("issues"):
        for issue in exposure["dmarc"]["issues"]:
            findings.append({"severity": "medium", "title": "DMARC issue", "detail": issue})
    if exposure.get("cert_leaked_emails"):
        findings.append(
            {
                "severity": "low",
                "title": "Email addresses found in certificate metadata",
                "detail": f"{len(exposure['cert_leaked_emails'])} address(es) found",
            }
        )

    subs = report.get("domain", {}).get("subdomains", {})
    sub_count = subs.get("count", 0)
    if sub_count > 50:
        findings.append(
            {
                "severity": "info",
                "title": "Large certificate-transparency footprint",
                "detail": f"{sub_count} distinct subdomains observed — review for forgotten/dev/staging hosts",
            }
        )

    breach_results = report.get("breach", {}).get("results", {})
    breached_count = sum(1 for v in breach_results.values() if v.get("breached"))
    if breached_count:
        findings.append(
            {
                "severity": "high",
                "title": "Employee email(s) found in known data breaches",
                "detail": f"{breached_count} of {len(breach_results)} checked address(es) appear in breach data",
            }
        )

    techstack = report.get("techstack", {})
    missing_headers = techstack.get("missing_security_headers", [])
    if missing_headers:
        findings.append(
            {
                "severity": "low",
                "title": "Missing security headers",
                "detail": f"Not set: {', '.join(missing_headers)}",
            }
        )

    tls = report.get("tls", {})
    for issue in tls.get("issues", []):
        sev = "high" if "expires" in issue.lower() else "medium"
        findings.append({"severity": sev, "title": "TLS certificate issue", "detail": issue})

    bucket_findings = report.get("buckets", {}).get("findings", [])
    open_buckets = [b for b in bucket_findings if b.get("publicly_listable")]
    if open_buckets:
        findings.append(
            {
                "severity": "high",
                "title": "Publicly listable cloud storage bucket(s)",
                "detail": ", ".join(f"{b['provider']}:{b['name']}" for b in open_buckets),
            }
        )
    elif bucket_findings:
        findings.append(
            {
                "severity": "info",
                "title": "Cloud storage bucket name(s) exist (not publicly listable)",
                "detail": ", ".join(f"{b['provider']}:{b['name']}" for b in bucket_findings),
            }
        )

    repo_hits = [h for h in report.get("repos", {}).get("hits", []) if h.get("repo")]
    if repo_hits:
        findings.append(
            {
                "severity": "medium",
                "title": "Possible secret/config references in public GitHub repos",
                "detail": f"{len(repo_hits)} file(s) matched — review manually, do not assume confirmed leak",
            }
        )

    interesting_wayback = report.get("wayback", {}).get("interesting", [])
    if interesting_wayback:
        findings.append(
            {
                "severity": "medium",
                "title": "Sensitive-looking paths in Wayback Machine history",
                "detail": f"{len(interesting_wayback)} archived URL(s) matching admin/config/backup patterns",
            }
        )

    shodan_results = report.get("shodan", {}).get("results", {})
    vuln_hosts = {ip: r for ip, r in shodan_results.items() if r.get("vulns")}
    if vuln_hosts:
        findings.append(
            {
                "severity": "high",
                "title": "Known CVEs flagged by Shodan on resolved IP(s)",
                "detail": ", ".join(f"{ip} ({len(r['vulns'])} CVE(s))" for ip, r in vuln_hosts.items()),
            }
        )

    registered_typosquats = report.get("typosquat", {}).get("registered", [])
    if registered_typosquats:
        findings.append(
            {
                "severity": "medium",
                "title": "Registered lookalike/typosquat domain(s) found",
                "detail": ", ".join(t["domain"] for t in registered_typosquats[:10])
                + (f" (+{len(registered_typosquats) - 10} more)" if len(registered_typosquats) > 10 else ""),
            }
        )

    jsfiles = report.get("jsfiles", {})
    js_findings = jsfiles.get("findings", [])
    if js_findings:
        total_hits = sum(len(f["hits"]) for f in js_findings)
        findings.append(
            {
                "severity": "high",
                "title": "Possible hardcoded secret pattern(s) in public JS files",
                "detail": f"{total_hits} match(es) across {len(js_findings)} file(s) — verify manually before rotating anything",
            }
        )

    portscan = report.get("portscan", {})
    if portscan:
        risky = portscan.get("risky_open_count", 0)
        open_total = portscan.get("open_count", 0)
        risky_ports = [r for r in portscan.get("open_ports", []) if r.get("risky")]
        if risky_ports:
            sample = ", ".join(
                f"{r['port']}/{r['service_hint']}" for r in risky_ports[:8]
            )
            extra = (
                f" (+{len(risky_ports) - 8} more)"
                if len(risky_ports) > 8
                else ""
            )
            findings.append(
                {
                    "severity": "high",
                    "title": "Risky internet-facing service(s) reachable",
                    "detail": f"{risky} high-risk port(s) open: {sample}{extra}",
                }
            )
        elif open_total:
            findings.append(
                {
                    "severity": "info",
                    "title": "Open ports observed on target",
                    "detail": f"{open_total} port(s) responded (no high-risk ones flagged)",
                }
            )

    censys_results = report.get("censys", {}).get("results", {})
    observed = [(ip, item) for ip, item in censys_results.items() if item.get("services")]
    if observed:
        findings.append({"severity": "info", "title": "Services observed by Censys",
                          "detail": f"{sum(len(item['services']) for _, item in observed)} service record(s) across {len(observed)} host(s); independently validate current exposure"})

    for finding in findings:
        title = finding["title"].lower()
        if any(term in title for term in ("publicly listable", "known cves", "breach", "reachable", "expires")):
            finding.update(confidence="high", evidence_type="direct_observation_or_provider_record")
        elif any(term in title for term in ("possible", "sensitive-looking", "lookalike", "footprint", "headers", "spf", "dmarc")):
            finding.update(confidence="low", evidence_type="heuristic_or_configuration_signal")
        else:
            finding.update(confidence="medium", evidence_type="observed_metadata_requires_validation")

    weights = {"high": 30, "medium": 15, "low": 5, "info": 2}
    score = min(100, sum(weights.get(f["severity"], 0) for f in findings))
    return {"score": score, "findings": findings}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# Modules that require a domain name (not an IP). When the target is an IP
# these are skipped from `full` and are not invocable as standalone subcommands.
DOMAIN_ONLY_MODULES = {"domain", "exposure", "breach", "typosquat", "buckets",
                       "repos", "wayback", "jsfiles"}
# Modules that work with either a domain or an IP.
IP_OK_MODULES = {"techstack", "tls", "asn", "shodan", "portscan", "full"}


def write_csv_output(report, path):
    findings = report.get("risk_summary", {}).get("findings", [])
    columns = ["severity", "confidence", "evidence_type", "title", "detail"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for finding in findings:
            writer.writerow({key: finding.get(key, "") for key in columns})
    print(f"CSV findings written to {path}")


def write_sarif_output(report, path):
    rules, results = [], []
    for index, finding in enumerate(report.get("risk_summary", {}).get("findings", [])):
        rule_id = "purple-team-" + re.sub(r"[^a-z0-9]+", "-", finding.get("title", "finding").lower()).strip("-")
        if not any(rule.get("id") == rule_id for rule in rules):
            rules.append({"id": rule_id, "name": finding.get("title", "Finding")})
        level = {"high": "error", "medium": "warning", "low": "note", "info": "none"}.get(finding.get("severity"), "note")
        results.append({"ruleId": rule_id, "level": level, "message": {"text": finding.get("detail", "")},
                        "properties": {"confidence": finding.get("confidence", "unknown"), "evidence_type": finding.get("evidence_type", "unspecified")}})
    payload = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
               "runs": [{"tool": {"driver": {"name": "Purple Team OSINT Toolkit", "rules": rules}}, "results": results}]}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    print(f"SARIF 2.1.0 findings written to {path}")


def _emit(report, args):
    """Write JSON report + optional HTML, CSV and SARIF outputs."""
    write_output(report, args.output)
    if getattr(args, "csv", None):
        write_csv_output(report, args.csv)
    if getattr(args, "sarif", None):
        write_sarif_output(report, args.sarif)
    if getattr(args, "html", None):
        write_html_output(report, args.html, args.output)
        write_dashboard_copy(args.html, args.output)


def cmd_domain(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'domain' module requires a domain name")
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "domain": run_domain_module(host),
    }
    _emit(report, args)


def cmd_exposure(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'exposure' module requires a domain name")
    subs = enumerate_subdomains_crtsh(host).get("subdomains", [])
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "exposure": run_exposure_module(host, subs),
    }
    _emit(report, args)


def cmd_breach(args):
    require_authorization(args)
    if not args.emails:
        sys.exit("Provide at least one address with --emails")
    validate_email_addresses(args.emails)
    _, _, original = normalize_target(args.domain)
    report = {
        "target": original,
        "generated_at": now_iso(),
        "breach": run_breach_module(args.emails),
    }
    _emit(report, args)


def cmd_techstack(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "techstack": run_techstack_module(host),
    }
    _emit(report, args)


def cmd_tls(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    tls_port = validate_tcp_port(args.port)
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "tls": run_tls_module(host, tls_port),
    }
    _emit(report, args)


def cmd_buckets(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'buckets' module requires a domain name")
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "buckets": run_buckets_module(host, args.org_name),
    }
    _emit(report, args)


def cmd_repos(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'repos' module requires a domain name")
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "repos": run_repos_module(host),
    }
    _emit(report, args)


def cmd_wayback(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'wayback' module requires a domain name")
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "wayback": run_wayback_module(host),
    }
    _emit(report, args)


def cmd_shodan(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        ips = [host]
    else:
        ips = get_dns_records(host).get("A", [])
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "shodan": run_shodan_module(ips),
    }
    _emit(report, args)


def cmd_typosquat(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'typosquat' module requires a domain name")
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "typosquat": run_typosquat_module(host),
    }
    _emit(report, args)


def cmd_asn(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        ips = [host]
    else:
        ips = get_dns_records(host).get("A", [])
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "asn": run_asn_module(ips),
    }
    _emit(report, args)


def cmd_jsfiles(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    if kind == "ip":
        sys.exit(f"'{original}' is an IP literal; the 'jsfiles' module requires a domain name")
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "jsfiles": run_jsfiles_module(host),
    }
    _emit(report, args)


def cmd_portscan(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.target)
    if kind == "domain":
        sys.exit(
            f"'{original}' is a domain name; the 'portscan' module requires an IP literal. "
            "Provide an IPv4/IPv6 address, or use `full` against an IP to auto-resolve."
        )
    ports = validate_portscan_options(args)
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
        "portscan": run_portscan_module(
            host, ports=ports, concurrency=args.concurrency, timeout=args.timeout
        ),
    }
    report["risk_summary"] = build_risk_summary(report)
    _emit(report, args)


def cmd_full(args):
    require_authorization(args)
    kind, host, original = normalize_target(args.domain)
    validate_email_addresses(args.emails or [])
    ports = validate_portscan_options(args) if args.with_portscan else None
    report = {
        "target": original,
        "target_kind": kind,
        "generated_at": now_iso(),
    }

    if kind == "domain":
        report["domain"] = run_domain_module(host)
        subs = report["domain"].get("subdomains", {}).get("subdomains", [])
        report["exposure"] = run_exposure_module(host, subs)
        report["breach"] = run_breach_module(args.emails or [])
        report["buckets"] = run_buckets_module(host, args.org_name)
        report["repos"] = run_repos_module(host)
        report["wayback"] = run_wayback_module(host)
        report["typosquat"] = run_typosquat_module(host)
        report["jsfiles"] = run_jsfiles_module(host)
        ips = report["domain"].get("dns", {}).get("A", [])
    else:
        # IP target: skip modules that need a domain, but still cover HTTP,
        # TLS, ASN, Shodan, and the active portscan.
        ips = [host]
        # Surface skipped modules in the report so the dashboard can explain.
        report["_skipped_modules"] = sorted(DOMAIN_ONLY_MODULES)
        report["buckets"] = {"note": "Skipped: target is an IP literal, no domain to derive bucket names from"}
        report["typosquat"] = {"note": "Skipped: target is an IP literal"}

    report["techstack"] = run_techstack_module(host)
    report["tls"] = run_tls_module(host)
    report["asn"] = run_asn_module(ips)

    if args.with_shodan:
        report["shodan"] = run_shodan_module(ips)

    if args.with_censys:
        report["censys"] = run_censys_module(ips)

    if args.with_portscan:
        report["portscan"] = run_portscan_module(
            host, ports=ports, concurrency=args.concurrency, timeout=args.timeout
        )

    report["risk_summary"] = build_risk_summary(report)
    _emit(report, args)


def write_output(report, path):
    text = json.dumps(report, indent=2, default=str)
    if path:
        with open(path, "w") as f:
            f.write(text)
        print(f"\nReport written to {path}")
    else:
        print(text)


def write_html_output(report, html_path, json_path):
    """Emit a single-file standalone HTML report with JSON embedded.

    The browser opens it directly — no dashboard.html required. It still
    renders identically to dashboard.html and accepts drag-and-drop of any
    other report JSON.
    """
    try:
        with open("dashboard.html", "r") as f:
            dashboard = f.read()
    except FileNotFoundError:
        sys.exit(
            "Could not find dashboard.html in the current directory. "
            "Run the tool from the project root, or pass an absolute HTML path."
        )

    json_text = json.dumps(report, indent=2, default=str)
    # Inject JSON into the empty-state script tag so renderReport() picks it up.
    payload = (
        '<script>window.__EMBEDDED_REPORT__ = '
        + json_text.replace("</script>", "<\\/script>")
        + ';</script>'
    )
    if '<script id="embedded-report">' in dashboard:
        html = dashboard.replace(
            '<script id="embedded-report"></script>', payload, 1
        )
    else:
        html = dashboard.replace("</head>", payload + "</head>", 1)

    with open(html_path, "w") as f:
        f.write(html)
    print(f"Standalone HTML report written to {html_path}")


def write_dashboard_copy(html_path, json_path):
    """Copy dashboard.html next to the report so users can also drag the
    JSON into the bundled viewer."""
    import shutil
    base = os.path.dirname(os.path.abspath(html_path))
    target = os.path.join(base, "dashboard.html")
    # Prefer cwd (project root in normal use), fall back to the directory
    # containing osint_recon.py so the test harness works regardless of CWD.
    src_candidates = [
        "dashboard.html",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"),
    ]
    for src in src_candidates:
        if os.path.exists(src):
            try:
                shutil.copyfile(src, target)
                print(f"Dashboard bundled at {target}")
            except OSError as e:
                print(f"Could not copy dashboard.html next to report: {e}")
            return


def build_parser():
    p = argparse.ArgumentParser(description="Purple Team OSINT Recon Tool")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own this target or have written authorization to assess it.",
    )
    p.add_argument("-o", "--output", help="Write JSON report to this path")
    p.add_argument("--csv", help="Export risk findings to CSV")
    p.add_argument("--sarif", help="Export findings as SARIF 2.1.0")
    p.add_argument(
        "--html",
        help="Also write a self-contained standalone HTML report to this path",
    )
    sub = p.add_subparsers(dest="command", required=True)

    def add_target(p):
        p.add_argument(
            "domain",
            help="Target: a domain, a URL (scheme://host[:port][/path]), or an IP literal",
        )

    d = sub.add_parser("domain", help="WHOIS + DNS + subdomain enumeration")
    add_target(d)
    d.set_defaults(func=cmd_domain)

    e = sub.add_parser("exposure", help="SPF/DMARC + cert-leak + OSINT dork suggestions")
    add_target(e)
    e.set_defaults(func=cmd_exposure)

    b = sub.add_parser("breach", help="Check org emails against HaveIBeenPwned")
    add_target(b)
    b.add_argument("--emails", nargs="+", help="Email addresses to check")
    b.set_defaults(func=cmd_breach)

    t = sub.add_parser("techstack", help="HTTP headers, server banners, missing security headers")
    add_target(t)
    t.set_defaults(func=cmd_techstack)

    tl = sub.add_parser("tls", help="TLS certificate expiry, issuer, SANs, self-signed check")
    add_target(tl)
    tl.add_argument("--port", type=int, default=443)
    tl.set_defaults(func=cmd_tls)

    bk = sub.add_parser("buckets", help="Passive check for common S3/GCS/Azure bucket name exposure")
    add_target(bk)
    bk.add_argument("--org-name", help="Organization name to derive bucket-name guesses from")
    bk.set_defaults(func=cmd_buckets)

    rp = sub.add_parser("repos", help="GitHub code search for domain-referencing secrets/config")
    add_target(rp)
    rp.set_defaults(func=cmd_repos)

    wb = sub.add_parser("wayback", help="Wayback Machine CDX lookup for historically archived paths")
    add_target(wb)
    wb.set_defaults(func=cmd_wayback)

    sh = sub.add_parser("shodan", help="Open ports/service banners for resolved IPs (needs SHODAN_API_KEY)")
    add_target(sh)
    sh.set_defaults(func=cmd_shodan)

    ts = sub.add_parser("typosquat", help="Check registered status of common lookalike/typosquat domains")
    add_target(ts)
    ts.set_defaults(func=cmd_typosquat)

    an = sub.add_parser("asn", help="ASN/network ownership lookup for resolved IPs via BGPView")
    add_target(an)
    an.set_defaults(func=cmd_asn)

    js = sub.add_parser("jsfiles", help="Scan linked JS files for hardcoded secret patterns (redacted output)")
    add_target(js)
    js.set_defaults(func=cmd_jsfiles)

    ps = sub.add_parser(
        "portscan",
        help="ACTIVE TCP-connect port/service scan (IP targets only)",
    )
    ps.add_argument("target", help="IPv4 or IPv6 literal — domains are rejected")
    ps.add_argument(
        "--ports",
        help="Comma-separated port list (default: curated set of common services)",
    )
    ps.add_argument("--concurrency", type=int, default=32, help="Parallel probes (default 32)")
    ps.add_argument("--timeout", type=float, default=2.0, help="Per-port timeout seconds (default 2)")
    ps.set_defaults(func=cmd_portscan)

    f = sub.add_parser("full", help="Run all applicable modules and build a consolidated report")
    add_target(f)
    f.add_argument("--emails", nargs="+", default=[], help="Email addresses to check for breaches")
    f.add_argument("--org-name", help="Organization name to derive bucket-name guesses from")
    f.add_argument("--with-shodan", action="store_true", help="Also run the Shodan module (needs SHODAN_API_KEY)")
    f.add_argument("--with-censys", action="store_true", help="Also run Censys host lookups (needs CENSYS_API_ID and CENSYS_API_SECRET)")
    f.add_argument(
        "--with-portscan",
        action="store_true",
        help="Also run the active portscan module (target must be a domain or IP you own)",
    )
    f.add_argument(
        "--ports",
        help="Comma-separated port list for --with-portscan (default: curated set)",
    )
    f.add_argument("--concurrency", type=int, default=32, help="Parallel portscan probes (default 32)")
    f.add_argument("--timeout", type=float, default=2.0, help="Per-port timeout seconds for portscan (default 2)")
    f.set_defaults(func=cmd_full)

    return p


def main():
    banner()
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    configure_logging()
    main()
