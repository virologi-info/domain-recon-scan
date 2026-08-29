#!/usr/bin/env python3
"""
Defensive domain reconnaissance helper.

Enumerates a bounded subdomain wordlist, resolves A/AAAA addresses using the
system resolver, and performs lightweight HTTP(S) probes. It does not exploit
services. Use only for assets you own or are explicitly authorized to test.
"""

import argparse
import datetime
import html
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from collections import Counter

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test", "beta",
    "portal", "secure", "login", "sso", "vpn", "remote", "webmail", "cpanel",
    "docs", "blog", "shop", "store", "m", "mobile", "app", "dashboard",
    "git", "gitlab", "jenkins", "ci", "status", "monitor", "grafana",
    "kibana", "elastic", "db", "mysql", "redis", "old", "new", "demo",
    "internal", "intranet", "intra", "help", "support", "cdn", "static",
    "assets", "img", "images", "media", "upload", "files", "download",
    "beta2", "qa", "uat", "sandbox", "prod", "production", "stage",
]

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$",
    re.I,
)


def normalize_domain(value):
    domain = (value or "").strip().lower().rstrip(".")
    if "://" in domain or "/" in domain or ":" in domain:
        raise ValueError("masukkan nama domain saja, tanpa scheme/path/port")
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError("format domain tidak valid")
    return domain


def resolve(host):
    """Resolve A/AAAA-style addresses via the system resolver."""
    records = []
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return records

    for info in infos:
        if info[0] == socket.AF_INET:
            family = "IPv4"
        elif info[0] == socket.AF_INET6:
            family = "IPv6"
        else:
            continue
        address = info[4][0]
        item = (family, address)
        if item not in records:
            records.append(item)
    return records


def canonical_name(host):
    try:
        canonical, _, _ = socket.gethostbyname_ex(host)
        return canonical if canonical and canonical != host else None
    except socket.gaierror:
        return None


def _ssl_context(insecure=False):
    if not insecure:
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _extract_title(body):
    if not body:
        return None
    text = body.decode("utf-8", "ignore")
    match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:200] or None


def http_probe(host, timeout=5, insecure=False):
    """
    Probe HTTPS then HTTP. TLS verification is enabled by default.
    Uses HEAD first, then a small GET only when needed for the HTML title.
    """
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        context = _ssl_context(insecure) if scheme == "https" else None
        try:
            head = urllib.request.Request(
                url,
                method="HEAD",
                headers={"User-Agent": "recon-scan/2.0"},
            )
            with urllib.request.urlopen(head, timeout=timeout, context=context) as response:
                status = response.status
                server = response.headers.get("Server")
        except urllib.error.HTTPError as exc:
            status = exc.code
            server = exc.headers.get("Server") if exc.headers else None
        except (urllib.error.URLError, TimeoutError, ssl.SSLError):
            continue

        title = None
        try:
            get = urllib.request.Request(
                url,
                method="GET",
                headers={"User-Agent": "recon-scan/2.0", "Range": "bytes=0-65535"},
            )
            with urllib.request.urlopen(get, timeout=timeout, context=context) as response:
                title = _extract_title(response.read(65536))
                status = response.status
                server = response.headers.get("Server") or server
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ssl.SSLError):
            pass

        return {
            "scheme": scheme,
            "status": status,
            "server": server,
            "title": title,
        }
    return None


def scan_domain(domain, wordlist, on_progress=None, insecure=False):
    domain = normalize_domain(domain)
    results = {
        "domain": domain,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "hosts": [],
        "stats": {"alive": 0, "dead": 0, "http": 0},
    }

    candidates = [domain] + [f"{sub}.{domain}" for sub in wordlist]
    total = len(candidates)

    for done, host in enumerate(candidates, 1):
        records = resolve(host)
        alive = bool(records)
        http = None
        cname = None

        if alive:
            results["stats"]["alive"] += 1
            cname = canonical_name(host)
            http = http_probe(host, insecure=insecure)
            if http:
                results["stats"]["http"] += 1
            results["hosts"].append({
                "host": host,
                "records": records,
                "canonical_name": cname,
                "http": http,
                "is_alive": True,
            })
        else:
            results["stats"]["dead"] += 1

        if on_progress:
            on_progress(
                done,
                total,
                host,
                alive,
                bool(http),
                results["stats"]["alive"],
                results["stats"]["http"],
                results["stats"]["dead"],
            )

    return results


def render_live(done, total, host, last_alive, last_http, alive_count, http_count, dead_count):
    width = 36
    ratio = done / max(total, 1)
    filled = int(width * ratio)
    progress = "#" * filled + "-" * (width - filled)

    alive_w = int(20 * alive_count / max(total, 1))
    http_w = int(20 * http_count / max(total, 1))
    print(
        f"\r[{progress}] {done}/{total} "
        f"alive={alive_count} http={http_count} dead={dead_count} "
        f"last={host} ({'alive' if last_alive else 'dead'})",
        end="",
        flush=True,
    )
    if done == total:
        print()
        print(f"alive {'█' * alive_w}{'░' * (20-alive_w)}")
        print(f"http  {'█' * http_w}{'░' * (20-http_w)}")


def render_html(results, out_path):
    status_counter = Counter(
        str(host["http"]["status"])
        for host in results["hosts"]
        if host.get("http")
    )

    rows = []
    for host in results["hosts"]:
        records = ", ".join(
            f"{family}:{address}" for family, address in host["records"]
        ) or "-"
        http_cell = "-"
        if host.get("http"):
            response = host["http"]
            parts = [
                f"{response['scheme']}://",
                f"HTTP {response['status']}",
            ]
            if response.get("server"):
                parts.append(response["server"])
            if response.get("title"):
                parts.append(response["title"])
            http_cell = " | ".join(parts)

        rows.append(
            "<tr>"
            f"<td>{html.escape(host['host'])}</td>"
            f"<td>{html.escape(records)}</td>"
            f"<td>{html.escape(host.get('canonical_name') or '-')}</td>"
            f"<td>{html.escape(http_cell)}</td>"
            "</tr>"
        )

    labels = json.dumps(list(status_counter.keys()))
    values = json.dumps(list(status_counter.values()))
    safe_domain = html.escape(results["domain"])
    safe_timestamp = html.escape(results["timestamp"])

    document = f"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>Recon Report — {safe_domain}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
body {{font-family:-apple-system,BlinkMacSystemFont,sans-serif;margin:2rem;background:#f5f7fa;color:#222}}
.card {{background:#fff;border-radius:10px;padding:1rem;margin:.5rem;display:inline-block}}
table {{border-collapse:collapse;width:100%;background:#fff}}
th,td {{padding:.6rem;border-bottom:1px solid #ddd;text-align:left}}
th {{background:#34495e;color:white}}
</style>
</head>
<body>
<h1>Recon Report — {safe_domain}</h1>
<p>Generated: {safe_timestamp}</p>
<div class="card">Alive: {results['stats']['alive']}</div>
<div class="card">HTTP: {results['stats']['http']}</div>
<div class="card">No DNS: {results['stats']['dead']}</div>
<canvas id="statusChart"></canvas>
<table>
<thead><tr><th>Host</th><th>A/AAAA</th><th>Canonical name</th><th>HTTP</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
<script>
new Chart(document.getElementById('statusChart'), {{
  type:'bar',
  data:{{labels:{labels},datasets:[{{label:'HTTP status',data:{values}}}]}}
}});
</script>
</body></html>"""

    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(document)


def load_wordlist(path):
    with open(path, "r", encoding="utf-8") as handle:
        values = []
        for line in handle:
            value = line.strip().lower()
            if not value or value.startswith("#"):
                continue
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value):
                raise ValueError(f"subdomain label tidak valid: {value!r}")
            values.append(value)
    return list(dict.fromkeys(values))


def main():
    parser = argparse.ArgumentParser(description="Authorized domain recon scanner")
    parser.add_argument("domain", help="domain target, tanpa http://")
    parser.add_argument("--wordlist", metavar="FILE")
    parser.add_argument("--report", metavar="FILE", help="save JSON report")
    parser.add_argument("--html", metavar="FILE", help="save HTML report")
    parser.add_argument("--live", action="store_true")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="disable TLS certificate verification (explicit opt-in)",
    )
    args = parser.parse_args()

    try:
        domain = normalize_domain(args.domain)
        wordlist = load_wordlist(args.wordlist) if args.wordlist else DEFAULT_WORDLIST
    except (ValueError, OSError) as exc:
        print(f"[!] input error: {exc}")
        return 2

    print(f"Scanning {domain} ({len(wordlist)} subdomain labels)...")
    callback = render_live if args.live else None
    results = scan_domain(domain, wordlist, callback, insecure=args.insecure)

    print(
        f"Alive: {results['stats']['alive']} | "
        f"HTTP: {results['stats']['http']} | "
        f"No-DNS: {results['stats']['dead']}"
    )
    for host in results["hosts"]:
        http = host.get("http")
        detail = f" HTTP {http['status']}" if http else ""
        print(f"● {host['host']}{detail}")

    if args.report:
        with open(args.report, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2, ensure_ascii=False)
        print(f"JSON: {args.report}")
    if args.html:
        render_html(results, args.html)
        print(f"HTML: {args.html}")

    print("Gunakan hanya pada aset yang Anda miliki atau berwenang uji.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
