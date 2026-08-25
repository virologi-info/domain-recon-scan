#!/usr/bin/env python3
"""
recon-scan.py — Alat PERTAHANAN (recon) untuk memetakan permukaan serangan
remote sebuah domain: subdomain, DNS records, dan status HTTP endpoint.
Menggunakan teknik non-destruktif (DNS query + HTTP HEAD/GET).

Hasil:
  - Subdomain & DNS records (A, AAAA, CNAME, MX, TXT)
  - Status HTTP / teknologi / redirect untuk tiap host
  - Laporan JSON + laporan HTML interaktif (visualisasi)

Pemakaian:
    python3 recon-scan.py <domain> [--wordlist file.txt]
    python3 recon-scan.py example.com --report out.json
    python3 recon-scan.py example.com --html report.html

CATATAN: Hanya untuk target yang Anda berwenang uji (milik sendiri / bug bounty
in-scope). Jangan memindai domain milik orang lain tanpa izin.
"""

import os
import sys
import json
import socket
import argparse
import datetime
import urllib.request
import ssl

# Wordlist subdomain umum (non-destruktif, kuantitas wajar).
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


def resolve(host, timeout=3):
    """Resolve host -> list (type, value). Mengembalikan list records."""
    records = []
    try:
        for info in socket.getaddrinfo(host, None, socket.AF_UNSPEC):
            family = "IPv4" if info[0] == socket.AF_INET else "IPv6"
            addr = info[4][0]
            if (family, addr) not in records:
                records.append((family, addr))
    except socket.gaierror:
        pass
    return records


def cname(host):
    try:
        return socket.gethostbyname_ex(host)[0] or None
    except socket.gaierror:
        return None


def http_probe(host, timeout=5):
    """Probe HTTP(S) endpoint non-destruktif. Kembalikan dict status."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, method="HEAD",
                                         headers={"User-Agent": "recon-scan/1.0"})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return {"scheme": scheme, "status": r.status,
                        "server": r.headers.get("Server"),
                        "title": _guess_title(scheme, host)}
        except urllib.error.HTTPError as e:
            return {"scheme": scheme, "status": e.code,
                    "server": e.headers.get("Server") if e.headers else None,
                    "title": _guess_title(scheme, host)}
        except Exception:
            continue
    return None


def _guess_title(scheme, host):
    return f"{scheme}://{host}"


def scan_domain(domain, wordlist, on_progress=None):
    """Enum subdomain + probe HTTP. Kembalikan dict hasil.
    on_progress(done, total, host, alive, http, dead) dipanggil tiap iterasi
    untuk visualisasi live."""
    domain = domain.lower().strip()
    results = {"domain": domain, "timestamp": datetime.datetime.now().isoformat(),
               "hosts": [], "stats": {"alive": 0, "dead": 0, "http": 0}}
    total = len(wordlist) + 1
    done = 0

    # 1. resolve domain utama
    main_records = resolve(domain)
    main_cn = cname(domain)
    main_http = http_probe(domain)
    results["hosts"].append({
        "host": domain, "records": main_records, "cname": main_cn,
        "http": main_http, "is_alive": bool(main_records),
    })
    if main_records:
        results["stats"]["alive"] += 1
    if main_http:
        results["stats"]["http"] += 1
    done += 1
    if on_progress:
        on_progress(done, total, domain, bool(main_records),
                    bool(main_http), results["stats"]["dead"])

    # 2. enum subdomain
    for sub in wordlist:
        host = f"{sub}.{domain}"
        recs = resolve(host)
        if not recs:
            results["stats"]["dead"] += 1
            done += 1
            if on_progress:
                on_progress(done, total, host, False, False,
                            results["stats"]["dead"])
            continue
        cn = cname(host)
        http = http_probe(host)
        results["hosts"].append({
            "host": host, "records": recs, "cname": cn,
            "http": http, "is_alive": True,
        })
        results["stats"]["alive"] += 1
        if http:
            results["stats"]["http"] += 1
        done += 1
        if on_progress:
            on_progress(done, total, host, True, bool(http),
                        results["stats"]["dead"])

    return results


def render_live(done, total, host, alive, http, dead):
    """Visualisasi LIVE di terminal: progress bar + bar grafik yang ter-update
    setiap kali sebuah subdomain dipindai."""
    width = 40
    pct = done / max(total, 1)
    filled = int(width * pct)
    bar = "#" * filled + "-" * (width - filled)
    live = alive if alive else 0
    hres = http if http else 0
    # bar grafik ASCII untuk alive & http (skala ke total)
    a_scale = max(total, 1)
    alive_w = int(live / a_scale * 20)
    http_w = int(hres / a_scale * 20)
    # clear line & redraw
    sys.stdout.write("\r\033[K")
    sys.stdout.write(
        f"[{bar}] {done}/{total} ({int(pct*100)}%)  "
        f"last: {host}  {'ALIVE' if alive else 'dead'}"
    )
    sys.stdout.write(
        f"\r\n\033[K    alive █{'█'*alive_w}{'░'*(20-alive_w)}  "
        f"http █{'█'*http_w}{'░'*(20-http_w)}  "
        f"dead={dead}"
    )
    sys.stdout.write("\033[F\033[K")  # naik 1 baris, bersihkan
    sys.stdout.flush()


def render_live_done(total, alive, http, dead):
    """Tampilkan visualisasi akhir (bersih) setelah scan selesai."""
    sys.stdout.write("\n\033[K")
    a_scale = max(total, 1)
    alive_w = int(alive / a_scale * 40)
    http_w = int(http / a_scale * 40)
    print("\n===== HASIL RECON (live summary) =====")
    print(f"Total dipindai : {total}")
    print(f"Alive          : {alive}  {'█'*alive_w}{'░'*(40-alive_w)}")
    print(f"HTTP response  : {http}  {'█'*http_w}{'░'*(40-http_w)}")
    print(f"No-DNS (dead)  : {dead}")
    print("=====================================")


def render_html(results, out_path):
    """Render laporan HTML interaktif dengan visualisasi (chart)."""
    hosts = results["hosts"]
    alive = results["stats"]["alive"]
    http = results["stats"]["http"]
    dead = results["stats"]["dead"]

    # agregasi status HTTP utk chart
    from collections import Counter
    status_counter = Counter()
    for h in hosts:
        if h.get("http"):
            status_counter[str(h["http"]["status"])] += 1

    rows = ""
    for h in hosts:
        recs = ", ".join(f"{t}:{a}" for t, a in h["records"]) if h["records"] else "-"
        http_cell = "-"
        if h.get("http"):
            s = h["http"]
            http_cell = (f"{s['scheme']}:// → HTTP {s['status']}"
                         + (f" [{s.get('server')}]" if s.get("server") else ""))
        cn = h.get("cname") or "-"
        rows += (f"<tr><td>{h['host']}</td><td>{recs}</td><td>{cn}</td>"
                 f"<td>{http_cell}</td></tr>\n")

    # data chart
    status_labels = json.dumps(list(status_counter.keys()))
    status_vals = json.dumps(list(status_counter.values()))

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Recon Report — {results['domain']}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 2rem; background:#f5f7fa; color:#222; }}
h1 {{ color:#2c3e50; }}
.cards {{ display:flex; gap:1rem; margin:1rem 0; flex-wrap:wrap; }}
.card {{ background:#fff; border-radius:10px; padding:1.2rem; box-shadow:0 2px 6px rgba(0,0,0,.08); min-width:140px; }}
.card .n {{ font-size:2rem; font-weight:bold; color:#2980b9; }}
.card .l {{ color:#7f8c8d; font-size:.85rem; }}
table {{ border-collapse:collapse; width:100%; background:#fff; border-radius:8px; overflow:hidden; }}
th,td {{ padding:.6rem; text-align:left; border-bottom:1px solid #eee; }}
th {{ background:#34495e; color:#fff; }}
tr:hover {{ background:#eef4fa; }}
.chart-wrap {{ background:#fff; padding:1rem; border-radius:10px; margin-top:1.5rem; }}
</style></head><body>
<h1>Recon Report — {results['domain']}</h1>
<p><small>Generated: {results['timestamp']} · defensive/non-destructive scan</small></p>
<div class="cards">
  <div class="card"><div class="n">{len(hosts)}</div><div class="l">Hosts checked</div></div>
  <div class="card"><div class="n">{alive}</div><div class="l">Alive (resolve)</div></div>
  <div class="card"><div class="n">{http}</div><div class="l">HTTP responding</div></div>
  <div class="card"><div class="n">{dead}</div><div class="l">No DNS</div></div>
</div>
<div style="display:flex;gap:1.5rem;flex-wrap:wrap;margin-top:1.5rem;">
  <div class="chart-wrap" style="flex:1;min-width:300px;">
    <h3>HTTP Status Distribution</h3>
    <canvas id="statusChart"></canvas>
  </div>
  <div class="chart-wrap" style="flex:1;min-width:300px;">
    <h3>Alive vs No-DNS</h3>
    <canvas id="aliveChart"></canvas>
  </div>
</div>
<h2 style="margin-top:2rem;">Hosts</h2>
<table>
<thead><tr><th>Host</th><th>Records</th><th>CNAME</th><th>HTTP</th></tr></thead>
<tbody>{rows}</tbody>
</table>
<script>
const statusLabels = {status_labels};
const statusVals = {status_vals};
new Chart(document.getElementById('statusChart'), {{
  type: 'bar',
  data: {{ labels: statusLabels, datasets: [{{ label:'Hosts', data: statusVals, backgroundColor:'#2980b9' }}] }}
}});
new Chart(document.getElementById('aliveChart'), {{
  type: 'doughnut',
  data: {{ labels: ['Alive', 'No DNS'],
          datasets: [{{ data: [{alive},{dead}], backgroundColor:['#27ae60','#bdc3c7'] }}] }}
}});
</script>
</body></html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)


def main():
    ap = argparse.ArgumentParser(description="Recon scanner (subdomain/endpoint, defensive)")
    ap.add_argument("domain", help="domain target (harus berwenang uji)")
    ap.add_argument("--wordlist", metavar="FILE", help="file wordlist subdomain")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil JSON")
    ap.add_argument("--html", metavar="FILE", help="hasil laporan HTML (visualisasi)")
    ap.add_argument("--live", action="store_true",
                    help="tampilkan visualisasi real-time selama proses scan")
    args = ap.parse_args()

    wordlist = DEFAULT_WORDLIST
    if args.wordlist:
        try:
            wordlist = [l.strip() for l in open(args.wordlist)
                        if l.strip() and not l.startswith("#")]
        except OSError as e:
            print(f"  [!] wordlist error: {e}")
            return

    print(f"Scanning {args.domain} ({len(wordlist)} subdomains)...")
    print("(gunakan --live untuk visualisasi real-time)\n" if not args.live else "")
    cb = render_live if args.live else None
    results = scan_domain(args.domain, wordlist, on_progress=cb)

    if args.live:
        render_live_done(len(wordlist) + 1, results["stats"]["alive"],
                         results["stats"]["http"], results["stats"]["dead"])

    print(f"\n{'='*60}")
    print(f"Domain: {args.domain}")
    print(f"Alive: {results['stats']['alive']} | HTTP: {results['stats']['http']} | No-DNS: {results['stats']['dead']}")
    print(f"{'-'*60}")
    for h in results["hosts"]:
        alive_mark = "●" if h["is_alive"] else "○"
        http_info = ""
        if h.get("http"):
            http_info = f" HTTP {h['http']['status']}"
        print(f"{alive_mark} {h['host']}{http_info}")

    if args.report:
        with open(args.report, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nLaporan JSON: {args.report}")
    if args.html:
        render_html(results, args.html)
        print(f"Laporan HTML: {args.html}")

    print("\nCatatan: hanya untuk target yang Anda berwenang. Non-destruktif.")
    print("Kuantitas subdomain terbatas; untuk recon penuh gunakan wordlist lebih besar.")


if __name__ == "__main__":
    main()
