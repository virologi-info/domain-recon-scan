# Domain Recon Scanner

A lightweight, dependency-free **defensive** recon tool that maps a domain's attack surface: subdomain enumeration, DNS records, and HTTP endpoint probing — all **non-destructive**.

## Features

- **Subdomain enumeration** — probes common subdomains (www, mail, api, dev, admin, etc.) via DNS
- **DNS records** — resolves IPv4/IPv6 and CNAME
- **HTTP probing** — checks HTTPS/HTTP status, server header, and redirects
- **Live visualization** — real-time progress bar and ASCII charts while scanning (`--live`)
- **Interactive HTML report** — Chart.js visualizations (HTTP status distribution, alive vs no-DNS) plus a host table (`--html`)
- **JSON report** — machine-readable output for CI/analysis (`--report`)
- **Self-contained** — pure Python stdlib, no dependencies

## Usage

```bash
# Real-time terminal visualization
python3 recon-scan.py example.com --live

# Interactive HTML report with charts
python3 recon-scan.py example.com --html report.html

# JSON report for CI / further analysis
python3 recon-scan.py example.com --report out.json

# Custom subdomain wordlist
python3 recon-scan.py example.com --wordlist my_subs.txt
```

## Live visualization example

While scanning, the terminal shows an updating progress bar and ASCII charts:

```
[##############----] 30/62 (48%)  last: mail.example.com  ALIVE
    alive ██░░░░░░░░░░░░░░░░░░  http █░░░░░░░░░░░░░░░░░░░  dead=27
```

After completion, a summary is printed:

```
===== HASIL RECON (live summary) =====
Total dipindai : 62
Alive          : 2  █░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░
HTTP response  : 2  █░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░
No-DNS (dead)  : 60
=====================================
```

## HTML report

The `--html` report is an interactive dashboard (Chart.js via CDN):
- Summary cards (hosts checked, alive, HTTP responding, no-DNS)
- **HTTP Status Distribution** bar chart
- **Alive vs No-DNS** doughnut chart
- Full host table (records, CNAME, HTTP status)

## Important disclaimer

This tool is **defensive/non-destructive** — it only performs DNS resolution and HTTP HEAD probes. **Use it only on domains you are authorized to test** (your own infrastructure or an in-scope bug bounty program). Scanning domains you do not own without permission may be illegal.

The default wordlist is intentionally small; for full recon use a larger wordlist.
