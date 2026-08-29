# Domain Recon Scan

A lightweight **defensive/authorized reconnaissance** helper for mapping a domain's basic externally visible surface.

## What it does

- Enumerates a bounded built-in subdomain wordlist or a user-supplied wordlist.
- Resolves IPv4/IPv6 addresses through the system resolver.
- Records the resolver's canonical host name when available.
- Probes HTTPS first, then HTTP, using lightweight HEAD/GET requests.
- Extracts HTTP status, `Server` header, and a bounded HTML `<title>`.
- Produces terminal, JSON, and optional HTML output.

This tool does **not** claim to query MX/TXT records and does not confirm vulnerabilities.

## Usage

```bash
python3 recon-scan.py example.com
python3 recon-scan.py example.com --live
python3 recon-scan.py example.com --report report.json --html report.html
python3 recon-scan.py example.com --wordlist subdomains.txt
```

TLS certificate verification is **enabled by default**. For a lab with a self-signed certificate, explicit opt-in is required:

```bash
python3 recon-scan.py lab.example.com --insecure
```

## Safety and scope

Use only for systems you own or are explicitly authorized to test. The scanner performs DNS resolution and HTTP requests; it is not an exploit tool.

## Development

Regression tests run with `pytest` through GitHub Actions.
