# ⚡ NetRecon

<p align="center">
  <strong>NETWORK & WEB RECONNAISSANCE TOOL</strong>
</p>

<p align="center">
  A modular, multithreaded Python tool for network and web reconnaissance.
  <br>
  Discover. Analyze. Understand.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.0.0-00ff88?style=for-the-badge" alt="Version 1.0.0">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge" alt="MIT License">
  <img src="https://img.shields.io/badge/Dependencies-None-555555?style=for-the-badge" alt="No third-party dependencies">
</p>

---

## Overview

**NetRecon** is a lightweight, modular reconnaissance tool designed to collect useful network and web information through a conservative, multithreaded workflow.

It combines DNS resolution, TCP connect checks, basic banner collection, TLS certificate inspection, HTTP(S) metadata analysis, DNS-based subdomain discovery, and structured JSON reporting.

NetRecon focuses on visibility and information gathering — not exploitation.

## Features

| Feature | Description |
|---|---|
| **Target Handling** | Hostname, URL, IPv4 and IPv6 normalization |
| **DNS Resolution** | IPv4 and IPv6 address resolution |
| **TCP Scanning** | Bounded concurrent TCP connect checks |
| **Banner Grabbing** | Best-effort service banner collection |
| **TLS Inspection** | Certificate metadata and validation |
| **Web Analysis** | HTTP(S) metadata and security headers |
| **Technology Hints** | Basic technology and WAF/CDN indicators |
| **Public File Checks** | robots.txt, sitemap.xml and security.txt |
| **Subdomain Discovery** | Wordlist-based DNS enumeration |
| **JSON Reporting** | Structured reports with timestamps and scan summaries |

## Preview

```text
  _   _      _   ____                      
 | \ | | ___| |_|  _ \ ___  ___ ___  _ __
 |  \| |/ _ \ __| |_) / _ \/ __/ _ \| '_ \
 | |\  |  __/ |_|  _ <  __/ (_| (_) | | | |
 |_| \_|\___|\__|_| \_\___|\___\___/|_| |_|

       Network & Web Reconnaissance
```

## Requirements

- Python **3.10 or newer**
- No third-party Python dependencies

## Installation

```bash
git clone https://github.com/Taha-X-cyber/NetRecon.git
cd NetRecon
```

## Quick Start

Display available options:

```bash
python -m netrecon --help
```

Basic reconnaissance:

```bash
python -m netrecon example.com
```

Specify TCP ports:

```bash
python -m netrecon example.com --ports 80,443,8080
```

Enable subdomain discovery:

```bash
python -m netrecon example.com --subdomains
```

Use a custom wordlist:

```bash
python -m netrecon example.com --subdomains --wordlist wordlists/subdomains.txt
```

Local-only smoke test:

```bash
python -m netrecon 127.0.0.1 --ports 22,80,443 --no-web --no-tls
```

## Command-Line Options

| Option | Description |
|---|---|
| `target` | Hostname, domain, URL, IPv4 or IPv6 |
| `-p`, `--ports` | TCP ports or ranges, e.g. `22,80,443,8000-8010` |
| `-o`, `--output` | JSON report output path |
| `--timeout` | Per-connection timeout (0.2–10 seconds) |
| `--workers` | Concurrent TCP checks (1–20) |
| `--no-banners` | Disable banner collection |
| `--subdomains` | Enable DNS-based subdomain discovery |
| `--wordlist` | Subdomain wordlist path |
| `--no-web` | Disable HTTP(S) checks |
| `--no-tls` | Disable TLS certificate inspection |
| `--no-port-scan` | Disable TCP port checks |

## Project Structure

```text
NetRecon/
├── netrecon/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── config.py
│   ├── ports.py
│   ├── reporter.py
│   ├── scanner.py
│   ├── subdomains.py
│   ├── targets.py
│   ├── tls_inspector.py
│   └── web_analyzer.py
├── tests/
├── wordlists/
├── examples/
├── reports/
├── README.md
├── LICENSE
├── requirements.txt
└── .gitignore
```

## Testing

Run the unit test suite:

```bash
python -m unittest discover -s tests -v
```

## Technical Notes & Limitations

- Port scanning uses TCP connect checks only. UDP scanning is not implemented.
- A connection timeout is reported as `timeout`, not automatically classified as `filtered`.
- Banner collection is best-effort; many services do not disclose identifying information.
- TLS inspection uses the platform trust store and standard hostname validation.
- Technology and WAF/CDN identification is heuristic and may produce false positives or miss services.
- Subdomain discovery depends on the supplied wordlist and DNS responses; it is not exhaustive.
- Wildcard DNS may make discovered subdomains ambiguous.
- HTTP(S) checks are metadata-oriented and do not perform authentication bypass, exploitation, or intrusive payload testing.

## Responsible Use

NetRecon is intended for educational purposes and authorized security assessment.

Only assess systems you own or have explicit written permission to test. Confirm the permitted targets, ports, testing window, concurrency limits, and prohibited activities before running scans.

---

<p align="center">
  <strong>NetRecon v1.0.0</strong>
  <br>
  Built with Python by <a href="https://github.com/Taha-X-cyber">Taha-X-cyber</a>
  <br><br>
  <sub>Discover. Analyze. Understand.</sub>
</p>