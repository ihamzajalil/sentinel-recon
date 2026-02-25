# 🛡️ Sentinel-Recon

**By Hamza Jalil**

> *Nmap is great — but full recon still means running a dozen tools manually, copying outputs, and stitching everything together yourself. Sentinel-Recon automates the entire reconnaissance phase in a single command, saving time and effort.*

Sentinel-Recon is an automated offensive reconnaissance tool that chains together port scanning, DNS enumeration, WHOIS lookup, subdomain discovery, HTTP probing, TLS analysis, directory probing, web crawling, technology detection, and more — all from a single command, with structured JSON output and a clean HTML report at the end.

---

## ✨ What It Does

Instead of running:
```
nmap → manual subdomain enum → whois → dig → curl headers → sslscan → gobuster → wappalyzer...
```

You just run:
```bash
python main.py target.com --all
```

And get everything — port scan, open service identification, DNS records, subdomains, WHOIS, TLS certificate details (including SANs that reveal internal hostnames), HTTP service fingerprinting, directory probing, web crawling with JavaScript support, technology stack detection — all saved to JSON and rendered as a dark-themed HTML report.

---

## 📋 Requirements

- Python 3.7+
- Go (for Katana crawler — optional but recommended)

### Installation

```bash
# Clone the repo
git clone https://github.com/yourusername/sentinel-recon.git
cd sentinel-recon

# Install Python dependencies
pip install -r requirements.txt
```

### Install Katana (Recommended — enables JS crawling)

```bash
# Requires Go: https://go.dev/dl
go install github.com/projectdiscovery/katana/cmd/katana@latest
```

Katana is detected automatically. Without it the tool falls back to a Python crawler that doesn't execute JavaScript.

---

## 🚀 Usage

```bash
python main.py <target> [module flags] [options]
```

`<target>` can be a domain (`example.com`) or IP address (`192.168.1.1`). The tool auto-detects which pipeline to run.

---

## 📦 Modules

| Flag | Module | Description |
|------|--------|-------------|
| `--all` | Full Pipeline | Run every module in sequence |
| `--portscan` | Port Scanner | Two-phase scan: fast discovery → deep enumeration |
| `--dns` | DNS Enumeration | A, AAAA, MX, NS, TXT, SOA records |
| `--subdomains` | Subdomain Enum | Certificate transparency + DNS bruteforce |
| `--whois` | WHOIS Lookup | Registrar, dates, nameservers |
| `--http-probe` | HTTP Probe | Status codes, titles, server headers, cookies, body flags |
| `--tls-recon` | TLS Recon | Certificate CN, SANs, issuer, expiry, cipher, weak config |
| `--dir-probe` | Directory Probe | 92 curated high-value paths (robots.txt, .git, .env, admin, API docs...) |
| `--crawler` | Web Crawler | Katana (JS-capable) or Python fallback |
| `--extractor` | Data Extractor | JS files and parameterized URLs from crawled pages |
| `--tech-detect` | Tech Detection | Wappalyzer fingerprinting + header/JS analysis |
| `--banner` | Banner Grab | Raw TCP service banners |
| `--reverse-dns` | Reverse DNS | PTR record, ASN, org, cloud provider, netblock, CIDRs |

---

## 🔍 How Port Scanning Works

The scanner runs in two phases to be fast without missing anything:

**Phase 1 — Discovery** (300 threads, 0.5s timeout)
Sweeps all common ports simultaneously to find which ones are open. Completes in ~1 second.

**Phase 2 — Enumeration** (only open ports)
Deep probes each open port: grabs the service banner, identifies the service, checks for TLS, extracts certificate info. All downstream modules (HTTP probe, TLS recon, dir probe) reuse these results — no rescanning.

```
[*] Phase 1 — Port Discovery (43 ports, 300 threads)
[+] Open Ports Found: [80, 443, 8080, 8443]
[*] Phase 2 — Deep Enumeration (4 open ports)
```

---

## 💡 Examples

### Full domain recon
```bash
python main.py target.com --all
```

### Full IP recon
```bash
python main.py 192.168.1.1 --all
```

### Port scan only
```bash
# Common ports
python main.py target.com --portscan

# Specific ports
python main.py target.com --portscan -p 80,443,8080

# Port range
python main.py target.com --portscan -p 1-1000

# All 65535 ports
python main.py target.com --portscan --full-scan
```

### Individual modules
```bash
python main.py target.com --dns
python main.py target.com --subdomains
python main.py target.com --whois
python main.py target.com --http-probe
python main.py target.com --tls-recon
python main.py target.com --dir-probe
python main.py target.com --reverse-dns      # IP targets
python main.py target.com --tech-detect
```

### Combine modules
```bash
# DNS + port scan
python main.py target.com --dns --portscan

# Crawl and extract endpoints
python main.py target.com --crawler --extractor

# Port scan + banner grab
python main.py target.com --portscan --banner
```

### Output options
```bash
# Verbose mode
python main.py target.com --all -v

# JSON output only (no report)
python main.py target.com --all -f json

# Custom output filename
python main.py target.com --all -o my_scan
```

---

## ⚙️ Options

| Option | Default | Description |
|--------|---------|-------------|
| `-p, --ports` | common | Ports to scan: `80,443` or `1-1000` |
| `--full-scan` | off | Scan all 65535 ports in Phase 1 |
| `-t, --timeout` | 1.5s | Connection timeout |
| `-w, --workers` | 300 | Threads for port discovery |
| `-f, --format` | text | Output format: `text`, `json`, `html` |
| `-o, --output` | auto | Custom filename for results |
| `-v, --verbose` | off | Enable debug logging |
| `--python-crawler` | off | Force Python crawler instead of Katana |

---

## 📁 Output

Every scan saves results automatically:

```
Results/
├── domain_2026-02-25_17-03-04.json     ← full structured data
├── http_probe_2026-02-25_16-28-27.json
└── reverse_dns_2026-02-25_16-28-44.json

reports/
├── target.com_2026_02_25_17_03.txt     ← text report
└── target.com_2026_02_25_17_03.html    ← dark-themed HTML report
```

Open the HTML report in any browser for a full structured view of all findings.

---

## 🐳 Docker Usage

```bash
# Build
docker-compose build

# Full scan
docker-compose run --rm recon target.com --all

# Port scan only
docker-compose run --rm recon target.com --portscan

# Pure Docker (without compose)
docker build -t sentinel-recon .
docker run --rm \
  -v $(pwd)/Results:/app/Results \
  -v $(pwd)/reports:/app/reports \
  sentinel-recon target.com --all
```

---

## 🗺️ Pipelines

**Domain pipeline** (`--all` on a domain):
```
dns → subdomains → whois → tech_detect → portscan → http_probe → tls_recon → dir_probe → crawler → extractor
```

**IP pipeline** (`--all` on an IP):
```
portscan → reverse_dns → http_probe → tls_recon → dir_probe → banner → tech_detect
```

---

## ⚠️ Legal Notice

This tool is intended for authorized security assessments only. Only use Sentinel-Recon against systems you own or have explicit written permission to test. Unauthorized scanning is illegal.

---

*Sentinel-Recon — by Hamza Jalil*