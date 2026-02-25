"""
main.py
Offensive Recon Tool — Pipeline Router

Domain pipeline : dns → subdomains → whois → tech_detect → portscan → http_probe → tls_recon → dir_probe → crawler → extractor
IP pipeline     : portscan → reverse_dns → http_probe → tls_recon → dir_probe → banner → tech_detect
"""

import sys
import os
import logging
import argparse
import importlib
import json
from datetime import datetime

from modules import portscan
from modules import subdomains
from modules.dns import DNSModule
from modules import banner
from modules import crawler
from modules import extractor
from modules import tech_detect
from modules import validator
from modules import http_probe
from modules import reverse_dns
from modules import tls_recon
from modules import dir_probe


# =========================
# Logging
# =========================

def setup_logging(verbose: bool = False):
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )


# =========================
# File Helpers
# =========================

def ensure_results_directory():
    results_dir = os.path.join(os.getcwd(), "Results")
    if not os.path.exists(results_dir):
        os.makedirs(results_dir)
    return results_dir


def generate_filename(prefix: str = "scan", extension: str = "json"):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return f"{prefix}_{timestamp}.{extension}"


def save_results(results: dict, custom_filename: str = None):
    results_dir = ensure_results_directory()
    if custom_filename:
        filename = custom_filename if custom_filename.endswith('.json') else f"{custom_filename}.json"
    else:
        filename = generate_filename()
    filepath = os.path.join(results_dir, filename)
    try:
        with open(filepath, 'w') as f:
            json.dump(results, f, indent=2)
        logging.info(f"Results saved to: {filepath}")
        return filepath
    except Exception as e:
        logging.error(f"Failed to save results: {e}")
        return None


# =========================
# Argument Parsing
# =========================

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Offensive Recon Tool — Domain & IP Reconnaissance Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
TARGET-AWARE PIPELINES
  Domain  →  dns, subdomains, whois, tech_detect, portscan, http_probe, tls_recon, dir_probe, crawler, extractor
  IP      →  portscan, reverse_dns, http_probe, tls_recon, dir_probe, banner, tech_detect

EXAMPLES
  Auto-pipeline (no flags needed):
    python main.py 192.168.1.1              # Full IP pipeline
    python main.py example.com              # Full domain pipeline

  Specific modules:
    python main.py 192.168.1.1 --portscan --http-probe
    python main.py example.com --dns --subdomains
    python main.py example.com --all

  Port scan:
    python main.py 192.168.1.1 --portscan --full-scan
    python main.py 192.168.1.1 --portscan -p 80,443,8080
    python main.py 192.168.1.1 --portscan -p 1-1000

  Output:
    python main.py example.com --all -f json
    python main.py example.com --all -o my_scan
    python main.py example.com --all -f html
        """
    )

    parser.add_argument("target", help="Target domain or IP address")

    # ---- Module flags ----
    parser.add_argument("--portscan",    action="store_true", help="Two-phase port scan")
    parser.add_argument("--subdomains",  action="store_true", help="Subdomain enumeration (domain only)")
    parser.add_argument("--dns",         action="store_true", help="DNS enumeration (domain only)")
    parser.add_argument("--whois",       action="store_true", help="WHOIS lookup (domain only)")
    parser.add_argument("--banner",      action="store_true", help="Raw TCP banner grab")
    parser.add_argument("--crawler",     action="store_true", help="Web crawler")
    parser.add_argument("--extractor",   action="store_true", help="Extract JS files & params (requires --crawler)")
    parser.add_argument("--tech-detect", action="store_true", help="Technology detection")
    parser.add_argument("--http-probe",  action="store_true", help="HTTP service profiler")
    parser.add_argument("--tls-recon",   action="store_true", help="TLS certificate analysis")
    parser.add_argument("--dir-probe",   action="store_true", help="Sensitive path probe")
    parser.add_argument("--reverse-dns", action="store_true", help="Reverse DNS & network intel (IP only)")
    parser.add_argument("--all",         action="store_true", help="Run all modules for target type")

    # ---- Port scan options ----
    parser.add_argument("--full-scan",         action="store_true", help="Scan all 65535 ports in Phase 1")
    parser.add_argument("-p", "--ports",        help="Ports: '80,443' or '1-1000'", default=None)
    parser.add_argument("-t", "--timeout",      type=float, default=3.0,  help="Enumeration timeout seconds (default: 3.0)")
    parser.add_argument("--discovery-timeout",  type=float, default=0.5,  help="Phase 1 per-port timeout (default: 0.5)")
    parser.add_argument("-w", "--workers",      type=int,   default=300,  help="Phase 1 discovery threads (default: 300)")
    parser.add_argument("--enum-workers",       type=int,   default=20,   help="Phase 2 enumeration threads (default: 20)")

    # ---- Crawler options ----
    parser.add_argument("--python-crawler", action="store_true", help="Use Python crawler instead of Katana")
    parser.add_argument("--depth",          type=int, default=2,   help="Crawler depth (default: 2)")

    # ---- DNS options ----
    parser.add_argument("--dns-types",  help="DNS record types comma-separated", default=None)
    parser.add_argument("--nameserver", help="Custom nameserver IP",             default=None)

    # ---- Output options ----
    parser.add_argument("-f", "--format", choices=["text", "json", "html"], default="text")
    parser.add_argument("-o", "--output", help="Custom output filename (Results/ folder)", default=None)
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose/debug output")

    return parser.parse_args()


def parse_ports(port_string):
    if not port_string:
        return None
    if isinstance(port_string, (list, tuple)):
        return port_string
    if "-" in str(port_string):
        try:
            start, end = str(port_string).split("-")
            return (int(start.strip()), int(end.strip()))
        except ValueError:
            logging.error(f"Invalid port range: {port_string}")
            sys.exit(1)
    try:
        return [int(p.strip()) for p in str(port_string).split(",")]
    except ValueError:
        logging.error(f"Invalid port list: {port_string}")
        sys.exit(1)


# =========================
# Pipeline Definitions
# =========================

def get_domain_pipeline(args) -> list:
    if args.all:
        return [
            "dns", "subdomains", "whois", "tech_detect",
            "portscan", "http_probe", "tls_recon", "dir_probe",
            "crawler", "extractor"
        ]
    pipeline = []
    if args.dns:         pipeline.append("dns")
    if args.subdomains:  pipeline.append("subdomains")
    if args.whois:       pipeline.append("whois")
    if args.tech_detect: pipeline.append("tech_detect")
    if args.portscan:    pipeline.append("portscan")
    if args.http_probe:  pipeline.append("http_probe")
    if args.tls_recon:   pipeline.append("tls_recon")
    if args.dir_probe:   pipeline.append("dir_probe")
    if args.banner:      pipeline.append("banner")
    if args.crawler:     pipeline.append("crawler")
    if args.extractor:   pipeline.append("extractor")
    if not pipeline:
        pipeline = ["dns", "subdomains", "whois", "tech_detect"]
    return pipeline


def get_ip_pipeline(args) -> list:
    if args.all:
        return ["portscan", "reverse_dns", "http_probe", "tls_recon", "dir_probe", "banner", "tech_detect"]
    pipeline = []
    if args.portscan:    pipeline.append("portscan")
    if args.reverse_dns: pipeline.append("reverse_dns")
    if args.http_probe:  pipeline.append("http_probe")
    if args.tls_recon:   pipeline.append("tls_recon")
    if args.dir_probe:   pipeline.append("dir_probe")
    if args.banner:      pipeline.append("banner")
    if args.tech_detect: pipeline.append("tech_detect")
    if not pipeline:
        pipeline = ["portscan", "reverse_dns", "http_probe", "tls_recon", "dir_probe"]
    return pipeline


# =========================
# Module Runners
# =========================

def run_portscan(target: str, args) -> dict:
    logging.info(f"Starting port scan: {target}")
    config = {
        "timeout_discovery": args.discovery_timeout,
        "timeout_enum":      args.timeout,
        "max_workers":       args.workers,
        "enum_workers":      args.enum_workers,
        "full_scan":         args.full_scan,
        "grab_banners":      True,
        "check_tls":         True,
    }
    if args.ports:
        config["ports"] = args.ports
    # Print progress header before scan starts
    print(f"\n[*] Phase 1 — Port Discovery ({config.get('full_scan') and '65535' or 'common'} ports, {config['max_workers']} threads)")

    config["silent"] = True
    results = portscan.run(target, config)

    open_ports = results.get("port_scan", {}).get("open_port_numbers", [])
    if open_ports:
        print(f"\n[+] Open Ports Found: {open_ports}\n")
    else:
        print("\n[-] No open ports found\n")

    results["port_scan"]["target"] = target
    return results


def run_subdomain_enum(target: str) -> dict:
    logging.info(f"Starting subdomain enumeration: {target}")
    try:
        subdomains_list = subdomains.get_subdomains(target)
        return {
            "subdomain_enum": {
                "target":    target,
                "subdomains": subdomains_list,
                "count":     len(subdomains_list),
                "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        }
    except Exception as e:
        logging.error(f"Subdomain enumeration failed: {e}")
        return {"subdomain_enum": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_dns_enum(target: str, args) -> dict:
    logging.info(f"Starting DNS enumeration: {target}")
    try:
        dns_module = DNSModule(nameserver=args.nameserver)
        dns_types  = [t.strip().upper() for t in args.dns_types.split(",")] if args.dns_types else None
        records    = dns_module.run(target, types=dns_types)
        return {"dns_enum": {"target": target, "records": records, "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
    except Exception as e:
        logging.error(f"DNS enumeration failed: {e}")
        return {"dns_enum": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_whois_lookup(target: str) -> dict:
    logging.info(f"Starting WHOIS lookup: {target}")
    try:
        try:
            whois_lib = importlib.import_module("whois")
        except ModuleNotFoundError:
            return {"whois_lookup": {"target": target, "error": "python-whois not installed. Run: pip install python-whois", "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
        w = whois_lib.whois(target)
        return {"whois_lookup": {"target": target, "whois_data": str(w), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
    except Exception as e:
        logging.error(f"WHOIS failed: {e}")
        return {"whois_lookup": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_banner_grab(target: str, args, open_ports: list = None) -> dict:
    logging.info(f"Starting banner grab: {target}")
    try:
        ports = open_ports or (args.ports if args.ports else None)
        if isinstance(ports, tuple):
            ports = list(range(ports[0], ports[1] + 1))
        results = banner.run(target, ports=ports, timeout=args.timeout, max_workers=min(args.enum_workers, 20))
        return results
    except Exception as e:
        logging.error(f"Banner grab failed: {e}")
        return {"banner_grab": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_crawler(target: str, args) -> dict:
    use_katana   = not args.python_crawler
    crawler_type = "Katana" if use_katana else "Standard"
    if use_katana and not crawler.check_katana():
        logging.warning("Katana not found. Falling back to Python crawler.")
        use_katana   = False
        crawler_type = "Standard (Fallback)"
    logging.info(f"Starting crawler: {target} ({crawler_type})")
    try:
        urls = crawler.crawl_with_katana(target) if use_katana else crawler.crawl(target)
        if use_katana and not urls:
            logging.warning("Katana returned no URLs. Trying Python crawler.")
            urls         = crawler.crawl(target)
            crawler_type += " + Python Backup"
        return {"crawler": {"target": target, "urls": urls, "type": crawler_type, "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
    except Exception as e:
        logging.error(f"Crawler failed: {e}")
        return {"crawler": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_extractor(urls: list) -> dict:
    logging.info(f"Starting extractor on {len(urls)} URLs")
    try:
        data = extractor.extract(urls)
        return {"extractor": {"js_files": data.get("js_files", []), "parameters": data.get("parameters", []), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
    except Exception as e:
        logging.error(f"Extractor failed: {e}")
        return {"extractor": {"error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_tech_detection(target: str, verbose: bool = False) -> dict:
    logging.info(f"Starting technology detection: {target}")
    try:
        detector     = tech_detect.TechnologyDetector(target, verbose=verbose)
        tech_results = detector.detect_all()
        return {"tech_detect": {"target": target, "technologies": tech_results, "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
    except Exception as e:
        logging.error(f"Technology detection failed: {e}")
        return {"tech_detect": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_http_probe(target: str, open_ports: list = None) -> dict:
    logging.info(f"Starting HTTP probe: {target}")
    try:
        return http_probe.run(target, open_ports=open_ports)
    except Exception as e:
        logging.error(f"HTTP probe failed: {e}")
        return {"http_probe": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_tls_recon(target: str, open_ports: list = None) -> dict:
    logging.info(f"Starting TLS recon: {target}")
    try:
        return tls_recon.run(target, open_ports=open_ports)
    except Exception as e:
        logging.error(f"TLS recon failed: {e}")
        return {"tls_recon": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_dir_probe(target: str, open_ports: list = None) -> dict:
    logging.info(f"Starting directory probe: {target}")
    try:
        return dir_probe.run(target, open_ports=open_ports)
    except Exception as e:
        logging.error(f"Directory probe failed: {e}")
        return {"dir_probe": {"target": target, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


def run_reverse_dns(ip: str) -> dict:
    logging.info(f"Starting reverse DNS: {ip}")
    try:
        return reverse_dns.run(ip)
    except Exception as e:
        logging.error(f"Reverse DNS failed: {e}")
        return {"reverse_dns": {"ip": ip, "error": str(e), "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}


# =========================
# Print Functions
# =========================

def print_results(results: dict, output_format: str = "text"):
    if output_format == "json":
        print(json.dumps(results, indent=2))
        return
    if "port_scan"      in results: print_portscan_results(results)
    if "subdomain_enum" in results: print_subdomain_results(results)
    if "dns_enum"       in results: print_dns_results(results)
    if "whois_lookup"   in results: print_whois_results(results)
    if "banner_grab"    in results: print_banner_results(results)
    if "crawler"        in results: print_crawler_results(results)
    if "extractor"      in results: print_extractor_results(results)
    if "tech_detect"    in results: print_tech_detect_results(results)
    if "http_probe"     in results: print_http_probe_results(results)
    if "tls_recon"      in results: print_tls_recon_results(results)
    if "dir_probe"      in results: print_dir_probe_results(results)
    if "reverse_dns"    in results: print_reverse_dns_results(results)


def _header(title: str):
    print("\n" + "=" * 60)
    print(f"  {title}")
    print("=" * 60)


def print_portscan_results(results: dict):
    scan_data = results.get("port_scan", {})
    _header("PORT SCAN RESULTS")
    print(f"  Target        : {scan_data.get('target', 'N/A')}")
    print(f"  Resolved IP   : {scan_data.get('resolved_ip', 'N/A')}")
    print(f"  Scan Type     : {scan_data.get('scan_type', 'N/A')}")
    print(f"  Total Scanned : {scan_data.get('total_scanned', 'N/A')} ports")
    print(f"  Scan Time     : {scan_data.get('scan_time', 'N/A')}")
    if "error" in scan_data:
        print(f"\n  [-] ERROR: {scan_data['error']}\n")
        return
    open_ports = scan_data.get("open_ports", [])
    if not open_ports:
        print("\n  [-] No open ports found\n")
        return
    print(f"\n  {'PORT':<8} {'SERVICE':<18} {'TLS':<6} {'BANNER'}")
    print("  " + "-" * 70)
    for p in open_ports:
        port    = p.get("port", "?")
        service = p.get("service", "unknown")
        tls     = "YES" if p.get("tls") else "-"
        bnr     = p.get("banner", "")[:60].replace("\n", " ").replace("\r", "").strip()
        if bnr and not all(32 <= ord(c) < 127 or c in "\t" for c in bnr):
            bnr = "[binary — see tls_recon]"
        print(f"  {port:<8} {service:<18} {tls:<6} {bnr}")
    all_sans = []
    for p in open_ports:
        all_sans.extend(p.get("cert_sans", []))
    if all_sans:
        print(f"\n  [+] Hostnames from TLS certificates:")
        for san in sorted(set(all_sans)):
            print(f"      {san}")
    # Service observations — filter tool suggestions
    skip_kw = ["gobuster", "wordlist", "dirbuster", "crackmapexec", "mssqlclient",
                "evil-winrm", "redis-cli", "mongo ", "kubectl", "docker -H",
                "showmount", "ldapsearch", "windapsearch", "BlueKeep", "nmap -p"]
    notes = [(p["port"], note) for p in open_ports for note in p.get("notes", [])
             if not any(kw.lower() in note.lower() for kw in skip_kw)]
    if notes:
        print(f"\n  [*] Service Observations:")
        for port, note in notes:
            print(f"  [{port}] {note}")
    print()


def print_subdomain_results(results: dict):
    data = results.get("subdomain_enum", {})
    _header("SUBDOMAIN ENUMERATION")
    print(f"  Target : {data.get('target', 'N/A')}")
    print(f"  Time   : {data.get('scan_time', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    items = data.get("subdomains", [])
    print(f"\n  Found {len(items)}:\n") if items else print("\n  [-] No subdomains found\n")
    for s in items: print(f"    {s}")
    print()


def print_dns_results(results: dict):
    data = results.get("dns_enum", {})
    _header("DNS ENUMERATION")
    print(f"  Target : {data.get('target', 'N/A')}")
    print(f"  Time   : {data.get('scan_time', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    records = data.get("records", {})
    if not records:
        print("\n  [-] No DNS records found\n"); return
    print()
    for rtype, values in records.items():
        print(f"  {rtype}:")
        for v in values: print(f"    {v}")
    print()


def print_whois_results(results: dict):
    data = results.get("whois_lookup", {})
    _header("WHOIS LOOKUP")
    print(f"  Target : {data.get('target', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    info = data.get("whois_data", "")
    print(f"\n{info}\n" if info else "\n  [-] No data\n")


def print_banner_results(results: dict):
    data = results.get("banner_grab", {})
    _header("BANNER GRAB")
    print(f"  Target : {data.get('target', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    banners = data.get("banners", [])
    if not banners:
        print("\n  [-] No banners grabbed\n"); return
    print(f"\n  {len(banners)} banner(s):\n")
    for b in banners:
        print(f"  Port {b.get('port')} — {b.get('service', 'Unknown')}")
        print("  " + "-" * 40)
        text = b.get("banner", "")
        print(f"  {text[:200]}{'...' if len(text) > 200 else ''}\n")


def print_crawler_results(results: dict):
    data = results.get("crawler", {})
    _header("WEB CRAWLER")
    print(f"  Target : {data.get('target', 'N/A')} ({data.get('type', 'N/A')})")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    urls = data.get("urls", [])
    if not urls:
        print("\n  [-] No URLs found\n"); return
    print(f"\n  Found {len(urls)} URLs:\n")
    for url in urls: print(f"    {url}")
    print()


def print_extractor_results(results: dict):
    data = results.get("extractor", {})
    _header("EXTRACTOR")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    js_files = data.get("js_files", [])
    params   = data.get("parameters", [])
    if js_files:
        print(f"\n  JS Files ({len(js_files)}):\n")
        for js in js_files: print(f"    {js}")
    if params:
        print(f"\n  Parameterized URLs ({len(params)}):\n")
        for p in params: print(f"    {p}")
    if not js_files and not params:
        print("\n  [-] Nothing extracted\n")
    print()


def print_tech_detect_results(results: dict):
    data = results.get("tech_detect", {})
    _header("TECHNOLOGY DETECTION")
    print(f"  Target : {data.get('target', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    technologies = data.get("technologies", {})
    all_detected = technologies.get("all_detected", [])
    if not all_detected:
        print("\n  [-] No technologies detected\n")
    else:
        print(f"\n  Detected ({len(all_detected)}):\n")
        for tech in all_detected: print(f"    {tech}")
        if technologies.get("web_server"): print(f"\n  Web Servers : {', '.join(technologies['web_server'])}")
        if technologies.get("cms"):        print(f"  CMS         : {', '.join(technologies['cms'])}")
    print()


def print_http_probe_results(results: dict):
    data = results.get("http_probe", {})
    _header("HTTP PROBE")
    print(f"  Target : {data.get('target', 'N/A')}")
    print(f"  Time   : {data.get('scan_time', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    probe_results = data.get("results", [])
    if not probe_results:
        print("\n  [-] No HTTP services found\n"); return
    print(f"\n  Found {len(probe_results)} web service(s):\n")
    for r in probe_results:
        status = r.get("status_code", "?")
        url    = r.get("final_url") or r.get("url", "?")
        title  = r.get("title", "")
        server = r.get("server", "")
        print(f"  [{status}] {url}")
        if title:  print(f"         Title  : {title}")
        if server: print(f"         Server : {server}")
        skip = {"server"}
        for h, v in r.get("interesting_headers", {}).items():
            if h not in skip: print(f"         {h}: {v}")
        flags = r.get("body_flags", [])
        if flags: print(f"         Flags  : {', '.join(flags)}")
        chain = r.get("redirect_chain", [])
        if chain:
            print(f"         Redirects:")
            for hop in chain: print(f"           {hop.get('code')} {hop.get('from')} → {hop.get('to')}")
        cookies = r.get("cookies", [])
        if cookies: print(f"         Cookies: {', '.join(c['name'] for c in cookies)}")
        print()


def print_tls_recon_results(results: dict):
    data = results.get("tls_recon", {})
    _header("TLS RECON")
    print(f"  Target : {data.get('target', 'N/A')}")
    print(f"  Time   : {data.get('scan_time', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    tls_results = data.get("results", [])
    if not tls_results:
        print("\n  [-] No TLS services found\n"); return
    for r in tls_results:
        if r.get("error"): continue
        print(f"\n  Port {r.get('port')}")
        print(f"    TLS Version : {r.get('tls_version', 'N/A')}")
        print(f"    Cipher      : {r.get('cipher', 'N/A')}")
        print(f"    CN          : {r.get('cert_cn', 'N/A')}")
        print(f"    Issuer      : {r.get('cert_issuer', 'N/A')}")
        print(f"    Valid From  : {r.get('cert_valid_from', 'N/A')}")
        print(f"    Valid To    : {r.get('cert_valid_to', 'N/A')}")
        days = r.get("days_until_expiry")
        if days is not None:
            print(f"    Expiry      : {'EXPIRED' if days < 0 else f'{days} days remaining'}")
        flags = []
        if r.get("is_expired"):     flags.append("EXPIRED")
        if r.get("is_self_signed"): flags.append("self-signed")
        if r.get("is_wildcard"):    flags.append("wildcard")
        if flags: print(f"    Flags       : {', '.join(flags)}")
        weak = r.get("weak_config", [])
        if weak:
            print(f"    Weak Config :")
            for w in weak: print(f"      [!] {w}")
        sans = r.get("cert_sans", [])
        if sans:
            print(f"    SANs ({len(sans)}):")
            for san in sans: print(f"      {san}")
    all_sans = data.get("all_sans", [])
    if all_sans:
        print(f"\n  [+] All hostnames from certificates:")
        for san in all_sans: print(f"      {san}")
    print()


def print_dir_probe_results(results: dict):
    data = results.get("dir_probe", {})
    _header("DIRECTORY PROBE")
    print(f"  Target : {data.get('target', 'N/A')}")
    print(f"  Time   : {data.get('scan_time', 'N/A')}")
    if "error" in data:
        print(f"\n  [-] ERROR: {data['error']}\n"); return
    hits = data.get("hits", [])
    if not hits:
        print("\n  [-] No interesting paths found\n")
        print()
        return
    by_sev = data.get("by_severity", {})
    labels = {"high": "[HIGH]", "medium": "[MED] ", "low": "[LOW] ", "info": "[INFO]"}
    for severity in ("high", "medium", "low", "info"):
        items = by_sev.get(severity, [])
        if not items: continue
        print(f"\n  {labels[severity]} — {len(items)} finding(s):")
        for item in items:
            print(f"    {item.get('status')}  {item.get('path')}")
            print(f"         {item.get('description')}")
            if item.get("body_preview"):
                print(f"         Preview: {item['body_preview'][:100].replace(chr(10), ' ')}")
    print()


def print_reverse_dns_results(results: dict):
    data = results.get("reverse_dns", {})
    _header("REVERSE DNS & NETWORK INTEL")
    print(f"  IP   : {data.get('ip', 'N/A')}")
    print(f"  Time : {data.get('scan_time', 'N/A')}")
    error = data.get("error")
    if error:
        print(f"\n  [-] ERROR: {error}\n"); return
    fields = [
        ("ptr_hostname",  "PTR Hostname  "),
        ("asn",           "ASN           "),
        ("asn_name",      "ASN Name      "),
        ("org",           "Organisation  "),
        ("isp",           "ISP           "),
        ("country",       "Country       "),
        ("city",          "City          "),
        ("cloud_provider","Cloud Provider"),
        ("netblock_name", "Netblock      "),
        ("registrant",    "Registrant    "),
    ]
    print()
    for key, label in fields:
        val = data.get(key)
        if val: print(f"  {label} : {val}")
    cidrs = data.get("cidrs", [])
    if cidrs: print(f"  CIDRs          : {', '.join(cidrs)}")
    if data.get("is_hosting"): print(f"  Hosting IP     : Yes")
    if data.get("is_proxy"):   print(f"  Proxy/VPN      : Yes")
    print()


def print_pipeline_header(target: str, target_type: str, pipeline: list):
    print("\n" + "=" * 60)
    print("  OFFENSIVE RECON TOOL")
    print("=" * 60)
    print(f"  Target   : {target}")
    print(f"  Type     : {target_type.upper()}")
    print(f"  Pipeline : {' → '.join(pipeline)}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")


# =========================
# Main
# =========================

def main():
    args = parse_arguments()

    if args.ports:
        args.ports = parse_ports(args.ports)

    validation = validator.validate_main_inputs(args)
    if not validation["valid"]:
        print(f"\n[!] Input Error: {validation.get('error', 'Unknown error')}")
        sys.exit(1)

    setup_logging(args.verbose)

    target_type = getattr(args, 'target_type', validator.detect_target_type(args.target))

    pipeline = get_domain_pipeline(args) if target_type == "domain" else get_ip_pipeline(args)

    print_pipeline_header(args.target, target_type, pipeline)
    logging.info(f"Target: {args.target} | Type: {target_type} | Pipeline: {pipeline}")

    all_results       = {}
    has_error         = False
    open_port_numbers = []

    try:
        for module_name in pipeline:
            try:
                results = {}

                if module_name == "portscan":
                    results           = run_portscan(args.target, args)
                    open_port_numbers = results.get("port_scan", {}).get("open_port_numbers", [])

                elif module_name == "subdomains":
                    results = run_subdomain_enum(args.target)

                elif module_name == "dns":
                    results = run_dns_enum(args.target, args)

                elif module_name == "whois":
                    results = run_whois_lookup(args.target)

                elif module_name == "banner":
                    results = run_banner_grab(args.target, args, open_ports=open_port_numbers or None)

                elif module_name == "tech_detect":
                    results = run_tech_detection(args.target, args.verbose)

                elif module_name == "crawler":
                    results = run_crawler(args.target, args)

                elif module_name == "extractor":
                    urls = all_results.get("crawler", {}).get("urls", [])
                    if not urls:
                        logging.warning("Extractor: no crawler URLs, skipping")
                        results = {"extractor": {"error": "No URLs from crawler", "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}}
                    else:
                        results = run_extractor(urls)

                elif module_name == "http_probe":
                    results = run_http_probe(args.target, open_ports=open_port_numbers or None)

                elif module_name == "tls_recon":
                    results = run_tls_recon(args.target, open_ports=open_port_numbers or None)

                elif module_name == "dir_probe":
                    results = run_dir_probe(args.target, open_ports=open_port_numbers or None)

                elif module_name == "reverse_dns":
                    ip_target = args.target
                    if target_type == "domain":
                        resolved = (all_results.get("port_scan", {}).get("resolved_ip")
                                    or validator.resolve_target(args.target))
                        if resolved:
                            ip_target = resolved
                    results = run_reverse_dns(ip_target)

                all_results.update(results)

                for key in results:
                    if isinstance(results[key], dict) and "error" in results[key]:
                        has_error = True

                if args.format != "json":
                    print_results(results, args.format)

            except KeyboardInterrupt:
                raise
            except Exception as e:
                logging.error(f"Module '{module_name}' crashed: {e}")
                if args.verbose:
                    import traceback
                    traceback.print_exc()
                has_error = True

        # Save
        if all_results:
            prefix   = target_type if len(pipeline) > 1 else pipeline[0]
            filename = args.output if args.output else generate_filename(prefix=prefix)
            saved    = save_results(all_results, filename)

            if args.format == "json":
                print(json.dumps(all_results, indent=2))
            if saved:
                print(f"\n[+] Results saved : {saved}")

            if args.format != "json":
                try:
                    from modules import reports
                    # Always generate both txt and html
                    reports.create_report(all_results, args.target, "text")
                    reports.create_report(all_results, args.target, "html")
                except ImportError:
                    pass
                except Exception as e:
                    logging.error(f"Report generation failed: {e}")

        if has_error:
            sys.exit(1)

    except KeyboardInterrupt:
        print("\n\n[-] Interrupted by user")
        sys.exit(130)
    except Exception as e:
        logging.error(f"Unexpected error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()