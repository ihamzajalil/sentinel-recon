"""
validator.py
Centralized input validation for Offensive Recon Tool
Ensures safe, correct, and consistent inputs before modules execute
"""

import re
import socket
import os
from typing import List, Optional, Tuple, Dict, Union
from urllib.parse import urlparse


# =========================
# Regex Patterns
# =========================

DOMAIN_REGEX = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$"
)

IP_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

SAFE_FILENAME_REGEX = re.compile(r"[^a-zA-Z0-9._-]")


# =========================
# Basic Validators
# =========================

def is_valid_ip(ip: str) -> bool:
    if not IP_REGEX.match(ip):
        return False
    return all(0 <= int(p) <= 255 for p in ip.split("."))


def is_valid_domain(domain: str) -> bool:
    return bool(DOMAIN_REGEX.match(domain))


def is_url(value: str) -> bool:
    return value.startswith(("http://", "https://"))


def resolve_target(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


# =========================
# Target Type Detection
# =========================

def detect_target_type(target: str) -> str:
    """
    Auto-detect if input is an IP address or domain name.

    Returns:
        'ip'     - valid IPv4 address
        'domain' - valid domain name
        'url'    - starts with http/https (not directly supported)
        'unknown'- unrecognised format
    """
    target = target.strip().lower()

    if is_url(target):
        return "url"

    if is_valid_ip(target):
        return "ip"

    if is_valid_domain(target):
        return "domain"

    return "unknown"


# =========================
# Target Validation
# =========================

def validate_target(
    target: str,
    domain_only: bool = False
) -> Dict:
    if not target:
        return {"valid": False, "error": "Target cannot be empty"}

    target = target.strip().lower()

    if is_url(target):
        return {"valid": False, "error": "URLs are not allowed as targets. Use domain or IP only."}

    if is_valid_ip(target):
        if domain_only:
            return {"valid": False, "error": "This module requires a domain name, not an IP address"}
        return {"valid": True, "target": target, "type": "ip"}

    if is_valid_domain(target):
        resolved = resolve_target(target)
        if not resolved:
            return {"valid": False, "error": f"Domain '{target}' could not be resolved. Check spelling or DNS."}
        return {
            "valid": True,
            "target": target,
            "type": "domain",
            "resolved_ip": resolved
        }

    return {"valid": False, "error": "Invalid format. Provide a domain name (e.g. example.com) or IP address (e.g. 10.10.11.5)"}


# =========================
# Port Validation
# =========================

def validate_ports(
    ports: Optional[Union[List[int], Tuple[int, int]]]
) -> Dict:
    if ports is None:
        return {"valid": True, "ports": None}

    if isinstance(ports, tuple):
        start, end = ports
        if start < 1 or end > 65535 or start > end:
            return {"valid": False, "error": f"Invalid port range {start}-{end}. Must be within 1-65535."}
        return {"valid": True, "ports": list(range(start, end + 1))}

    if isinstance(ports, list):
        clean = []
        for p in ports:
            if not isinstance(p, int) or p < 1 or p > 65535:
                return {"valid": False, "error": f"Invalid port value: {p}. Ports must be 1-65535."}
            clean.append(p)
        return {"valid": True, "ports": clean}

    return {"valid": False, "error": "Ports must be a list or range tuple"}


# =========================
# Runtime Options
# =========================

def validate_timeout(timeout: float) -> Dict:
    if not isinstance(timeout, (int, float)):
        return {"valid": False, "error": "Timeout must be a number"}
    if timeout < 0.1 or timeout > 30:
        return {"valid": False, "error": "Timeout must be between 0.1 and 30 seconds"}
    return {"valid": True, "timeout": float(timeout)}


def validate_workers(workers: int) -> Dict:
    if not isinstance(workers, int):
        return {"valid": False, "error": "Workers must be an integer"}
    if workers < 1 or workers > 500:
        return {"valid": False, "error": "Workers must be between 1 and 500"}
    return {"valid": True, "workers": workers}


# =========================
# DNS Validation
# =========================

ALLOWED_DNS_TYPES = {"A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"}

def validate_dns_types(types: Optional[List[str]]) -> Dict:
    if not types:
        return {"valid": True, "types": None}

    cleaned = []
    for t in types:
        t = t.upper().strip()
        if t not in ALLOWED_DNS_TYPES:
            return {"valid": False, "error": f"Invalid DNS record type: '{t}'. Allowed: {', '.join(ALLOWED_DNS_TYPES)}"}
        cleaned.append(t)

    return {"valid": True, "types": cleaned}


def validate_nameserver(ns: Optional[str]) -> Dict:
    if not ns:
        return {"valid": True, "nameserver": None}

    if not is_valid_ip(ns):
        return {"valid": False, "error": "Nameserver must be a valid IP address (e.g. 8.8.8.8)"}

    return {"valid": True, "nameserver": ns}


# =========================
# WHOIS Validation
# =========================

def validate_whois_domain(domain: str) -> Dict:
    check = validate_target(domain, domain_only=True)
    if not check["valid"]:
        return check

    if not re.fullmatch(r"[a-zA-Z0-9.-]+", domain):
        return {"valid": False, "error": "Invalid characters in domain"}

    return {"valid": True, "domain": domain}


# =========================
# URL / Crawler Validation
# =========================

def validate_url_target(target: str) -> Dict:
    """
    Validate and normalize URL for crawler module.
    Accepts domains and auto-prefixes https://.
    """
    if not target:
        return {"valid": False, "error": "Target URL cannot be empty"}

    target = target.strip()

    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    parsed = urlparse(target)

    if not parsed.scheme or not parsed.netloc:
        return {"valid": False, "error": "Invalid URL format"}

    return {"valid": True, "url": target, "domain": parsed.netloc}


def validate_crawler_depth(depth: int) -> Dict:
    try:
        depth = int(depth)
    except (TypeError, ValueError):
        return {"valid": False, "error": "Crawler depth must be an integer"}

    if depth < 1 or depth > 5:
        return {"valid": False, "error": "Crawler depth must be between 1 and 5"}

    return {"valid": True, "depth": depth}


# =========================
# Katana Validation
# =========================

def validate_katana(use_katana: bool) -> Dict:
    if not use_katana:
        return {"valid": True}

    try:
        from modules.crawler import check_katana
    except ImportError:
        return {"valid": False, "error": "Crawler module not found"}

    if not check_katana():
        return {
            "valid": False,
            "error": "Katana not found. Install: go install github.com/projectdiscovery/katana/cmd/katana@latest"
        }

    return {"valid": True}


# =========================
# Tech Detect Validation
# =========================

def validate_tech_target(target: str) -> Dict:
    """
    Tech detection supports both domain and IP.
    Will attempt HTTP probe on either.
    """
    if is_url(target):
        return {"valid": False, "error": "Technology detection requires a domain or IP, not a full URL"}

    if is_valid_ip(target):
        return {"valid": True, "target": target, "type": "ip"}

    if is_valid_domain(target):
        resolved = resolve_target(target)
        if not resolved:
            return {"valid": False, "error": f"Domain '{target}' could not be resolved"}
        return {"valid": True, "target": target, "type": "domain", "resolved_ip": resolved}

    return {"valid": False, "error": "Invalid target for technology detection"}


# =========================
# Report Validation
# =========================

def sanitize_filename(value: str) -> str:
    value = SAFE_FILENAME_REGEX.sub("_", value)
    return value.strip("_")


def validate_report_format(fmt: str) -> Dict:
    if fmt not in ("txt", "html", "text", "json"):
        return {"valid": False, "error": f"Invalid report format '{fmt}'. Use: text, json, html"}
    return {"valid": True, "format": fmt}


# =========================
# Master Validator (main.py entry point)
# =========================

def validate_main_inputs(args) -> Dict:
    """
    Validate all inputs from main.py before any module runs.

    Key design:
    - Auto-detects target type (IP or domain)
    - Routes validation based on pipeline type
    - Domain-only modules reject IPs with clear messages
    - No false conflicts between modules (--all must always work)
    """

    # -----------------------------------------------
    # Extractor dependency check
    # -----------------------------------------------
    if args.extractor and not args.crawler and not args.all:
        return {
            "valid": False,
            "error": "Extractor requires the crawler module. Add --crawler or use --all"
        }

    # -----------------------------------------------
    # Detect target type
    # -----------------------------------------------
    target_type = detect_target_type(args.target.strip().lower())

    if target_type == "url":
        return {"valid": False, "error": "Use a domain or IP address, not a full URL (drop the http://)"}

    if target_type == "unknown":
        return {"valid": False, "error": f"'{args.target}' is not a valid domain or IP address"}

    # -----------------------------------------------
    # Domain-only module checks when target is IP
    # -----------------------------------------------
    if target_type == "ip":
        domain_only_flags = []
        if args.subdomains:
            domain_only_flags.append("--subdomains")
        if args.dns:
            domain_only_flags.append("--dns")
        if args.whois:
            domain_only_flags.append("--whois")

        if domain_only_flags:
            flags_str = ", ".join(domain_only_flags)
            return {
                "valid": False,
                "error": f"{flags_str} require a domain name, not an IP address"
            }

    # -----------------------------------------------
    # Crawler-specific validation
    # -----------------------------------------------
    if args.crawler or args.all:
        url_check = validate_url_target(args.target)
        if not url_check["valid"]:
            return url_check

        depth_check = validate_crawler_depth(args.depth)
        if not depth_check["valid"]:
            return depth_check

        katana_check = validate_katana(not args.python_crawler)
        if not katana_check["valid"]:
            # Don't hard fail — main.py will fallback to python crawler
            pass

    # -----------------------------------------------
    # Tech detect validation
    # -----------------------------------------------
    if args.tech_detect or args.all:
        tech_check = validate_tech_target(args.target)
        if not tech_check["valid"]:
            return tech_check

    # -----------------------------------------------
    # General target validation
    # -----------------------------------------------
    needs_domain = args.subdomains or args.dns or args.whois
    target_check = validate_target(args.target, domain_only=needs_domain)
    if not target_check["valid"]:
        return target_check

    # -----------------------------------------------
    # Port scan options
    # -----------------------------------------------
    ports_check = validate_ports(args.ports)
    if not ports_check["valid"]:
        return ports_check

    timeout_check = validate_timeout(args.timeout)
    if not timeout_check["valid"]:
        return timeout_check

    workers_check = validate_workers(args.workers)
    if not workers_check["valid"]:
        return workers_check

    # -----------------------------------------------
    # DNS options
    # -----------------------------------------------
    dns_types_check = validate_dns_types(
        args.dns_types.split(",") if args.dns_types else None
    )
    if not dns_types_check["valid"]:
        return dns_types_check

    ns_check = validate_nameserver(args.nameserver)
    if not ns_check["valid"]:
        return ns_check

    # -----------------------------------------------
    # Output filename
    # -----------------------------------------------
    if args.output:
        args.output = sanitize_filename(args.output)

    # Attach detected type to args so main.py can use it
    args.target_type = target_type

    return {"valid": True, "target_type": target_type}