"""
reverse_dns.py
Reverse DNS & Network Intelligence

For IP targets:
  - PTR record (reverse DNS hostname)
  - ASN number and organisation name
  - Netblock / CIDR range the IP belongs to
  - Country and ISP
  - Cloud provider detection (AWS, GCP, Azure, Cloudflare, etc.)

Uses only standard library + free public APIs (no keys required).
APIs used: ip-api.com (free, no key), RDAP (IANA standard).
"""

import socket
import json
import logging
import urllib.request
import urllib.error
from datetime import datetime
from typing import Dict, Optional


# =========================
# Config
# =========================

REQUEST_TIMEOUT = 8

# Free IP intelligence APIs — no keys needed
IP_API_URL  = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
RDAP_URL    = "https://rdap.arin.net/registry/ip/{ip}"

# Known cloud/CDN provider ASN patterns
CLOUD_PROVIDERS = {
    "amazon":     "AWS",
    "amazonaws":  "AWS",
    "google":     "Google Cloud",
    "microsoft":  "Azure",
    "cloudflare": "Cloudflare",
    "fastly":     "Fastly",
    "akamai":     "Akamai",
    "digitalocean": "DigitalOcean",
    "linode":     "Linode/Akamai",
    "vultr":      "Vultr",
    "hetzner":    "Hetzner",
    "ovh":        "OVH",
}


# =========================
# PTR Lookup
# =========================

def _ptr_lookup(ip: str) -> str:
    """
    Reverse DNS (PTR) lookup for an IP.
    Returns hostname string or empty string.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        logging.debug(f"PTR: {ip} → {hostname}")
        return hostname
    except socket.herror:
        return ""
    except Exception as e:
        logging.debug(f"PTR lookup failed for {ip}: {e}")
        return ""


# =========================
# IP Intelligence (ip-api.com)
# =========================

def _ip_api_lookup(ip: str) -> Dict:
    """
    Query ip-api.com for ASN, org, country, ISP.
    Free tier: 45 req/min, no key needed.
    """
    url = IP_API_URL.format(ip=ip)
    try:
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "ReconTool/1.0")
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") != "success":
                logging.warning(f"ip-api returned non-success for {ip}: {data.get('message')}")
                return {}
            return data
    except urllib.error.URLError as e:
        logging.warning(f"ip-api.com unreachable: {e.reason}")
        return {}
    except Exception as e:
        logging.warning(f"ip-api lookup error: {e}")
        return {}


# =========================
# RDAP Lookup (netblock info)
# =========================

def _rdap_lookup(ip: str) -> Dict:
    """
    RDAP lookup via ARIN registry for netblock / CIDR info.
    Falls back gracefully if IP is not in ARIN (use case: non-US IPs).
    """
    url = RDAP_URL.format(ip=ip)
    try:
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "ReconTool/1.0")
        req.add_header("Accept", "application/rdap+json")
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))

            result = {}

            # Network name
            result["network_name"] = data.get("name", "")

            # CIDR
            cidr_list = []
            for cidr in data.get("cidr0_cidrs", []):
                v4 = cidr.get("v4prefix")
                length = cidr.get("length")
                if v4 and length:
                    cidr_list.append(f"{v4}/{length}")
            result["cidrs"] = cidr_list

            # Organisation
            entities = data.get("entities", [])
            for entity in entities:
                roles = entity.get("roles", [])
                if "registrant" in roles or "administrative" in roles:
                    vcard = entity.get("vcardArray", [])
                    if vcard and len(vcard) > 1:
                        for field in vcard[1]:
                            if field[0] == "fn":
                                result["registrant"] = field[3]
                                break

            # Dates
            result["registration_date"] = data.get("startAddress", "")
            result["end_address"]        = data.get("endAddress", "")

            return result

    except urllib.error.HTTPError as e:
        if e.code == 404:
            # Not in ARIN — normal for non-US IPs
            logging.debug(f"RDAP: {ip} not found in ARIN registry (expected for non-US IPs)")
        else:
            logging.debug(f"RDAP HTTP error {e.code} for {ip}")
        return {}
    except urllib.error.URLError as e:
        logging.warning(f"RDAP unreachable: {e.reason}")
        return {}
    except Exception as e:
        logging.debug(f"RDAP lookup error: {e}")
        return {}


# =========================
# Cloud Provider Detection
# =========================

def _detect_cloud_provider(org: str, isp: str, asname: str) -> str:
    """
    Detect if IP belongs to a known cloud/CDN provider.
    Returns provider name or empty string.
    """
    combined = f"{org} {isp} {asname}".lower()
    for keyword, provider_name in CLOUD_PROVIDERS.items():
        if keyword in combined:
            return provider_name
    return ""


# =========================
# Main Entry Point
# =========================

def run(ip: str) -> Dict:
    """
    Run full reverse DNS and network intelligence on an IP.

    Args:
        ip: IPv4 address string

    Returns:
        {
          "reverse_dns": {
            "ip":               str,
            "ptr_hostname":     str,
            "asn":              str,
            "asn_name":         str,
            "org":              str,
            "isp":              str,
            "country":          str,
            "country_code":     str,
            "city":             str,
            "region":           str,
            "is_hosting":       bool,
            "is_proxy":         bool,
            "cloud_provider":   str,
            "netblock_name":    str,
            "cidrs":            [str, ...],
            "registrant":       str,
            "scan_time":        str,
            "error":            str or None
          }
        }
    """
    logging.info(f"Starting reverse DNS / network intel: {ip}")

    result = {
        "ip":             ip,
        "ptr_hostname":   "",
        "asn":            "",
        "asn_name":       "",
        "org":            "",
        "isp":            "",
        "country":        "",
        "country_code":   "",
        "city":           "",
        "region":         "",
        "is_hosting":     False,
        "is_proxy":       False,
        "cloud_provider": "",
        "netblock_name":  "",
        "cidrs":          [],
        "registrant":     "",
        "scan_time":      datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "error":          None
    }

    try:
        # 1. PTR record
        result["ptr_hostname"] = _ptr_lookup(ip)

        # 2. IP intelligence
        ip_data = _ip_api_lookup(ip)
        if ip_data:
            result["asn"]          = ip_data.get("as", "")
            result["asn_name"]     = ip_data.get("asname", "")
            result["org"]          = ip_data.get("org", "")
            result["isp"]          = ip_data.get("isp", "")
            result["country"]      = ip_data.get("country", "")
            result["country_code"] = ip_data.get("countryCode", "")
            result["city"]         = ip_data.get("city", "")
            result["region"]       = ip_data.get("regionName", "")
            result["is_hosting"]   = ip_data.get("hosting", False)
            result["is_proxy"]     = ip_data.get("proxy", False)

            # Cloud provider detection
            result["cloud_provider"] = _detect_cloud_provider(
                result["org"], result["isp"], result["asn_name"]
            )

        # 3. RDAP for netblock info
        rdap_data = _rdap_lookup(ip)
        if rdap_data:
            result["netblock_name"] = rdap_data.get("network_name", "")
            result["cidrs"]         = rdap_data.get("cidrs", [])
            result["registrant"]    = rdap_data.get("registrant", "")

    except Exception as e:
        logging.error(f"Reverse DNS failed for {ip}: {e}")
        result["error"] = str(e)

    return {"reverse_dns": result}