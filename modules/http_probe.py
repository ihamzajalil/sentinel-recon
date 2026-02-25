"""
http_probe.py
HTTP Service Profiler

For every open HTTP/HTTPS port discovered by portscan, this module:
  - Sends proper HTTP requests (follows redirects)
  - Extracts page title, status code, server header
  - Reads all response headers (security headers, tech leaks)
  - Notes interesting cookies
  - Detects redirect chains
  - Identifies web-facing services (login pages, APIs, admin panels)

Works on both domain and IP targets.
Does NOT crawl or brute force — purely a single request per port.
"""

import socket
import ssl
import re
import logging
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional


# =========================
# Config
# =========================

DEFAULT_HTTP_PORTS  = [80, 8080]
DEFAULT_HTTPS_PORTS = [443, 8443]
DEFAULT_WEB_PORTS   = DEFAULT_HTTP_PORTS + DEFAULT_HTTPS_PORTS

REQUEST_TIMEOUT = 5  # seconds
MAX_REDIRECTS   = 5

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# Headers that are interesting from a recon perspective
INTERESTING_HEADERS = {
    # Tech disclosure
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-wordpress-cache",
    "x-varnish",
    "x-cache",
    "via",
    "x-backend-server",
    "x-served-by",
    "x-application",
    "x-runtime",
    "x-version",
    # Security headers (absence is also useful info)
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
    # Auth / session
    "www-authenticate",
    "set-cookie",
    # Infra leaks
    "x-forwarded-for",
    "x-real-ip",
    "x-cluster-client-ip",
    "cf-ray",           # Cloudflare
    "x-amz-cf-id",     # AWS CloudFront
    "x-azure-ref",     # Azure
    # API hints
    "access-control-allow-origin",
    "access-control-allow-methods",
}

# Patterns that suggest the page is interesting
INTERESTING_BODY_PATTERNS = [
    (r'(?i)<title>(.*?)</title>',         "title"),
    (r'(?i)login|sign\s*in|auth',         "login_page"),
    (r'(?i)/admin|/administrator',        "admin_ref"),
    (r'(?i)api|swagger|openapi|graphql',  "api_ref"),
    (r'(?i)dashboard|panel|console',      "dashboard_ref"),
    (r'(?i)error|exception|stack\s*trace',"error_page"),
    (r'(?i)index\s*of\s*/',               "directory_listing"),
    (r'(?i)phpinfo',                      "phpinfo"),
    (r'(?i)wp-content|wordpress',         "wordpress"),
    (r'(?i)joomla',                       "joomla"),
    (r'(?i)drupal',                       "drupal"),
    (r'(?i)laravel',                      "laravel"),
    (r'(?i)django',                       "django"),
    (r'(?i)powered by',                   "powered_by"),
]


# =========================
# Core Probe
# =========================

def _probe_url(url: str) -> Dict:
    """
    Probe a single URL and return full response info.
    Follows redirects up to MAX_REDIRECTS.
    """
    result = {
        "url":              url,
        "final_url":        url,
        "status_code":      None,
        "title":            "",
        "server":           "",
        "headers":          {},
        "interesting_headers": {},
        "cookies":          [],
        "redirect_chain":   [],
        "body_flags":       [],
        "raw_body_preview": "",
        "error":            None,
    }

    try:
        # Build request with browser-like headers
        req = urllib.request.Request(url)
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        req.add_header("Accept-Language", "en-US,en;q=0.5")
        req.add_header("Connection", "close")

        # SSL context — don't verify certs (we want to probe self-signed too)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor()
        )

        # Track redirects manually
        class RedirectTracker(urllib.request.HTTPRedirectHandler):
            def __init__(self):
                self.chain = []

            def redirect_request(self, req, fp, code, msg, headers, newurl):
                self.chain.append({
                    "from": req.full_url,
                    "to":   newurl,
                    "code": code
                })
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        tracker = RedirectTracker()
        opener  = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            tracker
        )

        with opener.open(req, timeout=REQUEST_TIMEOUT) as response:
            result["status_code"] = response.status
            result["final_url"]   = response.url or url
            result["redirect_chain"] = tracker.chain

            # All headers
            headers_raw = dict(response.headers)
            result["headers"] = {k.lower(): v for k, v in headers_raw.items()}

            # Interesting headers only
            for h in INTERESTING_HEADERS:
                val = result["headers"].get(h)
                if val:
                    result["interesting_headers"][h] = val

            # Server header shortcut
            result["server"] = result["headers"].get("server", "")

            # Cookies
            cookie_header = result["headers"].get("set-cookie", "")
            if cookie_header:
                result["cookies"] = _parse_cookies(cookie_header)

            # Body — read up to 8KB for pattern matching
            body_bytes = response.read(8192)
            body = body_bytes.decode("utf-8", errors="replace")
            result["raw_body_preview"] = body[:500].strip()

            # Scan body for patterns
            result["body_flags"] = _scan_body(body)

            # Extract title
            title_match = re.search(r'(?i)<title>(.*?)</title>', body, re.DOTALL)
            if title_match:
                result["title"] = title_match.group(1).strip()[:200]

    except urllib.error.HTTPError as e:
        # HTTP errors (403, 404, 500 etc) are still useful
        result["status_code"] = e.code
        result["error"]       = f"HTTP {e.code}: {e.reason}"
        try:
            headers_raw = dict(e.headers)
            result["headers"] = {k.lower(): v for k, v in headers_raw.items()}
            result["server"]  = result["headers"].get("server", "")
            for h in INTERESTING_HEADERS:
                val = result["headers"].get(h)
                if val:
                    result["interesting_headers"][h] = val
        except Exception:
            pass

    except urllib.error.URLError as e:
        result["error"] = f"Connection failed: {e.reason}"

    except Exception as e:
        result["error"] = str(e)

    return result


def _parse_cookies(cookie_str: str) -> List[Dict]:
    """Extract useful cookie info — name, flags (HttpOnly, Secure, SameSite)."""
    cookies = []
    for part in cookie_str.split(","):
        parts  = [p.strip() for p in part.split(";")]
        if not parts:
            continue
        name_val = parts[0]
        name     = name_val.split("=")[0].strip() if "=" in name_val else name_val.strip()
        flags    = [p for p in parts[1:] if p.lower() in ("httponly", "secure", "samesite=strict", "samesite=lax", "samesite=none")]
        cookies.append({
            "name":  name,
            "flags": flags
        })
    return cookies


def _scan_body(body: str) -> List[str]:
    """Check body for interesting patterns. Returns list of flag names."""
    flags = []
    for pattern, flag_name in INTERESTING_BODY_PATTERNS:
        if flag_name == "title":
            continue  # Handled separately
        if re.search(pattern, body):
            flags.append(flag_name)
    return list(set(flags))


# =========================
# Port → URL Builder
# =========================

def _build_urls_for_port(host: str, port: int) -> List[str]:
    """
    Build HTTP and HTTPS URLs to try for a given port.
    Tries HTTPS first on known TLS ports, HTTP first on others.
    """
    https_ports = {443, 8443, 4443, 9443, 5986}
    http_ports  = {80, 8080, 8000, 8008, 3000, 5000, 8888, 9000, 9090}

    if port in https_ports:
        return [
            f"https://{host}:{port}" if port != 443 else f"https://{host}",
            f"http://{host}:{port}"  if port != 80  else f"http://{host}",
        ]
    elif port in http_ports:
        return [
            f"http://{host}:{port}"  if port != 80  else f"http://{host}",
            f"https://{host}:{port}" if port != 443 else f"https://{host}",
        ]
    else:
        # Unknown port — try both
        return [
            f"https://{host}:{port}",
            f"http://{host}:{port}",
        ]


# =========================
# Main Entry Point
# =========================

def run(
    target: str,
    open_ports: Optional[List[int]] = None,
    max_workers: int = 10
) -> Dict:
    """
    Probe all web-facing ports on a target.

    Args:
        target     : Domain name or IP address
        open_ports : Port list from portscan Phase 1. If None, probes default web ports.
        max_workers: Concurrent threads

    Returns:
        {
          "http_probe": {
            "target": str,
            "probed_ports": [int, ...],
            "results": [
              {
                "port":                 int,
                "url":                  str,
                "final_url":            str,
                "status_code":          int,
                "title":                str,
                "server":               str,
                "interesting_headers":  {header: value},
                "cookies":              [{name, flags}],
                "redirect_chain":       [{from, to, code}],
                "body_flags":           [str, ...],
                "raw_body_preview":     str,
                "error":                str or None
              },
              ...
            ],
            "scan_time": str
          }
        }
    """
    logging.info(f"Starting HTTP probe: {target}")

    # Ports that are definitively NOT HTTP — skip even if open
    NON_HTTP_PORTS = {
        21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 161,
        389, 445, 465, 587, 636, 993, 995, 1433, 1521,
        2049, 3306, 3389, 5432, 5900, 6379, 27017
    }

    # Determine which ports to probe
    if open_ports:
        ports_to_probe = [p for p in open_ports if p not in NON_HTTP_PORTS]
        if not ports_to_probe:
            logging.info("No HTTP-likely ports in open port list")
            return {
                "http_probe": {
                    "target":       target,
                    "probed_ports": [],
                    "results":      [],
                    "scan_time":    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
            }
    else:
        ports_to_probe = DEFAULT_WEB_PORTS

    logging.info(f"Probing {len(ports_to_probe)} ports for HTTP services")

    probe_results = []

    def probe_port(port: int) -> Optional[Dict]:
        urls = _build_urls_for_port(target, port)
        for url in urls:
            logging.debug(f"Probing {url}")
            result = _probe_url(url)

            # Got a real HTTP response — use it
            if result["status_code"] is not None:
                # Skip 400 responses on HTTPS ports probed via HTTP — wrong scheme
                https_ports = {443, 8443, 4443, 9443, 5986}
                if result["status_code"] == 400 and port in https_ports and url.startswith("http://"):
                    continue  # Try HTTPS scheme instead
                result["port"] = port
                return result

            # Connection failed or timed out — try next scheme
            err = result.get("error") or ""
            if any(x in err for x in ("Connection failed", "timed out", "refused", "reset")):
                continue

            # Other error with no status — skip silently (not HTTP)
            return None

        # Both schemes failed — not an HTTP port
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(probe_port, port): port for port in ports_to_probe}
        for future in as_completed(futures):
            port = futures[future]
            try:
                result = future.result()
                if result:
                    probe_results.append(result)
            except Exception as e:
                logging.error(f"HTTP probe error on port {port}: {e}")

    # Sort by port
    probe_results.sort(key=lambda x: x.get("port", 0))

    logging.info(f"HTTP probe complete. Found {len(probe_results)} web services")

    return {
        "http_probe": {
            "target":        target,
            "probed_ports":  ports_to_probe,
            "results":       probe_results,
            "scan_time":     datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    }