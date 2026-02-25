"""
dir_probe.py
Lightweight Directory & Path Prober

NOT a bruteforcer. Checks a curated list of high-value paths that
frequently exist on real targets and leak useful information.

Checks things like:
  - /robots.txt, /sitemap.xml         (path disclosure)
  - /.git/HEAD, /.env, /.htaccess     (sensitive file exposure)
  - /admin, /api, /swagger, /graphql  (attack surface)
  - /backup, /old, /test              (forgotten endpoints)
  - /server-status, /phpinfo.php      (server info leaks)
  - /.well-known/                     (ACME/security.txt)

Runs against all HTTP ports discovered by http_probe.
"""

import urllib.request
import urllib.error
import ssl
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple


# =========================
# Path List
# =========================

# (path, description, severity)
# severity: info | low | medium | high
PROBE_PATHS: List[Tuple[str, str, str]] = [

    # --- Robots & Sitemaps ---
    ("/robots.txt",           "Robots.txt — may disclose hidden paths",       "info"),
    ("/sitemap.xml",          "Sitemap — full path disclosure",                "info"),
    ("/sitemap_index.xml",    "Sitemap index",                                 "info"),

    # --- Git / VCS exposure ---
    ("/.git/HEAD",            "Git HEAD — source code exposed",               "high"),
    ("/.git/config",          "Git config — remote URL may leak credentials", "high"),
    ("/.svn/entries",         "SVN repository exposed",                        "high"),
    ("/.hg/store/00manifest", "Mercurial repo exposed",                        "high"),

    # --- Sensitive config files ---
    ("/.env",                 ".env file — likely contains secrets/keys",     "high"),
    ("/.env.local",           ".env.local file",                               "high"),
    ("/.env.production",      ".env.production file",                          "high"),
    ("/.env.backup",          ".env backup",                                   "high"),
    ("/.htaccess",            ".htaccess — Apache config exposed",             "medium"),
    ("/web.config",           "web.config — IIS config exposed",               "medium"),
    ("/config.php",           "config.php",                                    "medium"),
    ("/configuration.php",    "Joomla configuration",                          "medium"),
    ("/wp-config.php",        "WordPress config",                               "high"),
    ("/database.yml",         "Rails database config",                          "high"),
    ("/settings.py",          "Django settings",                                "high"),
    ("/config.yml",           "Generic YAML config",                            "medium"),
    ("/config.json",          "Generic JSON config",                            "medium"),
    ("/application.yml",      "Spring Boot config",                             "medium"),
    ("/application.properties","Spring Boot properties",                        "medium"),
    ("/appsettings.json",     ".NET appsettings",                               "medium"),

    # --- Backup files ---
    ("/backup",               "Backup directory",                               "medium"),
    ("/backup.zip",           "Backup zip",                                     "high"),
    ("/backup.tar.gz",        "Backup tarball",                                 "high"),
    ("/db.sql",               "SQL dump",                                       "high"),
    ("/dump.sql",             "SQL dump",                                       "high"),
    ("/old",                  "Old/legacy directory",                           "low"),
    ("/test",                 "Test directory",                                 "low"),
    ("/dev",                  "Dev directory",                                  "low"),
    ("/temp",                 "Temp directory",                                 "low"),

    # --- Admin / control panels ---
    ("/admin",                "Admin panel",                                    "medium"),
    ("/admin/",               "Admin panel (trailing slash)",                   "medium"),
    ("/administrator",        "Administrator panel (Joomla etc.)",              "medium"),
    ("/wp-admin",             "WordPress admin",                                "medium"),
    ("/wp-login.php",         "WordPress login",                                "medium"),
    ("/admin/login",          "Admin login",                                    "medium"),
    ("/login",                "Login page",                                     "info"),
    ("/signin",               "Sign-in page",                                   "info"),
    ("/dashboard",            "Dashboard",                                      "info"),
    ("/panel",                "Control panel",                                  "medium"),
    ("/cpanel",               "cPanel",                                         "medium"),
    ("/phpmyadmin",           "phpMyAdmin",                                     "high"),
    ("/pma",                  "phpMyAdmin (short)",                             "high"),
    ("/adminer",              "Adminer (DB admin)",                             "high"),
    ("/adminer.php",          "Adminer PHP",                                    "high"),

    # --- API surface ---
    ("/api",                  "API root",                                       "info"),
    ("/api/",                 "API root (trailing slash)",                      "info"),
    ("/api/v1",               "API v1",                                         "info"),
    ("/api/v2",               "API v2",                                         "info"),
    ("/v1",                   "API v1 (short)",                                 "info"),
    ("/v2",                   "API v2 (short)",                                 "info"),
    ("/graphql",              "GraphQL endpoint",                               "medium"),
    ("/graphiql",             "GraphiQL IDE — interactive query tool",          "medium"),
    ("/swagger",              "Swagger UI",                                     "medium"),
    ("/swagger-ui",           "Swagger UI",                                     "medium"),
    ("/swagger-ui.html",      "Swagger UI HTML",                                "medium"),
    ("/swagger.json",         "Swagger spec",                                   "medium"),
    ("/openapi.json",         "OpenAPI spec",                                   "medium"),
    ("/openapi.yaml",         "OpenAPI spec YAML",                              "medium"),
    ("/api-docs",             "API documentation",                              "medium"),
    ("/docs",                 "Documentation",                                  "info"),

    # --- Server info leaks ---
    ("/server-status",        "Apache server-status",                           "medium"),
    ("/server-info",          "Apache server-info",                             "medium"),
    ("/nginx_status",         "Nginx status page",                              "medium"),
    ("/phpinfo.php",          "phpinfo() — full server info",                   "high"),
    ("/info.php",             "phpinfo() variant",                              "high"),
    ("/php_info.php",         "phpinfo() variant",                              "high"),
    ("/status",               "App status/health endpoint",                     "info"),
    ("/health",               "Health check endpoint",                          "info"),
    ("/healthz",              "Kubernetes health check",                        "info"),
    ("/metrics",              "Metrics endpoint (Prometheus etc.)",             "medium"),
    ("/actuator",             "Spring Boot actuator",                           "high"),
    ("/actuator/env",         "Spring Boot env — exposes all config",           "high"),
    ("/actuator/heapdump",    "Spring Boot heap dump — memory dump",            "high"),
    ("/actuator/mappings",    "Spring Boot endpoint mappings",                  "medium"),

    # --- Well-known / security ---
    ("/.well-known/security.txt",    "security.txt — contact info",            "info"),
    ("/.well-known/acme-challenge/", "ACME challenge directory",               "info"),
    ("/.well-known/",                ".well-known directory",                  "info"),

    # --- Package / dependency exposure ---
    ("/package.json",         "package.json — Node.js deps",                   "low"),
    ("/composer.json",        "composer.json — PHP deps",                      "low"),
    ("/requirements.txt",     "requirements.txt — Python deps",                "low"),
    ("/Gemfile",              "Gemfile — Ruby deps",                            "low"),
    ("/yarn.lock",            "yarn.lock",                                      "low"),
    ("/package-lock.json",    "package-lock.json",                             "low"),
    ("/Dockerfile",           "Dockerfile exposed",                             "medium"),
    ("/docker-compose.yml",   "docker-compose.yml exposed",                    "medium"),

    # --- Cloud / infra ---
    ("/.aws/credentials",     "AWS credentials file",                           "high"),
    ("/credentials",          "Credentials file",                               "high"),
    ("/id_rsa",               "SSH private key",                                "high"),
    ("/.ssh/id_rsa",          "SSH private key",                                "high"),
]

# HTTP status codes that mean "something is there"
HIT_STATUS_CODES = {200, 201, 301, 302, 303, 307, 308, 401, 403}

REQUEST_TIMEOUT = 3
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)


# =========================
# Single Path Check
# =========================

def _check_path(base_url: str, path: str, description: str, severity: str) -> Optional[Dict]:
    """
    Check a single path on the target.
    Returns a result dict if the path exists (hit status), else None.
    """
    url = base_url.rstrip("/") + path

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    try:
        req = urllib.request.Request(url, method="GET")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Accept", "*/*")

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPErrorProcessor()  # Don't raise on 4xx
        )

        # Monkey-patch to prevent auto-redirect and get raw status
        opener.handle_error = {}  # Remove default error handlers

        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                status = resp.status
                content_length = resp.headers.get("Content-Length", "")
                content_type   = resp.headers.get("Content-Type", "")
                body_preview   = ""
                if status == 200:
                    body_preview = resp.read(200).decode("utf-8", errors="replace").strip()[:200]
        except urllib.error.HTTPError as e:
            status         = e.code
            content_length = ""
            content_type   = ""
            body_preview   = ""
        except urllib.error.URLError:
            return None
        except Exception:
            return None

        if status in HIT_STATUS_CODES:
            return {
                "path":           path,
                "url":            url,
                "status":         status,
                "description":    description,
                "severity":       severity,
                "content_type":   content_type,
                "content_length": content_length,
                "body_preview":   body_preview,
            }

        return None

    except Exception as e:
        logging.debug(f"dir_probe error on {url}: {e}")
        return None


# =========================
# Main Entry Point
# =========================

def run(
    target: str,
    base_urls: Optional[List[str]] = None,
    open_ports: Optional[List[int]] = None,
    max_workers: int = 15
) -> Dict:
    """
    Run directory/path probe against a target.

    Args:
        target     : Hostname or IP
        base_urls  : Specific base URLs to probe (from http_probe results).
                     If None, builds URLs from open_ports or defaults to port 80/443.
        open_ports : Open ports from portscan (used to build base URLs if base_urls not given)
        max_workers: Concurrent threads

    Returns:
        {
          "dir_probe": {
            "target":   str,
            "hits":     [ {path, url, status, description, severity, ...} ],
            "by_severity": {
              "high":   [...],
              "medium": [...],
              "low":    [...],
              "info":   [...]
            },
            "scan_time": str
          }
        }
    """
    logging.info(f"Starting directory probe: {target}")

    # --- Build base URLs ---
    # Skip ports that are definitely not HTTP
    NON_HTTP_PORTS = {
        21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 161,
        389, 445, 465, 587, 636, 993, 995, 1433, 1521,
        2049, 3306, 3389, 5432, 5900, 6379, 27017
    }

    if base_urls:
        targets_to_probe = base_urls
    elif open_ports:
        web_ports = [p for p in open_ports if p not in NON_HTTP_PORTS]
        if not web_ports:
            return {
                "dir_probe": {
                    "target":      target,
                    "hits":        [],
                    "by_severity": {},
                    "scan_time":   datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
            }
        targets_to_probe = []
        http_ports  = {80, 8080, 8000, 8008, 3000, 5000, 8888}
        https_ports = {443, 8443, 4443, 9443}
        for port in web_ports:
            if port in https_ports:
                suffix = "" if port == 443 else f":{port}"
                targets_to_probe.append(f"https://{target}{suffix}")
            elif port in http_ports:
                suffix = "" if port == 80 else f":{port}"
                targets_to_probe.append(f"http://{target}{suffix}")
            else:
                targets_to_probe.append(f"https://{target}:{port}")
    else:
        targets_to_probe = [f"http://{target}", f"https://{target}"]

    all_hits = []

    for base_url in targets_to_probe:
        logging.info(f"Probing paths on {base_url} ({len(PROBE_PATHS)} paths)")

        # Build all tasks
        tasks = [(base_url, path, desc, sev) for path, desc, sev in PROBE_PATHS]

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(_check_path, base_url, path, desc, sev): path
                for base_url, path, desc, sev in tasks
            }
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        all_hits.append(result)
                        logging.info(f"[{result['severity'].upper()}] {result['status']} {result['url']} — {result['description']}")
                except Exception as e:
                    logging.debug(f"dir_probe task error: {e}")

    # Sort hits: high → medium → low → info, then by path
    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    all_hits.sort(key=lambda x: (severity_order.get(x["severity"], 9), x["path"]))

    # Group by severity
    by_severity = {"high": [], "medium": [], "low": [], "info": []}
    for hit in all_hits:
        sev = hit.get("severity", "info")
        by_severity.setdefault(sev, []).append(hit)

    logging.info(f"Dir probe complete. {len(all_hits)} paths found.")

    return {
        "dir_probe": {
            "target":      target,
            "hits":        all_hits,
            "by_severity": by_severity,
            "scan_time":   datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    }