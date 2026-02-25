"""
portscan.py
Two-phase port scanner:
  Phase 1 - Discovery : Fast scan across all/specified ports to find open ones
  Phase 2 - Enumeration: Deep probe only the open ports (banner, service ID)
"""

import socket
import logging
import struct
import ssl
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional, Tuple, Union


# =========================
# Service Map
# =========================

SERVICE_MAP = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    79: "finger",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    500: "isakmp",
    512: "exec",
    513: "login",
    514: "shell",
    587: "smtp-submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1099: "rmi",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-tls",
    3000: "http-dev",
    3306: "mysql",
    3389: "rdp",
    3690: "svn",
    4369: "erlang-port-mapper",
    4444: "metasploit",
    5000: "upnp",
    5432: "postgresql",
    5601: "kibana",
    5900: "vnc",
    5985: "winrm-http",
    5986: "winrm-https",
    6379: "redis",
    6443: "kubernetes-api",
    7001: "weblogic",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "jupyter",
    9000: "php-fpm",
    9090: "prometheus",
    9200: "elasticsearch",
    9300: "elasticsearch-transport",
    10250: "kubelet",
    11211: "memcached",
    27017: "mongodb",
    27018: "mongodb-shard",
    50000: "db2",
}

# Common ports for default scan (not full range)
DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 79, 80, 88, 110, 111, 135, 139, 143,
    389, 443, 445, 465, 587, 636, 993, 995, 1080, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5432, 5900, 5985, 5986,
    6379, 7001, 8000, 8080, 8443, 8888, 9000, 9090, 9200,
    27017
]

# All 65535 ports for full discovery
ALL_PORTS = list(range(1, 65536))


# =========================
# Target Resolution
# =========================

def _resolve_target(target: str) -> Optional[str]:
    """Resolve domain to IP. Returns IP string or None."""
    try:
        ip = socket.gethostbyname(target)
        logging.info(f"Resolved {target} → {ip}")
        return ip
    except socket.gaierror as e:
        logging.error(f"Could not resolve {target}: {e}")
        return None


# =========================
# Phase 1 — Discovery
# =========================

def _check_port_open(ip: str, port: int, timeout: float) -> Optional[int]:
    """
    Lightweight TCP connect check.
    Returns port number if open, None if closed/filtered.
    Fast: no banner reading, no probing.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((ip, port))
        return port if result == 0 else None
    except (socket.timeout, socket.error, OSError):
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def discover_open_ports(
    ip: str,
    ports: List[int],
    timeout: float = 0.5,
    max_workers: int = 300,
    progress_callback=None
) -> List[int]:
    """
    Phase 1: Fast sweep to find which ports are open.

    Args:
        ip           : Target IP address
        ports        : List of ports to sweep
        timeout      : Per-port timeout (keep low, e.g. 0.5s)
        max_workers  : Thread count (high = faster, but noisier)
        progress_callback: Optional fn(scanned, total) for progress display

    Returns:
        Sorted list of open port numbers
    """
    open_ports = []
    total = len(ports)
    scanned = 0

    logging.info(f"[Phase 1] Sweeping {total} ports on {ip} (timeout={timeout}s, workers={max_workers})")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(_check_port_open, ip, port, timeout): port
            for port in ports
        }

        for future in as_completed(futures):
            scanned += 1
            try:
                result = future.result()
                if result is not None:
                    open_ports.append(result)
                    logging.debug(f"Port {result} OPEN")
            except Exception as e:
                logging.debug(f"Discovery error: {e}")

            if progress_callback and scanned % 1000 == 0:
                progress_callback(scanned, total)

    open_ports.sort()
    logging.info(f"[Phase 1] Complete. Found {len(open_ports)} open ports: {open_ports}")
    return open_ports


# =========================
# Phase 2 — Enumeration
# =========================

def _grab_banner(ip: str, port: int, timeout: float = 3.0) -> str:
    """
    Attempt to read a service banner from an open port.
    Sends a generic HTTP-like probe and reads response.
    Falls back to raw receive.
    """
    probes = [
        b"HEAD / HTTP/1.0\r\n\r\n",  # Web servers
        b"\r\n",                       # Simple services (FTP, SSH, SMTP)
        b"HELP\r\n",                   # Some services respond to HELP
    ]

    for probe in probes:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.sendall(probe)
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            sock.close()
            if banner:
                return banner[:300]  # Trim very long banners
        except (socket.timeout, socket.error, OSError):
            continue
        except Exception:
            continue

    return ""


def _check_tls(ip: str, port: int, timeout: float = 3.0) -> Dict:
    """
    Attempt TLS handshake and extract certificate info.
    Returns dict with cert details or empty dict on failure.
    """
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                cert = tls_sock.getpeercert()
                info = {
                    "tls": True,
                    "tls_version": tls_sock.version(),
                    "cipher": tls_sock.cipher()[0] if tls_sock.cipher() else None,
                }

                if cert:
                    # Extract Subject Alternative Names (SANs) — leak hostnames
                    sans = []
                    for san_type, san_val in cert.get("subjectAltName", []):
                        if san_type == "DNS":
                            sans.append(san_val)
                    info["cert_sans"] = sans

                    # Extract CN from subject
                    subject = dict(x[0] for x in cert.get("subject", []))
                    info["cert_cn"] = subject.get("commonName", "")

                    info["cert_expiry"] = cert.get("notAfter", "")

                return info
    except Exception:
        return {}


def _identify_service(port: int, banner: str) -> str:
    """
    Identify service from port number and banner content.
    Banner fingerprinting takes priority over port number.
    """
    banner_lower = banner.lower()

    # Banner-based fingerprinting
    if "ssh" in banner_lower:
        return "ssh"
    if "ftp" in banner_lower or "220" in banner[:5]:
        return "ftp"
    if "smtp" in banner_lower or "220" in banner[:5] and "mail" in banner_lower:
        return "smtp"
    if "http" in banner_lower and ("200" in banner or "301" in banner or "400" in banner):
        # Check port number — if it's a known TLS port, classify as https
        if port in {443, 8443, 4443, 9443, 636, 993, 995, 465, 587, 5986}:
            return "https"
        return "http"
    if "mysql" in banner_lower or "mariadb" in banner_lower:
        return "mysql"
    if "postgresql" in banner_lower:
        return "postgresql"
    if "redis" in banner_lower or "+OK" in banner or "-ERR" in banner[:5]:
        return "redis"
    if "mongodb" in banner_lower:
        return "mongodb"
    if "pop3" in banner_lower:
        return "pop3"
    if "imap" in banner_lower:
        return "imap"
    if "vnc" in banner_lower or "rfb" in banner_lower[:5]:
        return "vnc"
    if "smb" in banner_lower or "samba" in banner_lower:
        return "smb"
    if "ldap" in banner_lower:
        return "ldap"

    # Fall back to port map
    return SERVICE_MAP.get(port, "unknown")


def enumerate_open_ports(
    ip: str,
    open_ports: List[int],
    timeout: float = 3.0,
    max_workers: int = 20,
    grab_banners: bool = True,
    check_tls: bool = True
) -> List[Dict]:
    """
    Phase 2: Deep probe only the open ports.
    For each open port:
      - Identify service (banner + port map)
      - Grab banner
      - Check TLS if applicable
      - Detect known interesting services for HTB

    Args:
        ip          : Target IP
        open_ports  : List from Phase 1 discovery
        timeout     : Per-port timeout for probing
        max_workers : Threads (keep lower than discovery, we're doing more work)
        grab_banners: Whether to grab service banners
        check_tls   : Whether to attempt TLS on likely HTTPS ports

    Returns:
        List of dicts with full port info
    """
    if not open_ports:
        logging.info("[Phase 2] No open ports to enumerate")
        return []

    logging.info(f"[Phase 2] Enumerating {len(open_ports)} open ports: {open_ports}")

    results = []

    def probe_port(port: int) -> Dict:
        info = {
            "port": port,
            "service": SERVICE_MAP.get(port, "unknown"),
            "banner": "",
            "tls": False,
            "notes": []
        }

        # Banner grab
        if grab_banners:
            banner = _grab_banner(ip, port, timeout)
            info["banner"] = banner
            info["service"] = _identify_service(port, banner)

        # TLS check on known TLS ports or high ports that could be HTTPS
        tls_ports = {443, 8443, 8080, 4443, 636, 993, 995, 465, 587, 5986, 6443}
        if check_tls and (port in tls_ports or (info["banner"] == "" and port > 1024)):
            tls_info = _check_tls(ip, port, timeout)
            if tls_info.get("tls"):
                info.update(tls_info)
                if info["service"] in ("unknown", "http"):
                    info["service"] = "https"

                # Flag leaked hostnames from cert SANs — valuable for HTB
                sans = tls_info.get("cert_sans", [])
                if sans:
                    info["notes"].append(f"Cert SANs (add to /etc/hosts): {', '.join(sans)}")

        # HTB-relevant service notes
        htb_notes = _htb_service_notes(port, info["service"], info.get("banner", ""))
        info["notes"].extend(htb_notes)

        logging.debug(f"Port {port}: {info['service']} | banner={bool(info['banner'])} | tls={info['tls']}")
        return info

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(probe_port, port): port for port in open_ports}
        for future in as_completed(futures):
            try:
                result = future.result()
                results.append(result)
            except Exception as e:
                port = futures[future]
                logging.error(f"Enumeration error on port {port}: {e}")
                results.append({
                    "port": port,
                    "service": SERVICE_MAP.get(port, "unknown"),
                    "banner": "",
                    "tls": False,
                    "notes": []
                })

    results.sort(key=lambda x: x["port"])
    logging.info(f"[Phase 2] Enumeration complete for {len(results)} ports")
    return results


def _htb_service_notes(port: int, service: str, banner: str) -> List[str]:
    """
    Generate HTB-specific notes for interesting services.
    These are quick hints to guide the next attack phase.
    """
    notes = []
    banner_lower = banner.lower()

    if service in ("ftp", "ftp-data"):
        notes.append("FTP: Try anonymous login → ftp <ip> (user: anonymous, pass: anything)")

    if service == "ssh":
        version_hint = ""
        if "openssh" in banner_lower:
            version_hint = banner.split("\n")[0][:60]
        notes.append(f"SSH: Check for user enum or old version exploits. {version_hint}".strip())

    if service in ("smb", "netbios-ssn", "msrpc"):
        notes.append("SMB: Check null sessions → smbclient -L //<ip> -N | crackmapexec smb <ip>")

    # HTTP services — handled by http_probe module, no notes needed here

    if service == "rdp":
        notes.append("RDP: BlueKeep? → nmap -p 3389 --script rdp-enum-encryption <ip>")

    if service == "mysql":
        notes.append("MySQL: Try → mysql -u root -h <ip> (no password)")

    if service == "mssql":
        notes.append("MSSQL: Try → mssqlclient.py <user>@<ip> -windows-auth")

    if service == "redis":
        notes.append("Redis: No auth? → redis-cli -h <ip> PING | INFO | CONFIG GET *")

    if service == "mongodb":
        notes.append("MongoDB: No auth? → mongo <ip>:27017")

    if service == "ldap" or service == "ldaps":
        notes.append("LDAP: Null bind enum → ldapsearch -x -h <ip> -b 'dc=...' | windapsearch")

    if service == "winrm-http" or service == "winrm-https":
        notes.append("WinRM: evil-winrm -i <ip> -u <user> -p <pass>")

    if service == "nfs":
        notes.append("NFS: Check exports → showmount -e <ip> | mount -t nfs <ip>:/ /mnt/")

    if service in ("kubernetes-api", "kubelet"):
        notes.append("Kubernetes: Check for anonymous API access → kubectl --server=https://<ip>:6443 get pods")

    if service == "docker":
        notes.append("Docker API exposed! → docker -H tcp://<ip>:2375 ps")

    if service == "elasticsearch":
        notes.append("Elasticsearch: No auth? → curl http://<ip>:9200/_cat/indices")

    # Tech disclosure via banner — only flag if meaningful version info present
    if "x-powered-by" in banner_lower:
        notes.append(f"Tech disclosure: {banner[:100]}")

    return notes


# =========================
# Main Entry Point
# =========================

def run(target: str, config: Optional[Dict] = None) -> Dict:
    """
    Execute two-phase port scan.

    Config options:
        ports       : list of ports, tuple(start,end), or None (default common ports)
        full_scan   : bool - scan all 65535 ports in Phase 1 (default: False)
        timeout_discovery : float - Phase 1 timeout, keep low (default: 0.5)
        timeout_enum      : float - Phase 2 timeout, higher (default: 3.0)
        max_workers       : int   - discovery threads (default: 300)
        enum_workers      : int   - enumeration threads (default: 20)
        grab_banners      : bool  - banner grab in Phase 2 (default: True)
        check_tls         : bool  - TLS probe in Phase 2 (default: True)

    Returns:
        {
          "port_scan": {
            "target": str,
            "resolved_ip": str,
            "scan_type": str,
            "open_ports": [ { port, service, banner, tls, notes }, ... ],
            "open_port_numbers": [int, ...],
            "total_scanned": int,
            "scan_time": str
          }
        }
    """
    config = config or {}

    # --- Config ---
    full_scan        = config.get("full_scan", False)
    timeout_disc     = float(config.get("timeout_discovery", 0.5))
    timeout_enum     = float(config.get("timeout_enum", config.get("timeout", 3.0)))
    max_workers      = int(config.get("max_workers", 300))
    enum_workers     = int(config.get("enum_workers", 20))
    grab_banners     = config.get("grab_banners", True)
    check_tls        = config.get("check_tls", True)
    silent           = bool(config.get("silent", False))

    # --- Port list ---
    raw_ports = config.get("ports", None)
    if raw_ports is None:
        ports = ALL_PORTS if full_scan else DEFAULT_PORTS
        scan_type = "full-tcp" if full_scan else "common-ports"
    elif isinstance(raw_ports, tuple):
        ports = list(range(raw_ports[0], raw_ports[1] + 1))
        scan_type = f"range-{raw_ports[0]}-{raw_ports[1]}"
    elif isinstance(raw_ports, list):
        ports = raw_ports
        scan_type = "custom"
    else:
        ports = DEFAULT_PORTS
        scan_type = "common-ports"

    # --- Resolve target ---
    resolved_ip = _resolve_target(target)
    if not resolved_ip:
        return {
            "port_scan": {
                "target": target,
                "resolved_ip": None,
                "scan_type": scan_type,
                "open_ports": [],
                "open_port_numbers": [],
                "total_scanned": 0,
                "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "error": f"Could not resolve target: {target}"
            }
        }

    scan_ip = resolved_ip

    try:
        # ==================
        # Phase 1: Discovery
        # ==================
        if not silent: print(f"\n[*] Phase 1 — Port Discovery ({len(ports)} ports, {max_workers} threads)")

        open_port_numbers = discover_open_ports(
            ip=scan_ip,
            ports=ports,
            timeout=timeout_disc,
            max_workers=max_workers
        )

        # Print Phase 1 results immediately — user sees this fast
        if open_port_numbers:
            if not silent: print(f"\n[+] Open Ports Found: {open_port_numbers}\n")
        else:
            if not silent: print(f"\n[-] No open ports found in Phase 1\n")

        # =====================
        # Phase 2: Enumeration
        # =====================
        open_ports_detailed = []

        if open_port_numbers:
            if not silent: print(f"[*] Phase 2 — Deep Enumeration ({len(open_port_numbers)} open ports)\n")

            open_ports_detailed = enumerate_open_ports(
                ip=scan_ip,
                open_ports=open_port_numbers,
                timeout=timeout_enum,
                max_workers=enum_workers,
                grab_banners=grab_banners,
                check_tls=check_tls
            )

        return {
            "port_scan": {
                "target": target,
                "resolved_ip": resolved_ip,
                "scan_type": scan_type,
                "open_ports": open_ports_detailed,
                "open_port_numbers": open_port_numbers,
                "total_scanned": len(ports),
                "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        }

    except KeyboardInterrupt:
        logging.warning("Port scan interrupted by user")
        return {
            "port_scan": {
                "target": target,
                "resolved_ip": resolved_ip,
                "scan_type": scan_type,
                "open_ports": [],
                "open_port_numbers": [],
                "total_scanned": len(ports),
                "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "error": "Interrupted by user"
            }
        }
    except Exception as e:
        logging.error(f"Unexpected error in port scan: {e}")
        return {
            "port_scan": {
                "target": target,
                "resolved_ip": resolved_ip,
                "scan_type": scan_type,
                "open_ports": [],
                "open_port_numbers": [],
                "total_scanned": len(ports),
                "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "error": str(e)
            }
        }