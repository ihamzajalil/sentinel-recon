"""
tls_recon.py
TLS / SSL Certificate Reconnaissance

For any open HTTPS port:
  - Full certificate chain info
  - All Subject Alternative Names (SANs)
  - Certificate CN, issuer, validity dates
  - TLS version and cipher suite
  - Self-signed / expired / wildcard detection
  - Weak config flags

Runs against ports discovered by portscan.
"""

import re
import ssl
import socket
import logging
import subprocess
from datetime import datetime, timezone
from typing import Dict, List, Optional


# =========================
# Config
# =========================

DEFAULT_TLS_PORTS = [443, 8443, 4443, 9443, 636, 993, 995, 465, 587, 5986]
REQUEST_TIMEOUT   = 4


# =========================
# Helpers
# =========================

def _is_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


# =========================
# Cert Parsers
# =========================

def _parse_cert_dict(result: Dict, cert: Dict) -> Dict:
    """Extract info from the populated cert dict returned by ssl module."""

    # Subject CN
    subject = dict(x[0] for x in cert.get("subject", []))
    result["cert_cn"] = subject.get("commonName", "")

    # Issuer
    issuer     = dict(x[0] for x in cert.get("issuer", []))
    issuer_org = issuer.get("organizationName", "")
    issuer_cn  = issuer.get("commonName", "")
    result["cert_issuer"] = issuer_org or issuer_cn

    # SANs
    sans = []
    for san_type, san_val in cert.get("subjectAltName", []):
        if san_type == "DNS":
            sans.append(san_val)
        elif san_type == "IP Address":
            sans.append(f"IP:{san_val}")
    result["cert_sans"] = sans

    # Validity dates
    result["cert_valid_from"] = cert.get("notBefore", "")
    result["cert_valid_to"]   = cert.get("notAfter", "")

    # Expiry
    try:
        not_after = ssl.cert_time_to_seconds(result["cert_valid_to"])
        now       = datetime.now(timezone.utc).timestamp()
        days_left = int((not_after - now) / 86400)
        result["days_until_expiry"] = days_left
        result["is_expired"]        = days_left < 0
    except Exception:
        pass

    # Self-signed: subject org == issuer org
    subject_org = subject.get("organizationName", "")
    if subject_org and subject_org == issuer_org:
        result["is_self_signed"] = True
    elif result["cert_cn"] and result["cert_cn"] == issuer_cn:
        result["is_self_signed"] = True

    # Wildcard
    for san in sans:
        if san.startswith("*."):
            result["is_wildcard"] = True
            break
    if result["cert_cn"].startswith("*."):
        result["is_wildcard"] = True

    return result


def _parse_cert_binary(result: Dict, cert_bin: bytes) -> Dict:
    """
    Fallback parser using openssl subprocess on the DER binary.
    Used when CERT_OPTIONAL fails (self-signed, expired certs).
    """
    try:
        pem = ssl.DER_cert_to_PEM_cert(cert_bin)
    except Exception as e:
        logging.debug(f"DER to PEM conversion failed: {e}")
        return result

    try:
        proc = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer",
             "-dates", "-ext", "subjectAltName"],
            input=pem.encode(),
            capture_output=True,
            timeout=5
        )
        if proc.returncode != 0:
            result["cert_cn"] = "(cert present — openssl parse failed)"
            return result

        out = proc.stdout.decode("utf-8", errors="replace")

        # CN from subject line: "subject=CN = something"
        cn_match = re.search(r"subject=.*?CN\s*=\s*([^,\n/]+)", out)
        if cn_match:
            result["cert_cn"] = cn_match.group(1).strip()

        # Issuer CN
        issuer_match = re.search(r"issuer=.*?CN\s*=\s*([^,\n/]+)", out)
        if issuer_match:
            result["cert_issuer"] = issuer_match.group(1).strip()

        # Dates
        nb_match = re.search(r"notBefore=(.+)", out)
        na_match = re.search(r"notAfter=(.+)", out)
        if nb_match:
            result["cert_valid_from"] = nb_match.group(1).strip()
        if na_match:
            result["cert_valid_to"] = na_match.group(1).strip()

        # SANs
        sans = re.findall(r"DNS:([^\s,]+)", out)
        result["cert_sans"] = sans

        # Self-signed check
        result["is_self_signed"] = (
            bool(result["cert_cn"]) and
            result["cert_cn"] == result["cert_issuer"]
        )

        # Wildcard
        for san in sans:
            if san.startswith("*."):
                result["is_wildcard"] = True
                break

        # Expiry from notAfter string
        try:
            not_after = ssl.cert_time_to_seconds(result["cert_valid_to"])
            now       = datetime.now(timezone.utc).timestamp()
            days_left = int((not_after - now) / 86400)
            result["days_until_expiry"] = days_left
            result["is_expired"]        = days_left < 0
        except Exception:
            pass

    except FileNotFoundError:
        result["cert_cn"] = "(cert present — install openssl to parse details)"
    except subprocess.TimeoutExpired:
        result["cert_cn"] = "(cert present — openssl timed out)"
    except Exception as e:
        logging.debug(f"Binary cert parsing failed: {e}")

    return result


# =========================
# Weak Config Check
# =========================

def _check_weak_config(tls_version: str, cipher: str, cert_bin: Optional[bytes]) -> List[str]:
    issues = []

    deprecated = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
    if tls_version in deprecated:
        issues.append(f"Deprecated TLS version: {tls_version}")

    if cipher:
        cu = cipher.upper()
        if "RC4"    in cu: issues.append("Weak cipher: RC4")
        if "DES"    in cu and "3DES" not in cu: issues.append("Weak cipher: DES")
        if "3DES"   in cu: issues.append("Weak cipher: 3DES (SWEET32)")
        if "NULL"   in cu: issues.append("No encryption: NULL cipher")
        if "EXPORT" in cu: issues.append("Export-grade cipher (FREAK/LOGJAM)")
        if "ANON"   in cu or "ADH" in cu: issues.append("Anonymous key exchange")
        if "MD5"    in cu: issues.append("MD5 in cipher suite")

    return issues


# =========================
# Core TLS Probe
# =========================

def _probe_tls(host: str, port: int) -> Dict:
    """
    Two-pass TLS probe:
    Pass 1 — CERT_NONE: always connects, gets TLS version/cipher/binary cert.
    Pass 2 — CERT_OPTIONAL: gets populated cert dict for valid certs.
    Fallback — openssl subprocess for self-signed/expired certs.
    """
    result = {
        "host":              host,
        "port":              port,
        "tls_version":       "",
        "cipher":            "",
        "cert_cn":           "",
        "cert_issuer":       "",
        "cert_sans":         [],
        "cert_valid_from":   "",
        "cert_valid_to":     "",
        "is_expired":        False,
        "is_self_signed":    False,
        "is_wildcard":       False,
        "days_until_expiry": None,
        "weak_config":       [],
        "error":             None,
    }

    sni_host = host if not _is_ip(host) else None

    try:
        # ---- Pass 1: always connect, get binary cert ----
        ctx1 = ssl.create_default_context()
        ctx1.check_hostname = False
        ctx1.verify_mode    = ssl.CERT_NONE

        cert_bin = None
        with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock1:
            with ctx1.wrap_socket(sock1, server_hostname=sni_host) as tls1:
                result["tls_version"] = tls1.version() or ""
                cipher_info           = tls1.cipher()
                if cipher_info:
                    result["cipher"] = cipher_info[0]
                cert_bin = tls1.getpeercert(binary_form=True)

        # ---- Pass 2: try to get populated dict ----
        if cert_bin:
            try:
                ctx2 = ssl.create_default_context()
                ctx2.check_hostname = False
                ctx2.verify_mode    = ssl.CERT_OPTIONAL
                with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock2:
                    with ctx2.wrap_socket(sock2, server_hostname=sni_host) as tls2:
                        cert_dict = tls2.getpeercert() or {}
                        if cert_dict:
                            result = _parse_cert_dict(result, cert_dict)
                        else:
                            # Dict empty even with CERT_OPTIONAL — use binary fallback
                            result = _parse_cert_binary(result, cert_bin)
            except ssl.SSLError:
                # Self-signed or expired — use binary fallback
                result = _parse_cert_binary(result, cert_bin)
            except Exception:
                result = _parse_cert_binary(result, cert_bin)

        result["weak_config"] = _check_weak_config(
            result["tls_version"],
            result["cipher"],
            cert_bin
        )

    except ssl.SSLError as e:
        result["error"] = f"SSL error: {e}"
    except socket.timeout:
        result["error"] = "Connection timed out"
    except ConnectionRefusedError:
        result["error"] = "Connection refused"
    except OSError as e:
        result["error"] = str(e)
    except Exception as e:
        result["error"] = str(e)

    return result


# =========================
# Main Entry Point
# =========================

def run(target: str, open_ports: Optional[List[int]] = None) -> Dict:
    """
    Run TLS recon against all TLS-capable open ports.

    Args:
        target     : Hostname or IP
        open_ports : From portscan Phase 1. If None, uses default TLS ports.

    Returns:
        {
          "tls_recon": {
            "target":    str,
            "results":   [ {per-port cert info}, ... ],
            "all_sans":  [str, ...],
            "scan_time": str
          }
        }
    """
    logging.info(f"Starting TLS recon: {target}")

    if open_ports:
        # Only probe ports that are in the known TLS list AND were found open
        # Do not probe unknown ports — too slow, too many false negatives
        ports_to_probe = [p for p in open_ports if p in DEFAULT_TLS_PORTS]
        if not ports_to_probe:
            # If portscan found open ports but none are standard TLS ports,
            # still try 443 and 8443 in case portscan missed them
            ports_to_probe = [p for p in [443, 8443] if p in open_ports]
    else:
        ports_to_probe = DEFAULT_TLS_PORTS

    if not ports_to_probe:
        return {
            "tls_recon": {
                "target":    target,
                "results":   [],
                "all_sans":  [],
                "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        }

    results = []
    for port in ports_to_probe:
        logging.debug(f"TLS probe: {target}:{port}")
        probe = _probe_tls(target, port)
        err   = probe.get("error") or ""
        # Skip silently if port is just closed
        if "refused" in err.lower() or "timed out" in err.lower():
            continue
        results.append(probe)

    # Merge all unique SANs
    all_sans = []
    for r in results:
        for san in r.get("cert_sans", []):
            if san not in all_sans:
                all_sans.append(san)

    logging.info(f"TLS recon complete. Probed {len(results)} ports. Found {len(all_sans)} SANs.")

    return {
        "tls_recon": {
            "target":    target,
            "results":   results,
            "all_sans":  sorted(all_sans),
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    }