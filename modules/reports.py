import os
from datetime import datetime


def create_report(data, target, format_type="txt", filename=None):

    os.makedirs("reports", exist_ok=True)

    if not filename:
        timestamp = datetime.now().strftime("%Y_%m_%d_%H_%M")
        filename = f"reports/{target}_{timestamp}"

    if format_type in ("txt", "text"):
        filename += ".txt"
        return create_txt_report(data, target, filename)
    else:
        filename += ".html"
        return create_html_report(data, target, filename)


# =============================================================================
# TEXT REPORT
# =============================================================================

def create_txt_report(data, target, filepath):

    def sep(char="─", width=50):
        return char * width + "\n"

    with open(filepath, "w", encoding="utf-8") as f:

        f.write(sep("="))
        f.write("OFFENSIVE RECON REPORT\n")
        f.write(sep("="))
        f.write(f"Target : {target}\n")
        f.write(f"Date   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(sep("="))

        # ── PORT SCAN ──────────────────────────────────────────────────────
        if "port_scan" in data:
            f.write("\n[PORT SCAN]\n")
            f.write(sep())
            scan = data["port_scan"]
            if "error" in scan and scan["error"]:
                f.write(f"  Error: {scan['error']}\n")
            else:
                f.write(f"  Resolved IP   : {scan.get('resolved_ip', 'N/A')}\n")
                f.write(f"  Scan Type     : {scan.get('scan_type', 'N/A')}\n")
                f.write(f"  Total Scanned : {scan.get('total_scanned', 0)} ports\n\n")
                ports = scan.get("open_ports", [])
                if ports:
                    f.write(f"  {'PORT':<8} {'SERVICE':<18} {'TLS':<6} BANNER\n")
                    f.write(f"  {sep('-', 70)}")
                    for p in ports:
                        port    = p.get("port", "?")
                        service = p.get("service", "unknown")
                        tls     = "YES" if p.get("tls") else "-"
                        banner  = p.get("banner", "")
                        if banner:
                            banner = banner.replace("\r\n", " ").replace("\n", " ")[:50]
                        f.write(f"  {port:<8} {service:<18} {tls:<6} {banner}\n")
                    notes_found = False
                    for p in ports:
                        for note in p.get("notes", []):
                            if not notes_found:
                                f.write("\n  Service Observations:\n")
                                notes_found = True
                            f.write(f"  [{p['port']}] {note}\n")
                else:
                    f.write("  No open ports found\n")

        # ── REVERSE DNS ────────────────────────────────────────────────────
        if "reverse_dns" in data:
            f.write("\n[REVERSE DNS & NETWORK INTEL]\n")
            f.write(sep())
            rdns = data["reverse_dns"]
            error = rdns.get("error")
            if error:
                f.write(f"  Error: {error}\n")
            else:
                fields = [
                    ("ptr_hostname",   "PTR Hostname  "),
                    ("asn",            "ASN           "),
                    ("asn_name",       "ASN Name      "),
                    ("org",            "Organisation  "),
                    ("isp",            "ISP           "),
                    ("country",        "Country       "),
                    ("city",           "City          "),
                    ("cloud_provider", "Cloud Provider"),
                    ("netblock_name",  "Netblock      "),
                    ("registrant",     "Registrant    "),
                ]
                for key, label in fields:
                    val = rdns.get(key)
                    if val:
                        f.write(f"  {label} : {val}\n")
                cidrs = rdns.get("cidrs", [])
                if cidrs:
                    f.write(f"  CIDRs          : {', '.join(cidrs)}\n")
                if rdns.get("is_hosting"):
                    f.write("  Hosting IP     : Yes\n")
                if rdns.get("is_proxy"):
                    f.write("  Proxy/VPN      : Yes\n")

        # ── DNS ENUMERATION ────────────────────────────────────────────────
        if "dns_enum" in data:
            f.write("\n[DNS ENUMERATION]\n")
            f.write(sep())
            dns = data["dns_enum"]
            if "error" in dns and dns["error"]:
                f.write(f"  Error: {dns['error']}\n")
            else:
                records = dns.get("records", {})
                for rtype, values in records.items():
                    f.write(f"  {rtype}:\n")
                    for v in values:
                        f.write(f"    • {v}\n")

        # ── SUBDOMAIN ENUMERATION ──────────────────────────────────────────
        if "subdomain_enum" in data:
            f.write("\n[SUBDOMAIN ENUMERATION]\n")
            f.write(sep())
            sub = data["subdomain_enum"]
            if "error" in sub and sub["error"]:
                f.write(f"  Error: {sub['error']}\n")
            else:
                subs = sub.get("subdomains", [])
                if subs:
                    for s in subs:
                        f.write(f"  • {s}\n")
                else:
                    f.write("  No subdomains found\n")

        # ── WHOIS ──────────────────────────────────────────────────────────
        if "whois_lookup" in data:
            f.write("\n[WHOIS]\n")
            f.write(sep())
            whois = data["whois_lookup"]
            if "error" in whois and whois["error"]:
                f.write(f"  Error: {whois['error']}\n")
            else:
                info = whois.get("whois_data", "")
                if info:
                    f.write(f"  {info}\n")

        # ── HTTP PROBE ─────────────────────────────────────────────────────
        if "http_probe" in data:
            f.write("\n[HTTP PROBE]\n")
            f.write(sep())
            probe = data["http_probe"]
            results = probe.get("results", [])
            if not results:
                f.write("  No HTTP services found\n")
            else:
                for r in results:
                    status = r.get("status_code", "?")
                    url    = r.get("final_url", r.get("url", ""))
                    title  = r.get("title", "")
                    server = r.get("headers", {}).get("server", "")
                    f.write(f"\n  [{status}] {url}\n")
                    if title:
                        f.write(f"    Title  : {title}\n")
                    if server:
                        f.write(f"    Server : {server}\n")
                    flags = r.get("body_flags", [])
                    if flags:
                        f.write(f"    Flags  : {', '.join(flags)}\n")
                    interesting = r.get("interesting_headers", {})
                    for k, v in interesting.items():
                        if k not in ("server",):
                            f.write(f"    {k}: {v}\n")

        # ── TLS RECON ──────────────────────────────────────────────────────
        if "tls_recon" in data:
            f.write("\n[TLS RECON]\n")
            f.write(sep())
            tls_data = data["tls_recon"]
            results  = tls_data.get("results", [])
            if not results:
                f.write("  No TLS services found\n")
            else:
                for r in results:
                    if r.get("error"):
                        continue
                    f.write(f"\n  Port {r['port']}\n")
                    f.write(f"    TLS Version : {r.get('tls_version', '')}\n")
                    f.write(f"    Cipher      : {r.get('cipher', '')}\n")
                    f.write(f"    CN          : {r.get('cert_cn', '')}\n")
                    f.write(f"    Issuer      : {r.get('cert_issuer', '')}\n")
                    f.write(f"    Valid From  : {r.get('cert_valid_from', '')}\n")
                    f.write(f"    Valid To    : {r.get('cert_valid_to', '')}\n")
                    days = r.get("days_until_expiry")
                    if days is not None:
                        label = f"{days} days remaining" if days >= 0 else f"EXPIRED {abs(days)} days ago"
                        f.write(f"    Expiry      : {label}\n")
                    flags = []
                    if r.get("is_expired"):     flags.append("EXPIRED")
                    if r.get("is_self_signed"): flags.append("self-signed")
                    if r.get("is_wildcard"):    flags.append("wildcard")
                    if flags:
                        f.write(f"    Flags       : {', '.join(flags)}\n")
                    for issue in r.get("weak_config", []):
                        f.write(f"    [!] {issue}\n")
                    sans = r.get("cert_sans", [])
                    if sans:
                        f.write(f"    SANs ({len(sans)}):\n")
                        for san in sans:
                            f.write(f"      {san}\n")

                all_sans = tls_data.get("all_sans", [])
                if all_sans:
                    f.write(f"\n  All hostnames from certificates:\n")
                    for san in all_sans:
                        f.write(f"    {san}\n")

        # ── DIRECTORY PROBE ────────────────────────────────────────────────
        if "dir_probe" in data:
            f.write("\n[DIRECTORY PROBE]\n")
            f.write(sep())
            dir_data = data["dir_probe"]
            hits     = dir_data.get("hits", [])
            if not hits:
                f.write("  No interesting paths found\n")
            else:
                by_sev = {"high": [], "medium": [], "low": [], "info": []}
                for h in hits:
                    sev = h.get("severity", "info")
                    by_sev.setdefault(sev, []).append(h)
                for sev in ("high", "medium", "low", "info"):
                    group = by_sev.get(sev, [])
                    if group:
                        f.write(f"\n  [{sev.upper()}]\n")
                        for h in group:
                            f.write(f"    [{h.get('status')}] {h.get('url', '')}\n")
                            if h.get("description"):
                                f.write(f"           {h['description']}\n")

        # ── BANNER GRAB ────────────────────────────────────────────────────
        if "banner_grab" in data:
            f.write("\n[BANNER GRAB]\n")
            f.write(sep())
            banner = data["banner_grab"]
            if "error" in banner and banner["error"]:
                f.write(f"  Error: {banner['error']}\n")
            else:
                banners = banner.get("banners", [])
                if banners:
                    for b in banners:
                        f.write(f"  Port {b.get('port')}: {str(b.get('banner', ''))[:100]}\n")
                else:
                    f.write("  No banners grabbed\n")

        # ── TECH DETECT ────────────────────────────────────────────────────
        if "tech_detect" in data:
            f.write("\n[TECHNOLOGY DETECTION]\n")
            f.write(sep())
            tech = data["tech_detect"]
            if "error" in tech and tech["error"]:
                f.write(f"  Error: {tech['error']}\n")
            else:
                techs = tech.get("technologies", [])
                if techs:
                    for t in set(techs):
                        f.write(f"  • {t}\n")
                else:
                    f.write("  No technologies detected\n")

        # ── CRAWLER ────────────────────────────────────────────────────────
        if "crawler" in data:
            f.write("\n[WEB CRAWLER]\n")
            f.write(sep())
            urls = data["crawler"].get("urls", [])
            if urls:
                f.write(f"  Found {len(urls)} URLs:\n")
                for url in urls:
                    f.write(f"  • {url}\n")
            else:
                f.write("  No URLs found\n")

        # ── EXTRACTOR ──────────────────────────────────────────────────────
        if "extractor" in data:
            f.write("\n[EXTRACTOR]\n")
            f.write(sep())
            ext = data["extractor"]
            if "error" in ext and ext["error"]:
                f.write(f"  Error: {ext['error']}\n")
            else:
                js_files = ext.get("js_files", [])
                params   = ext.get("parameters", [])
                if js_files:
                    f.write(f"  JS Files ({len(js_files)}):\n")
                    for js in js_files:
                        f.write(f"  • {js}\n")
                if params:
                    f.write(f"\n  Parameters ({len(params)}):\n")
                    for p in params:
                        f.write(f"  • {p}\n")
                if not js_files and not params:
                    f.write("  Nothing extracted\n")

        f.write(f"\n{sep('=')}")
        f.write("Report generated by Offensive Recon Tool | ITSOLERA Red Team Gamma\n")
        f.write(sep("="))

    print(f"[+] Text report: {filepath}")
    return filepath


# =============================================================================
# HTML REPORT
# =============================================================================

def create_html_report(data, target, filepath):

    def card(title, body, icon=""):
        return f"""
        <div class="card">
            <div class="card-header">
                <span class="card-icon">{icon}</span>
                <h3>{title}</h3>
            </div>
            <div class="card-body">{body}</div>
        </div>"""

    def badge(text, color="#28a745"):
        return f'<span class="badge" style="background:{color}">{text}</span>'

    def error_block(msg):
        return f'<p class="error">⚠ {msg}</p>'

    sections = ""

    # ── PORT SCAN ──────────────────────────────────────────────────────────
    if "port_scan" in data:
        scan = data["port_scan"]
        if "error" in scan and scan["error"]:
            body = error_block(scan["error"])
        else:
            ports = scan.get("open_ports", [])
            meta  = (f'<p class="meta">IP: {scan.get("resolved_ip","?")} &nbsp;|&nbsp; '
                     f'Type: {scan.get("scan_type","?")} &nbsp;|&nbsp; '
                     f'Scanned: {scan.get("total_scanned",0)} ports</p>')
            if ports:
                rows = ""
                for p in ports:
                    tls    = badge("TLS", "#0066cc") if p.get("tls") else ""
                    banner = (p.get("banner","") or "").replace("\r\n"," ")[:60]
                    rows  += (f'<tr><td><strong>{p.get("port")}</strong></td>'
                              f'<td>{p.get("service","unknown")}</td>'
                              f'<td>{tls}</td>'
                              f'<td class="mono">{banner}</td></tr>')
                body = meta + f'<table><tr><th>Port</th><th>Service</th><th>TLS</th><th>Banner</th></tr>{rows}</table>'

                notes_html = ""
                for p in ports:
                    for note in p.get("notes", []):
                        notes_html += f'<li><strong>[{p["port"]}]</strong> {note}</li>'
                if notes_html:
                    body += f'<h4>Service Observations</h4><ul>{notes_html}</ul>'
            else:
                body = meta + "<p>No open ports found</p>"
        sections += card("Port Scan", body, "🔍")

    # ── REVERSE DNS ────────────────────────────────────────────────────────
    if "reverse_dns" in data:
        rdns  = data["reverse_dns"]
        error = rdns.get("error")
        if error:
            body = error_block(error)
        else:
            rows = ""
            fields = [
                ("ptr_hostname",   "PTR Hostname"),
                ("asn",            "ASN"),
                ("asn_name",       "ASN Name"),
                ("org",            "Organisation"),
                ("isp",            "ISP"),
                ("country",        "Country"),
                ("city",           "City"),
                ("cloud_provider", "Cloud Provider"),
                ("netblock_name",  "Netblock"),
                ("registrant",     "Registrant"),
            ]
            for key, label in fields:
                val = rdns.get(key)
                if val:
                    rows += f"<tr><td><strong>{label}</strong></td><td>{val}</td></tr>"
            cidrs = rdns.get("cidrs", [])
            if cidrs:
                rows += f"<tr><td><strong>CIDRs</strong></td><td>{', '.join(cidrs)}</td></tr>"
            if rdns.get("is_hosting"):
                rows += "<tr><td><strong>Hosting IP</strong></td><td>Yes</td></tr>"
            if rdns.get("is_proxy"):
                rows += "<tr><td><strong>Proxy/VPN</strong></td><td>Yes</td></tr>"
            body = f"<table>{rows}</table>" if rows else "<p>No data returned</p>"
        sections += card("Reverse DNS & Network Intel", body, "🌐")

    # ── DNS ────────────────────────────────────────────────────────────────
    if "dns_enum" in data:
        dns = data["dns_enum"]
        if "error" in dns and dns["error"]:
            body = error_block(dns["error"])
        else:
            records = dns.get("records", {})
            rows = ""
            for rtype, values in records.items():
                for v in values:
                    rows += f"<tr><td><strong>{rtype}</strong></td><td class='mono'>{v}</td></tr>"
            body = f"<table>{rows}</table>" if rows else "<p>No records</p>"
        sections += card("DNS Enumeration", body, "📡")

    # ── SUBDOMAINS ─────────────────────────────────────────────────────────
    if "subdomain_enum" in data:
        sub  = data["subdomain_enum"]
        if "error" in sub and sub["error"]:
            body = error_block(sub["error"])
        else:
            subs = sub.get("subdomains", [])
            body = ("<ul>" + "".join(f"<li class='mono'>{s}</li>" for s in subs) + "</ul>"
                    if subs else "<p>No subdomains found</p>")
        sections += card("Subdomain Enumeration", body, "🔎")

    # ── WHOIS ──────────────────────────────────────────────────────────────
    if "whois_lookup" in data:
        whois = data["whois_lookup"]
        if "error" in whois and whois["error"]:
            body = error_block(whois["error"])
        else:
            info = whois.get("whois_data", "")
            body = f"<pre>{info}</pre>" if info else "<p>No WHOIS data</p>"
        sections += card("WHOIS Lookup", body, "📋")

    # ── HTTP PROBE ─────────────────────────────────────────────────────────
    if "http_probe" in data:
        probe   = data["http_probe"]
        results = probe.get("results", [])
        if not results:
            body = "<p>No HTTP services found</p>"
        else:
            body = ""
            for r in results:
                status = r.get("status_code", "?")
                url    = r.get("final_url", "")
                title  = r.get("title", "")
                server = r.get("headers", {}).get("server", "")
                flags  = r.get("body_flags", [])
                color  = "#28a745" if status == 200 else "#dc3545" if str(status).startswith("4") else "#fd7e14"
                body  += f'<div class="http-result">'
                body  += f'<p>{badge(str(status), color)} <a href="{url}" target="_blank" class="mono">{url}</a></p>'
                if title:
                    body += f'<p><strong>Title:</strong> {title}</p>'
                if server:
                    body += f'<p><strong>Server:</strong> {server}</p>'
                if flags:
                    body += f'<p><strong>Flags:</strong> ' + " ".join(badge(f, "#6c757d") for f in flags) + "</p>"
                interesting = r.get("interesting_headers", {})
                for k, v in interesting.items():
                    if k != "server":
                        body += f'<p><strong>{k}:</strong> <span class="mono">{v}</span></p>'
                body += "</div>"
        sections += card("HTTP Probe", body, "🌍")

    # ── TLS RECON ──────────────────────────────────────────────────────────
    if "tls_recon" in data:
        tls_data = data["tls_recon"]
        results  = tls_data.get("results", [])
        if not results:
            body = "<p>No TLS services found</p>"
        else:
            body = ""
            for r in results:
                if r.get("error"):
                    continue
                days  = r.get("days_until_expiry")
                expiry_color = "#dc3545" if (days is not None and days < 0) else \
                               "#fd7e14" if (days is not None and days < 30) else "#28a745"
                expiry_label = (f"{days} days remaining" if days and days >= 0
                                else f"EXPIRED {abs(days)} days ago" if days else "")

                flags = []
                if r.get("is_expired"):     flags.append(badge("EXPIRED",     "#dc3545"))
                if r.get("is_self_signed"): flags.append(badge("self-signed", "#fd7e14"))
                if r.get("is_wildcard"):    flags.append(badge("wildcard",    "#0066cc"))

                sans = r.get("cert_sans", [])
                sans_html = ("<ul>" + "".join(f"<li class='mono'>{s}</li>" for s in sans) + "</ul>"
                             if sans else "")

                weak = r.get("weak_config", [])
                weak_html = "".join(f'<p class="error">⚠ {w}</p>' for w in weak)

                body += f"""
                <div class="tls-port">
                    <h4>Port {r['port']}</h4>
                    <table>
                        <tr><td><strong>TLS Version</strong></td><td>{r.get('tls_version','')}</td></tr>
                        <tr><td><strong>Cipher</strong></td><td class='mono'>{r.get('cipher','')}</td></tr>
                        <tr><td><strong>CN</strong></td><td class='mono'>{r.get('cert_cn','')}</td></tr>
                        <tr><td><strong>Issuer</strong></td><td>{r.get('cert_issuer','')}</td></tr>
                        <tr><td><strong>Valid From</strong></td><td>{r.get('cert_valid_from','')}</td></tr>
                        <tr><td><strong>Valid To</strong></td><td>{r.get('cert_valid_to','')}</td></tr>
                        <tr><td><strong>Expiry</strong></td>
                            <td><span style="color:{expiry_color}">{expiry_label}</span></td></tr>
                    </table>
                    {'<p>' + ' '.join(flags) + '</p>' if flags else ''}
                    {weak_html}
                    {'<h5>SANs</h5>' + sans_html if sans_html else ''}
                </div>"""

            all_sans = tls_data.get("all_sans", [])
            if all_sans:
                body += "<h4>All Hostnames from Certificates</h4><ul>"
                for san in all_sans:
                    body += f"<li class='mono'>{san}</li>"
                body += "</ul>"
        sections += card("TLS Recon", body, "🔒")

    # ── DIRECTORY PROBE ────────────────────────────────────────────────────
    if "dir_probe" in data:
        dir_data = data["dir_probe"]
        hits     = dir_data.get("hits", [])
        if not hits:
            body = "<p>No interesting paths found</p>"
        else:
            sev_colors = {"high": "#dc3545", "medium": "#fd7e14",
                          "low": "#ffc107", "info": "#6c757d"}
            by_sev = {"high": [], "medium": [], "low": [], "info": []}
            for h in hits:
                by_sev.setdefault(h.get("severity", "info"), []).append(h)
            body = ""
            for sev in ("high", "medium", "low", "info"):
                group = by_sev.get(sev, [])
                if group:
                    body += f'<h4>{badge(sev.upper(), sev_colors[sev])}</h4><ul>'
                    for h in group:
                        body += (f'<li><span class="mono">{h.get("url","")}</span> '
                                 f'[{h.get("status","")}] — {h.get("description","")}</li>')
                    body += "</ul>"
        sections += card("Directory Probe", body, "📂")

    # ── BANNER GRAB ────────────────────────────────────────────────────────
    if "banner_grab" in data:
        banner = data["banner_grab"]
        if "error" in banner and banner["error"]:
            body = error_block(banner["error"])
        else:
            banners = banner.get("banners", [])
            body = ("<ul>" + "".join(
                f'<li><strong>Port {b.get("port")}:</strong> '
                f'<span class="mono">{str(b.get("banner",""))[:150]}</span></li>'
                for b in banners) + "</ul>"
                if banners else "<p>No banners grabbed</p>")
        sections += card("Banner Grab", body, "📜")

    # ── TECH DETECT ────────────────────────────────────────────────────────
    if "tech_detect" in data:
        tech = data["tech_detect"]
        if "error" in tech and tech["error"]:
            body = error_block(tech["error"])
        else:
            techs = list(set(tech.get("technologies", [])))
            body  = ('<div class="tech-grid">' +
                     "".join(f'<div class="tech-item">{t}</div>' for t in techs) +
                     "</div>" if techs else "<p>No technologies detected</p>")
        sections += card("Technology Detection", body, "⚙️")

    # ── CRAWLER ────────────────────────────────────────────────────────────
    if "crawler" in data:
        urls  = data["crawler"].get("urls", [])
        ctype = data["crawler"].get("type", "")
        body  = f'<p class="meta">Crawler: {ctype} &nbsp;|&nbsp; Found: {len(urls)} URLs</p>'
        if urls:
            body += '<div class="scroll-box"><ul>'
            for url in urls:
                body += f'<li><a href="{url}" target="_blank" class="mono">{url}</a></li>'
            body += "</ul></div>"
        else:
            body += "<p>No URLs found</p>"
        sections += card("Web Crawler", body, "🕷️")

    # ── EXTRACTOR ──────────────────────────────────────────────────────────
    if "extractor" in data:
        ext      = data["extractor"]
        if "error" in ext and ext["error"]:
            body = error_block(ext["error"])
        else:
            js_files = ext.get("js_files", [])
            params   = ext.get("parameters", [])
            body     = ""
            if js_files:
                body += f"<h4>JavaScript Files ({len(js_files)})</h4><ul>"
                for js in js_files:
                    body += f'<li class="mono">{js}</li>'
                body += "</ul>"
            if params:
                body += f"<h4>Parameters ({len(params)})</h4><ul>"
                for p in params:
                    body += f'<li class="mono">{p}</li>'
                body += "</ul>"
            if not js_files and not params:
                body = "<p>Nothing extracted</p>"
        sections += card("Extractor", body, "🔬")

    # ── ASSEMBLE HTML ──────────────────────────────────────────────────────
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Recon Report — {target}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
    background: #0d1117;
    color: #c9d1d9;
    line-height: 1.6;
  }}
  .header {{
    background: linear-gradient(135deg, #0066cc 0%, #003380 100%);
    padding: 32px 40px;
    border-bottom: 2px solid #1f6feb;
  }}
  .header h1 {{ font-size: 2rem; color: #fff; margin-bottom: 4px; }}
  .header h3 {{ color: #79c0ff; font-size: 1.1rem; font-weight: 400; }}
  .header p  {{ color: #8b949e; font-size: 0.9rem; margin-top: 6px; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 24px 20px; }}
  .card {{
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    margin-bottom: 20px;
    overflow: hidden;
  }}
  .card-header {{
    background: #1c2128;
    padding: 14px 20px;
    border-bottom: 1px solid #30363d;
    display: flex;
    align-items: center;
    gap: 10px;
  }}
  .card-header h3 {{ color: #79c0ff; font-size: 1rem; }}
  .card-icon {{ font-size: 1.2rem; }}
  .card-body {{ padding: 16px 20px; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0;
    font-size: 0.9rem;
  }}
  th, td {{
    padding: 8px 12px;
    text-align: left;
    border-bottom: 1px solid #21262d;
  }}
  th {{ color: #8b949e; font-weight: 600; background: #1c2128; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: #1c2128; }}
  ul {{ padding-left: 20px; }}
  li {{ margin: 4px 0; font-size: 0.9rem; }}
  a {{ color: #58a6ff; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 12px;
    font-size: 0.75rem;
    font-weight: 600;
    color: #fff;
  }}
  .mono {{ font-family: 'Courier New', monospace; font-size: 0.85rem; color: #a5d6ff; }}
  .error {{ color: #f85149; padding: 4px 0; }}
  .meta {{ color: #8b949e; font-size: 0.85rem; margin-bottom: 10px; }}
  .http-result {{
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 12px;
    margin: 8px 0;
    background: #1c2128;
  }}
  .tls-port {{
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 12px;
    margin: 10px 0;
    background: #1c2128;
  }}
  .tls-port h4 {{ color: #79c0ff; margin-bottom: 8px; }}
  .tech-grid {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }}
  .tech-item {{
    background: #1f6feb22;
    border: 1px solid #1f6feb;
    color: #79c0ff;
    padding: 4px 12px;
    border-radius: 16px;
    font-size: 0.85rem;
  }}
  .scroll-box {{ max-height: 300px; overflow-y: auto; }}
  pre {{
    background: #1c2128;
    padding: 12px;
    border-radius: 6px;
    font-size: 0.8rem;
    overflow-x: auto;
    white-space: pre-wrap;
    color: #a5d6ff;
  }}
  h4 {{ color: #8b949e; margin: 12px 0 6px; font-size: 0.9rem; }}
  h5 {{ color: #8b949e; margin: 8px 0 4px; font-size: 0.85rem; }}
  .footer {{
    text-align: center;
    color: #8b949e;
    font-size: 0.8rem;
    padding: 20px;
    border-top: 1px solid #21262d;
    margin-top: 20px;
  }}
</style>
</head>
<body>

<div class="header">
  <h1>🛡 Offensive Recon Report</h1>
  <h3>Target: {target}</h3>
  <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
</div>

<div class="container">
  {sections}
</div>

<div class="footer">
  Report generated by Offensive Recon Tool &nbsp;|&nbsp; ITSOLERA Red Team Gamma
</div>

</body>
</html>"""

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"[+] HTML report: {filepath}")
    return filepath