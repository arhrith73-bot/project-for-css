#!/usr/bin/env python3
"""
QuickScan - Simple, fast web recon & vulnerability scanner.
Usage: python quickscan.py -t <target> [--html]
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from bs4 import BeautifulSoup
import dns.resolver

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Config ────────────────────────────────────────────────────────────────────
VERSION    = "1.0.0"
UA         = "Mozilla/5.0 (QuickScan/1.0)"
TIMEOUT    = 8
THREADS    = 15

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080, 8443]

SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "blog", "app", "portal", "vpn", "smtp", "cdn", "static", "m",
    "beta", "dashboard", "git", "docs", "status", "shop", "secure",
]

INTERESTING = [
    "/admin", "/login", "/api", "/.env", "/.git/HEAD",
    "/phpinfo.php", "/robots.txt", "/sitemap.xml",
    "/swagger", "/actuator/health", "/wp-admin",
    "/config", "/backup", "/uploads", "/server-status",
]

TECH_SIGS = {
    "WordPress":  [r"wp-content", r"wp-includes"],
    "Joomla":     [r"/components/com_"],
    "Drupal":     [r"Drupal"],
    "React":      [r"__reactFiber", r"react-dom"],
    "Angular":    [r"ng-version", r"ng-app"],
    "Vue.js":     [r"__vue__"],
    "jQuery":     [r"jquery"],
    "Laravel":    [r"laravel_session"],
    "Django":     [r"csrfmiddlewaretoken"],
    "Next.js":    [r"__NEXT_DATA__"],
    "Nginx":      [r"nginx"],
    "Apache":     [r"Apache"],
    "PHP":        [r"X-Powered-By: PHP"],
    "ASP.NET":    [r"X-Powered-By: ASP\.NET"],
    "Cloudflare": [r"CF-Cache-Status"],
    "Node.js":    [r"X-Powered-By: Express"],
}

# ── Colors ────────────────────────────────────────────────────────────────────
R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
B = "\033[94m"; C = "\033[96m"; W = "\033[0m"; D = "\033[90m"

def info(m):    print(f"{B}[*]{W} {m}")
def ok(m):      print(f"{G}[+]{W} {m}")
def warn(m):    print(f"{Y}[!]{W} {m}")
def err(m):     print(f"{R}[-]{W} {m}", file=sys.stderr)
def section(t): print(f"\n{D}{'─'*55}{W}\n{C}  ▶ {t}{W}")
def vuln(sev, m):
    c = {
        "critical": R, "high": R, "medium": Y, "low": G, "info": D
    }.get(sev, W)
    print(f"  {c}[{sev.upper()[:4]}]{W} {m}")

BANNER = f"{C}\n  [*] QuickScan v{VERSION} - Simple Fast Web Recon & Vuln Scanner{W}\n"

# ── Session ───────────────────────────────────────────────────────────────────
def make_session():
    s = requests.Session()
    s.headers["User-Agent"] = UA
    s.verify = False
    return s

SESSION = make_session()

def get(url, **kw):
    try:
        return SESSION.get(url, timeout=TIMEOUT, allow_redirects=True, **kw)
    except Exception:
        return None

# ── Target validation ─────────────────────────────────────────────────────────
def parse_target(raw):
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    p = urlparse(raw)
    host = p.hostname or ""
    if not host:
        return None
    # Try resolving
    ip = None
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        pass
    return {
        "host":     host,
        "base_url": f"{p.scheme}://{host}",
        "scheme":   p.scheme,
        "ip":       ip,
    }

# ══════════════════════════════════════════════════════════════════════════════
# RECON
# ══════════════════════════════════════════════════════════════════════════════

def run_recon(target):
    section("Reconnaissance")
    host = target["host"]
    result = {"dns": {}, "subdomains": [], "headers": {}, "technologies": [], "open_ports": []}

    # DNS
    info("DNS records...")
    r = dns.resolver.Resolver()
    r.lifetime = TIMEOUT
    for rtype in ["A", "MX", "NS", "TXT"]:
        try:
            result["dns"][rtype] = [x.to_text() for x in r.resolve(host, rtype)]
        except Exception:
            result["dns"][rtype] = []
    ok(f"A={len(result['dns']['A'])}  MX={len(result['dns']['MX'])}  NS={len(result['dns']['NS'])}")

    # Subdomains
    info("Subdomain enumeration...")
    found = []
    def check_sub(sub):
        fqdn = f"{sub}.{host}"
        try:
            socket.setdefaulttimeout(2)
            socket.gethostbyname(fqdn)
            return fqdn
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        for r2 in ex.map(check_sub, SUBDOMAINS):
            if r2:
                found.append(r2)
                ok(f"  Subdomain: {r2}")

    result["subdomains"] = sorted(found)

    # HTTP headers + tech
    info("HTTP fingerprinting...")
    resp = get(target["base_url"])
    if resp:
        result["headers"] = dict(resp.headers)
        body = resp.text[:40_000]
        combined = body + str(resp.headers)
        techs = []
        for tech, pats in TECH_SIGS.items():
            if any(re.search(p, combined, re.I) for p in pats):
                techs.append(tech)
        result["technologies"] = techs
        ok(f"Technologies: {', '.join(techs) or 'None detected'}")

    # Port scan
    info(f"Scanning {len(COMMON_PORTS)} ports...")
    def check_port(port):
        try:
            s = socket.socket()
            s.settimeout(1.5)
            if s.connect_ex((host, port)) == 0:
                s.close()
                return port
            s.close()
        except Exception:
            pass
        return None

    svc = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",
           110:"POP3",143:"IMAP",443:"HTTPS",3306:"MySQL",3389:"RDP",
           8080:"HTTP-Alt",8443:"HTTPS-Alt"}

    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        for p in as_completed([ex.submit(check_port, p) for p in COMMON_PORTS]):
            port = p.result()
            if port:
                entry = {"port": port, "service": svc.get(port, "unknown")}
                result["open_ports"].append(entry)
                ok(f"  Open port: {port}/tcp ({entry['service']})")

    result["open_ports"].sort(key=lambda x: x["port"])
    return result

# ══════════════════════════════════════════════════════════════════════════════
# CRAWL
# ══════════════════════════════════════════════════════════════════════════════

def run_crawl(target):
    section("Web Crawl")
    base_url = target["base_url"]
    host     = target["host"]
    visited  = set()
    urls     = set()
    js_files = set()
    params   = set()
    forms    = []

    def resolve(base, href):
        if not href or href.startswith(("javascript:", "mailto:", "#", "data:")):
            return None
        try:
            full = urljoin(base, href)
            p    = urlparse(full)
            if p.hostname != host:
                return None
            path = p.path.lower()
            if any(path.endswith(e) for e in [".png",".jpg",".gif",".css",".ico",".svg",".woff"]):
                return None
            return f"{p.scheme}://{p.netloc}{p.path}"
        except Exception:
            return None

    def crawl_url(url):
        resp = get(url)
        if not resp:
            return []
        urls.add(url)
        children = []
        ct = resp.headers.get("Content-Type", "")
        if "html" not in ct:
            return []
        soup = BeautifulSoup(resp.text[:100_000], "html.parser")
        for tag in soup.find_all(["a", "link"], href=True):
            c = resolve(url, tag["href"])
            if c:
                children.append(c)
                urls.add(c)
        for tag in soup.find_all("script", src=True):
            c = resolve(url, tag["src"])
            if c:
                js_files.add(c)
        for form in soup.find_all("form"):
            action = resolve(url, form.get("action", "")) or url
            fields = [{"name": i.get("name",""), "type": i.get("type","text")}
                      for i in form.find_all(["input","textarea"]) if i.get("name")]
            if fields:
                forms.append({"action": action, "method": form.get("method","GET").upper(), "fields": fields})
                for f in fields:
                    params.add(f["name"])
        # URL params
        for k in parse_qs(urlparse(url).query):
            params.add(k)
        return children

    # BFS depth 2
    info(f"Crawling {base_url} (depth=2)...")
    queue = [base_url]
    visited.add(base_url)
    for _ in range(2):
        next_q = []
        with ThreadPoolExecutor(max_workers=THREADS) as ex:
            for children in ex.map(crawl_url, queue):
                for c in children:
                    if c not in visited:
                        visited.add(c)
                        next_q.append(c)
        queue = next_q[:50]  # cap per level

    ok(f"URLs: {len(urls)} | JS files: {len(js_files)} | Params: {len(params)}")

    # Interesting paths
    info("Probing interesting paths...")
    found_paths = []
    def check_path(path):
        url = base_url.rstrip("/") + path
        r   = get(url)
        if r and r.status_code not in (404, 410):
            return {"url": url, "status": r.status_code}
        return None

    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        for res in ex.map(check_path, INTERESTING):
            if res:
                found_paths.append(res)
                ok(f"  Found: {res['url']} [{res['status']}]")

    return {
        "urls":              sorted(urls),
        "js_files":          sorted(js_files),
        "parameters":        sorted(params),
        "forms":             forms,
        "interesting_paths": found_paths,
    }

# ══════════════════════════════════════════════════════════════════════════════
# VULN SCAN
# ══════════════════════════════════════════════════════════════════════════════

findings = []

def add(title, severity, desc, url="", evidence="", tool="custom", cwe="", fix=""):
    vuln(severity, title)
    findings.append({
        "title": title, "severity": severity, "description": desc,
        "url": url, "evidence": evidence, "tool": tool, "cwe": cwe, "remediation": fix,
    })

def run_vuln(target):
    section("Vulnerability Scanning")
    base = target["base_url"]

    info("Checking security headers...")
    resp = get(base)
    if resp:
        h = {k.lower(): v for k, v in resp.headers.items()}
        if "strict-transport-security" not in h:
            add("Missing HSTS", "medium", "No Strict-Transport-Security header.", base,
                cwe="CWE-319", fix="Add: Strict-Transport-Security: max-age=31536000")
        if "content-security-policy" not in h:
            add("Missing CSP", "medium", "No Content-Security-Policy header.", base,
                cwe="CWE-693", fix="Define a Content-Security-Policy header.")
        if "x-frame-options" not in h:
            add("Missing X-Frame-Options", "medium", "Clickjacking risk.", base,
                cwe="CWE-1021", fix="Add: X-Frame-Options: DENY")
        if "x-content-type-options" not in h:
            add("Missing X-Content-Type-Options", "low", "MIME sniffing risk.", base,
                cwe="CWE-16", fix="Add: X-Content-Type-Options: nosniff")
        server = h.get("server", "")
        if re.search(r'\d+\.\d+', server):
            add("Server Version Disclosed", "low", f"Server: {server}", base,
                evidence=f"Server: {server}", cwe="CWE-200", fix="Hide server version.")
        xpb = h.get("x-powered-by", "")
        if xpb:
            add("X-Powered-By Disclosed", "info", f"X-Powered-By: {xpb}", base,
                evidence=f"X-Powered-By: {xpb}", cwe="CWE-200", fix="Remove X-Powered-By header.")

    info("Checking HTTPS...")
    if target["scheme"] != "https":
        add("No HTTPS", "high", "Site served over HTTP; traffic is unencrypted.", base,
            cwe="CWE-319", fix="Enable HTTPS and redirect HTTP to HTTPS.")

    info("Checking CORS...")
    resp2 = get(base, headers={"Origin": "https://evil.example.com"})
    if resp2:
        acao = resp2.headers.get("Access-Control-Allow-Origin", "")
        if acao == "*":
            add("Wildcard CORS", "medium", "ACAO: * allows any origin.", base,
                evidence="Access-Control-Allow-Origin: *", cwe="CWE-942",
                fix="Restrict CORS to trusted origins.")
        elif acao == "https://evil.example.com":
            add("Reflected CORS Origin", "high", "Server reflects arbitrary Origin.", base,
                evidence=f"ACAO: {acao}", cwe="CWE-942", fix="Whitelist allowed origins.")

    info("Checking information disclosure...")
    sensitive = [
        ("/.env",         "Env File Exposed",        "critical"),
        ("/.git/HEAD",    "Git Repo Exposed",         "high"),
        ("/phpinfo.php",  "PHPInfo Exposed",          "high"),
        ("/server-status","Apache Status Exposed",    "medium"),
        ("/actuator/env", "Spring Actuator Exposed",  "high"),
        ("/web.config",   "web.config Exposed",       "high"),
    ]
    def chk_sensitive(item):
        path, title, sev = item
        url = base.rstrip("/") + path
        r = get(url)
        if r and r.status_code == 200:
            add(title, sev, f"Accessible at {url}", url, f"HTTP {r.status_code}",
                cwe="CWE-538", fix=f"Block access to {path}.")
    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        list(ex.map(chk_sensitive, sensitive))

    info("Checking HTTP methods...")
    try:
        r = SESSION.options(base, timeout=TIMEOUT, verify=False)
        allow = r.headers.get("Allow", "")
        bad   = [m for m in ["TRACE", "PUT", "DELETE"] if m in allow]
        if bad:
            add("Dangerous HTTP Methods", "medium", f"Methods allowed: {', '.join(bad)}", base,
                evidence=f"Allow: {allow}", cwe="CWE-650", fix="Disable unused HTTP methods.")
    except Exception:
        pass

    info("Checking basic injections...")
    # SQLi
    r = get(f"{base}?id=1'")
    if r:
        sql_errors = [r"sql syntax", r"mysql_fetch", r"ora-\d{4}", r"sqlite3\."]
        if any(re.search(p, r.text, re.I) for p in sql_errors):
            add("SQL Injection (Error-Based)", "high", "SQL error in response.", f"{base}?id=1'",
                cwe="CWE-89", fix="Use parameterised queries.")

    # XSS
    payload = "<script>alert(1)</script>"
    r = get(f"{base}?q={payload}")
    if r and payload in r.text:
        add("Reflected XSS", "high", "XSS payload reflected unencoded.", f"{base}?q={payload}",
            evidence="Payload reflected", cwe="CWE-79", fix="Encode user input before output.")

    # Open redirect
    r = get(f"{base}?redirect=https://evil.example.com", allow_redirects=False)
    if r and r.status_code in (301,302,303,307,308):
        loc = r.headers.get("Location","")
        if "evil.example.com" in loc:
            add("Open Redirect", "medium", "Redirect to arbitrary URL.", f"{base}?redirect=...",
                evidence=f"Location: {loc}", cwe="CWE-601", fix="Validate redirect destinations.")

    # Nikto
    info("Running Nikto (if available)...")
    _run_nikto(target)

    # Nuclei
    info("Running Nuclei (if available)...")
    _run_nuclei(target)

    # Group by severity
    order = ["critical","high","medium","low","info"]
    grouped = {s: [] for s in order}
    seen = set()
    for f in findings:
        key = f"{f['title']}::{f['url']}"
        if key not in seen:
            seen.add(key)
            grouped[f["severity"]].append(f)

    counts = {s: len(v) for s, v in grouped.items()}
    ok(f"Findings — Critical:{counts['critical']} High:{counts['high']} "
       f"Medium:{counts['medium']} Low:{counts['low']} Info:{counts['info']}")

    return grouped


def _run_nikto(target):
    import shutil
    if not shutil.which("nikto"):
        warn("  Nikto not found (skip). Install: sudo apt install nikto")
        return
    import tempfile
    host   = target["host"]
    port   = 443 if target["scheme"] == "https" else 80
    ssl    = ["-ssl"] if target["scheme"] == "https" else []
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
        out = f.name
    try:
        subprocess.run(
            ["nikto", "-h", host, "-p", str(port), "-output", out,
             "-Format", "txt", "-nointeractive", "-timeout", str(TIMEOUT)] + ssl,
            capture_output=True, timeout=180
        )
        for line in open(out, errors="ignore"):
            line = line.strip()
            if not line.startswith("+"):
                continue
            sev = "high" if any(k in line.lower() for k in ["osvdb","cve","inject","exec"]) else "info"
            add(f"Nikto: {line[:70]}", sev, line, target["base_url"], tool="nikto")
    except Exception as e:
        warn(f"  Nikto error: {e}")


def _run_nuclei(target):
    import shutil
    if not shutil.which("nuclei"):
        warn("  Nuclei not found (skip). Install: https://nuclei.projectdiscovery.io")
        return
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out = f.name
    try:
        subprocess.run(
            ["nuclei", "-u", target["base_url"], "-o", out, "-j",
             "-severity", "info,low,medium,high,critical",
             "-silent", "-rate-limit", "10", "-timeout", str(TIMEOUT)],
            capture_output=True, timeout=300
        )
        for line in open(out, errors="ignore"):
            try:
                d    = json.loads(line.strip())
                info2 = d.get("info", {})
                add(f"Nuclei: {info2.get('name','Finding')}",
                    info2.get("severity","info").lower(),
                    info2.get("description",""),
                    d.get("matched-at", target["base_url"]),
                    tool="nuclei")
            except Exception:
                pass
    except Exception as e:
        warn(f"  Nuclei error: {e}")

# ══════════════════════════════════════════════════════════════════════════════
# REPORT
# ══════════════════════════════════════════════════════════════════════════════

def save_json(data, path):
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str)

def save_html(data, path):
    meta    = data["meta"]
    recon   = data["recon"]
    crawl   = data["crawl"]
    vulns   = data["vulns"]
    target  = meta["target"]
    counts  = {s: len(v) for s, v in vulns.items()}
    total   = sum(counts.values())
    all_f   = [f for v in vulns.values() for f in v]

    sev_col = {"critical":"#ff2d55","high":"#ff6b35","medium":"#ffd60a","low":"#30d158","info":"#636366"}

    rows = ""
    for f in all_f:
        s = f["severity"]
        rows += f"""<tr>
          <td><span class="badge" style="background:{sev_col.get(s,'#888')}">{s.upper()[:4]}</span></td>
          <td>{_esc(f['title'])}</td>
          <td class="sm mono">{_esc(f['url'])}</td>
          <td>{_esc(f['description'][:100])}</td>
          <td class="sm">{_esc(f.get('cwe',''))}</td>
          <td class="sm dim">{_esc(f.get('tool',''))}</td>
        </tr>"""

    urls_li = "".join(f'<li class="mono sm">{_esc(u)}</li>' for u in crawl["urls"][:80])
    sub_li  = "".join(f'<li class="mono sm">{_esc(s)}</li>' for s in recon["subdomains"])
    port_tr = "".join(f'<tr><td class="mono">{p["port"]}/tcp</td><td>{p["service"]}</td></tr>'
                       for p in recon["open_ports"])
    tech_b  = "".join(f'<span class="tbadge">{_esc(t)}</span>' for t in recon["technologies"])
    param_b = "".join(f'<span class="tbadge">{_esc(p)}</span>' for p in crawl["parameters"][:60])

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>QuickScan – {_esc(target['host'])}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#0d0d14;color:#dde;font-family:'IBM Plex Sans',sans-serif;font-size:14px;line-height:1.6}}
.mono{{font-family:'JetBrains Mono',monospace}}
.sm{{font-size:12px}} .dim{{color:#555}}
header{{background:linear-gradient(135deg,#0a0a12,#130d24);padding:40px;border-bottom:1px solid #1a1a28}}
h1{{font-size:28px;font-weight:700;letter-spacing:-0.5px;color:#fff}}
h1 em{{color:#a855f7;font-style:normal}}
.meta{{color:#666;font-family:'JetBrains Mono',monospace;font-size:12px;margin-top:12px}}
.bar{{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:#1a1a28;border-bottom:1px solid #1a1a28}}
.cell{{background:#111119;padding:18px;text-align:center}}
.cell .n{{font-size:26px;font-weight:700;font-family:'JetBrains Mono',monospace;display:block}}
.cell .l{{font-size:10px;letter-spacing:1px;text-transform:uppercase;color:#555;margin-top:4px}}
.n.cr{{color:#ff2d55}} .n.hi{{color:#ff6b35}} .n.me{{color:#ffd60a}} .n.lo{{color:#30d158}}
.wrap{{max-width:1300px;margin:0 auto;padding:0 36px 60px}}
section{{margin-top:40px}}
h2{{font-size:16px;font-weight:600;border-left:3px solid #a855f7;padding-left:14px;margin-bottom:16px;letter-spacing:.3px}}
h3{{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#555;margin:16px 0 8px}}
.card{{background:#111119;border:1px solid #1a1a28;border-radius:6px;padding:18px 20px;margin-bottom:14px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
thead tr{{background:#0e0e18;border-bottom:1px solid #1a1a28}}
th{{padding:9px 12px;text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:1px;color:#555;font-weight:600}}
tbody tr{{border-bottom:1px solid #161622}}
tbody tr:hover{{background:#131320}}
td{{padding:9px 12px;vertical-align:top}}
.badge{{display:inline-block;padding:2px 7px;border-radius:3px;font-size:10px;font-weight:700;font-family:'JetBrains Mono',monospace;color:#000}}
.tbadge{{display:inline-block;background:#171727;border:1px solid #1a1a28;border-radius:4px;padding:3px 9px;font-size:12px;margin:2px}}
ul{{list-style:none;padding:0}} ul li{{padding:4px 0;border-bottom:1px solid #141420;word-break:break-all}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}
footer{{text-align:center;color:#333;font-size:12px;padding:28px;border-top:1px solid #1a1a28;margin-top:40px}}
</style>
</head>
<body>
<header>
  <h1>⚡ QuickScan — <em>{_esc(target['host'])}</em></h1>
  <div class="meta">Scanned: {meta['start_time']}  |  Duration: {meta.get('duration','?')}</div>
</header>
<div class="bar">
  <div class="cell"><span class="n cr">{counts['critical']}</span><div class="l">Critical</div></div>
  <div class="cell"><span class="n hi">{counts['high']}</span><div class="l">High</div></div>
  <div class="cell"><span class="n me">{counts['medium']}</span><div class="l">Medium</div></div>
  <div class="cell"><span class="n lo">{counts['low']}</span><div class="l">Low</div></div>
  <div class="cell"><span class="n" style="color:#a855f7">{total}</span><div class="l">Total</div></div>
</div>
<div class="wrap">

  <section>
    <h2>Target</h2>
    <div class="card">
      <div style="display:grid;grid-template-columns:140px 1fr;gap:8px;font-size:13px">
        <span style="color:#555">Host</span><span class="mono">{_esc(target['host'])}</span>
        <span style="color:#555">URL</span><span class="mono">{_esc(target['base_url'])}</span>
        <span style="color:#555">IP</span><span class="mono">{_esc(str(target.get('ip','N/A')))}</span>
        <span style="color:#555">Scheme</span><span class="mono">{_esc(target['scheme'])}</span>
      </div>
    </div>
  </section>

  <section>
    <h2>Technologies</h2>
    <div class="card">{tech_b or '<span style="color:#555">None detected</span>'}</div>
  </section>

  <section>
    <h2>Findings ({total})</h2>
    <div class="card" style="padding:0;overflow:hidden">
      <table>
        <thead><tr><th>Sev</th><th>Title</th><th>URL</th><th>Description</th><th>CWE</th><th>Tool</th></tr></thead>
        <tbody>{rows or '<tr><td colspan="6" style="text-align:center;color:#555;padding:24px">No findings</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <div class="grid">
    <section>
      <h2>Recon</h2>
      <h3>Subdomains ({len(recon['subdomains'])})</h3>
      <div class="card"><ul>{sub_li or '<li style="color:#555">None</li>'}</ul></div>
      <h3>Open Ports ({len(recon['open_ports'])})</h3>
      <div class="card" style="padding:0;overflow:hidden">
        <table>
          <thead><tr><th>Port</th><th>Service</th></tr></thead>
          <tbody>{port_tr or '<tr><td colspan="2" style="color:#555;text-align:center;padding:14px">None</td></tr>'}</tbody>
        </table>
      </div>
    </section>
    <section>
      <h2>Crawl</h2>
      <h3>URLs ({len(crawl['urls'])})</h3>
      <div class="card" style="max-height:260px;overflow-y:auto"><ul>{urls_li}</ul></div>
      <h3>Parameters ({len(crawl['parameters'])})</h3>
      <div class="card">{param_b or '<span style="color:#555">None</span>'}</div>
    </section>
  </div>

</div>
<footer>Generated by <strong>QuickScan</strong> — For authorized use only.</footer>
</body>
</html>"""
    with open(path, "w") as f:
        f.write(html)

def _esc(t):
    return str(t).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        prog="quickscan",
        description="QuickScan – Simple fast web recon & vulnerability scanner",
        epilog="Examples:\n  python quickscan.py -t example.com\n  python quickscan.py -t 192.168.1.1 --html",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-t", "--target",  required=True, help="Domain, URL, or IP")
    parser.add_argument("--html",          action="store_true", help="Generate HTML report")
    parser.add_argument("--out",           default="./reports", help="Output directory (default: ./reports)")
    parser.add_argument("--skip-vuln",     action="store_true", help="Skip vulnerability scan")
    parser.add_argument("--skip-crawl",    action="store_true", help="Skip crawling")
    parser.add_argument("--threads",       type=int, default=15, help="Threads (default: 15)")
    args = parser.parse_args()

    global THREADS
    THREADS = args.threads

    print(BANNER)

    # Validate
    target = parse_target(args.target)
    if not target:
        err("Invalid target.")
        sys.exit(1)

    ok(f"Target  : {target['host']}")
    ok(f"Base URL: {target['base_url']}")
    if target["ip"]:
        ok(f"IP      : {target['ip']}")

    start = datetime.now()
    ts    = start.strftime("%Y%m%d_%H%M%S")
    safe  = target["host"].replace(".", "_")
    os.makedirs(args.out, exist_ok=True)

    # Run phases
    recon = run_recon(target)
    crawl = run_crawl(target) if not args.skip_crawl else {}
    vulns = run_vuln(target)  if not args.skip_vuln  else {}

    end      = datetime.now()
    duration = str(end - start).split(".")[0]

    results = {
        "meta":  {"target": target, "start_time": start.isoformat(),
                  "end_time": end.isoformat(), "duration": duration},
        "recon": recon,
        "crawl": crawl,
        "vulns": vulns,
    }

    # Save JSON
    json_path = os.path.join(args.out, f"quickscan_{safe}_{ts}.json")
    save_json(results, json_path)

    # Save HTML
    html_path = None
    if args.html:
        html_path = os.path.join(args.out, f"quickscan_{safe}_{ts}.html")
        save_html(results, html_path)

    # Summary
    section("Done")
    total_v = sum(len(v) for v in vulns.values() if isinstance(v, list))
    print(f"\n  URLs          : {len(crawl.get('urls', []))}")
    print(f"  JS Files      : {len(crawl.get('js_files', []))}")
    print(f"  Subdomains    : {len(recon.get('subdomains', []))}")
    print(f"  Open Ports    : {len(recon.get('open_ports', []))}")
    print(f"  Vulnerabilities: {total_v}")
    print(f"  Duration      : {duration}")
    print(f"\n{G}[+]{W} JSON  → {json_path}")
    if html_path:
        print(f"{G}[+]{W} HTML  → {html_path}")
    print()

if __name__ == "__main__":
    main()
