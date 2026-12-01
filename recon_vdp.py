#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
recon_vdp.py - Low-impact reconnaissance scanner for VDP / bug bounty.

Intended to be used ONLY against domains you are explicitly authorized to
test (for example, the in-scope domains of NASA's VDP that you choose).

Phases (all read-only, no exploitation):
  1. DNS: A, AAAA, MX, NS, TXT, CNAME, SOA records and reverse PTR.
  2. WHOIS: domain registration data.
  3. Ports + version: polite nmap scan with safe (non-intrusive) scripts.
  4. TLS: certificate and validity for detected HTTPS ports.
  5. Web: HTTP headers, technology fingerprint and public files
     (robots.txt, sitemap.xml, /.well-known/security.txt) - follows redirects.
  6. Surface mapping (passive): forms, input/query parameters, login
     endpoints and public WordPress REST routes - READ-ONLY, and it skips
     the endpoints the NASA brief marks out of scope (wp/v2/users, xmlrpc.php).
  7. Summary: list of open ports, plus a MANUAL testing checklist.

Between each phase there is a configurable PAUSE and the completion
percentage is shown. Everything is saved to a timestamped .txt file.

What it does NOT do, on purpose:
  - No exploitation, no brute force, no intrusive scripts, no DoS.
  - It maps the attack surface but does NOT auto-test for IDOR, injection,
    XSS or broken access control. Those must be confirmed MANUALLY with a
    minimal PoC (this program rejects automated-scanner output), and running
    an automated attacker against production is exactly what gets you in
    trouble. The generated .txt includes a manual checklist for those classes.

Requirements (Ubuntu):
  sudo apt update && sudo apt install -y nmap whatweb dnsutils whois curl openssl

Usage:
  python3 recon_vdp.py
  python3 recon_vdp.py --domain sub.example.gov --pause 15
  python3 recon_vdp.py --domain example.gov --top-ports 1000 --pause 20
"""

import argparse
import datetime
import json
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

# ---------- Default configuration (overridable via arguments) ----------
TOP_PORTS = 200          # number of most common ports to check
TIMING = "-T2"           # polite nmap profile (T0 slow ... T5 aggressive)
MAX_RATE = "50"          # max packets per second (low impact)
SCAN_DELAY = "50ms"      # minimum delay between probes
WEB_PORTS = {"80", "443", "8080", "8443", "8000", "8888"}
HTTPS_PORTS = {"443", "8443"}
UA = "quiet-recon/1.1 (authorized VDP testing)"


def banner():
    print("=" * 66)
    print(" recon_vdp.py  -  low-impact reconnaissance (read-only)")
    print("=" * 66)


def check_tool(name, required=True):
    """Verify that a tool is installed."""
    if shutil.which(name):
        return True
    msg = f"[!] '{name}' not found."
    if required:
        print(msg + f" It is required. Install it: sudo apt install -y {name}")
        sys.exit(1)
    print(msg + f" Skipping the phase that uses it (install: sudo apt install -y {name}).")
    return False


def confirm_authorization(domain):
    """Ask for explicit authorization confirmation before scanning."""
    print()
    print(f"You are about to scan: {domain}")
    print("Confirm that THIS domain is within the authorized scope and that")
    print("you have permission to test it. If not, stop here.")
    resp = input("Do you have authorization to scan this domain? (y/n): ").strip().lower()
    if resp not in ("y", "yes", "s", "si"):
        print("[x] Cancelled. Nothing was scanned.")
        sys.exit(0)


def run(command, f, timeout=None):
    """Run a command, stream its output live and save it to the .txt file."""
    f.write("\n$ " + " ".join(command) + "\n")
    f.flush()
    try:
        proc = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
    except FileNotFoundError:
        line = f"[!] Could not run: {command[0]}\n"
        print("    " + line, end="")
        f.write(line)
        return ""
    output = []
    try:
        for line in proc.stdout:
            print("    " + line, end="")
            f.write(line)
            f.flush()
            output.append(line)
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        note = f"[!] '{command[0]}' exceeded the time limit and was stopped.\n"
        print("    " + note, end="")
        f.write(note)
    return "".join(output)


def progress(done, total):
    pct = int((done / total) * 100)
    bar = "#" * (pct // 5) + "-" * (20 - pct // 5)
    print()
    print(f"[{bar}] {pct}%  ({done}/{total} phases)")
    print()


def pause(seconds):
    if seconds <= 0:
        return
    print(f"[..] Pausing {seconds}s to avoid overloading the target...")
    time.sleep(seconds)


def parse_open_ports(nmap_output):
    """Return a list of (port, service) open tuples from nmap output."""
    open_ports = []
    for line in nmap_output.splitlines():
        line = line.strip()
        if "/tcp" in line and " open " in f" {line} ":
            parts = line.split()
            port = parts[0].split("/")[0]
            service = parts[2] if len(parts) > 2 else "?"
            open_ports.append((port, service))
    return open_ports


# ---------------- Passive surface mapping helpers ----------------

class FormParser(HTMLParser):
    """Collects <form> elements, their inputs and whether they look like logins."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {
                "action": a.get("action", ""),
                "method": (a.get("method", "get") or "get").lower(),
                "inputs": [],
                "password": False,
            }
        elif tag in ("input", "select", "textarea") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["inputs"].append(name)
            if (a.get("type", "") or "").lower() == "password":
                self._cur["password"] = True

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def http_get(url, timeout=15):
    """Read-only GET that follows redirects and tolerates HTTP error codes."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.getcode(), r.geturl(), r.read(2000000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(200000).decode("utf-8", "replace")
        except Exception:
            pass
        return e.code, url, body


def map_surface(domain, f):
    """Passive surface mapping: forms, parameters, login endpoints, WP REST."""
    base = f"https://{domain}"
    try:
        code, final, body = http_get(base)
    except Exception as e:
        f.write(f"[!] {base}: {e}\n")
        return
    f.write(f"\n-- {base} (status {code}, final: {final}) --\n")

    # Forms
    fp = FormParser()
    try:
        fp.feed(body)
    except Exception:
        pass
    f.write(f"Forms found: {len(fp.forms)}\n")
    for i, form in enumerate(fp.forms, 1):
        tag = " [LOGIN]" if form["password"] else ""
        f.write(f"  Form {i}{tag}: method={form['method']} action={form['action'] or '(same page)'}\n")
        if form["inputs"]:
            f.write(f"    inputs: {', '.join(form['inputs'][:25])}\n")

    # Parameterized links (injection / IDOR surface)
    host = urllib.parse.urlparse(final).netloc
    params, plinks = set(), set()
    for m in re.findall(r'href=["\']([^"\']+)', body):
        u = urllib.parse.urljoin(final, m)
        pu = urllib.parse.urlparse(u)
        if pu.netloc == host and pu.query:
            plinks.add(pu.path + "?" + pu.query)
            for k, _ in urllib.parse.parse_qsl(pu.query):
                params.add(k)
    if params:
        f.write(f"Query parameters seen (injection/IDOR surface): {', '.join(sorted(params)[:40])}\n")
    if plinks:
        f.write("Parameterized URLs (first 15):\n")
        for p in sorted(plinks)[:15]:
            f.write(f"  {p}\n")

    # Login endpoints (read-only reachability check, no credentials)
    for lp in ("/wp-login.php", "/user/login", "/login", "/admin"):
        try:
            code2, _, _ = http_get(urllib.parse.urljoin(base, lp))
            if code2 and code2 < 500:
                f.write(f"Login/admin endpoint {lp}: reachable (status {code2})\n")
        except Exception:
            pass

    # WordPress REST routes - excluding the endpoints the brief forbids
    if "wp-content" in body.lower() or "wordpress" in body.lower():
        try:
            _, _, wj = http_get(urllib.parse.urljoin(base, "/wp-json/"))
            try:
                routes = list(json.loads(wj).get("routes", {}).keys())
            except Exception:
                # Large REST index can exceed the read cap and break JSON parsing;
                # fall back to extracting route-like paths from the raw text.
                routes = sorted(set(re.findall(r'"(/[a-z0-9][a-z0-9_.\-]*/[a-z0-9][a-z0-9_.\-/]*)"', wj)))
            routes = [r for r in routes if "wp/v2/users" not in r]
            f.write(f"WordPress REST routes ({len(routes)} found, /wp/v2/users excluded by policy):\n")
            for r in routes[:60]:
                f.write(f"  {r}\n")
            f.write("NOTE: /wp-json/wp/v2/users and xmlrpc.php are OUT OF SCOPE per the NASA brief - do not probe them.\n")
        except Exception as e:
            f.write(f"[!] wp-json: {e}\n")


def write_manual_checklist(f):
    """Manual testing checklist written into the .txt (not automated)."""
    f.write("\n" + "=" * 52 + "\n[*] Manual testing checklist (YOU drive this - not automated)\n" + "=" * 52 + "\n")
    f.write(
        "This tool maps the surface only. The vulnerability classes below must be\n"
        "tested MANUALLY, by you, with judgment. Automated attack output is NOT a\n"
        "valid report for this program (\"Reports from automated tools or scans\n"
        "without demonstration of exploitability\" are out of scope). For each one,\n"
        "confirm with a MINIMAL proof of concept, then STOP - do not exfiltrate,\n"
        "pivot, or establish persistence.\n\n"
        "- Broken access control / IDOR: take an object reference (id, uuid,\n"
        "  filename) from the parameterized URLs above; as a low-privilege or\n"
        "  anonymous user, try a neighbouring value and see if you can read or\n"
        "  change data you should not. One clear example is enough - then stop.\n\n"
        "- Injection (SQLi, command, template): for each input/parameter, watch how\n"
        "  the app reflects or errors on a single benign test value. A confirmed\n"
        "  injection needs a NON-destructive PoC (e.g. a boolean or time\n"
        "  difference), never dumping or altering data.\n\n"
        "- XSS: test reflected/stored contexts with a harmless marker and confirm\n"
        "  execution in YOUR OWN browser session only - never target other users.\n\n"
        "- Auth / session logic: look for flaws you can prove without brute force.\n"
        "  Brute force and rate-limit testing are OUT OF SCOPE for this program.\n\n"
        "Practise all of these in your own lab first (your own WordPress, DVWA,\n"
        "OWASP Juice Shop). Report via Bugcrowd only after you meet the US\n"
        "Government Compliance requirement in the engagement.\n"
    )


def main():
    parser = argparse.ArgumentParser(description="Low-impact reconnaissance for VDP.")
    parser.add_argument("--domain", help="Domain or host to scan (otherwise prompted).")
    parser.add_argument("--pause", type=int, default=10, help="Seconds to pause between phases (default 10).")
    parser.add_argument("--top-ports", type=int, default=TOP_PORTS, help=f"Number of most common ports to check (default {TOP_PORTS}).")
    args = parser.parse_args()

    banner()

    check_tool("nmap", required=True)
    has_dig = check_tool("dig", required=False)
    has_whois = check_tool("whois", required=False)
    has_whatweb = check_tool("whatweb", required=False)
    has_curl = check_tool("curl", required=False)
    has_openssl = check_tool("openssl", required=False)

    domain = args.domain or input("\nDomain/host to scan: ").strip()
    if not domain:
        print("[x] No domain provided. Exiting.")
        sys.exit(1)

    confirm_authorization(domain)

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_name = f"recon_{domain.replace('/', '_')}_{stamp}.txt"

    phases = ["DNS", "WHOIS", "Ports+version", "TLS", "Web", "Surface mapping", "Summary"]
    total = len(phases)
    done = 0

    with open(out_name, "w", encoding="utf-8") as f:
        f.write(f"Reconnaissance of {domain}\n")
        f.write(f"Date: {datetime.datetime.now().isoformat()}\n")
        f.write("Profile: low impact (read-only, no exploitation)\n")

        # --- Phase 1: DNS ---
        print("\n[1] DNS")
        f.write("\n" + "=" * 52 + "\n[1] DNS\n" + "=" * 52 + "\n")
        if has_dig:
            for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
                run(["dig", "+noall", "+answer", domain, rtype], f, timeout=30)
            run(["dig", "+noall", "+answer", "-x", domain], f, timeout=30)
        else:
            run(["getent", "hosts", domain], f, timeout=30)
        done += 1
        progress(done, total)
        pause(args.pause)

        # --- Phase 2: WHOIS ---
        print("[2] WHOIS")
        f.write("\n" + "=" * 52 + "\n[2] WHOIS\n" + "=" * 52 + "\n")
        if has_whois:
            run(["whois", domain], f, timeout=60)
        else:
            f.write("whois not installed; phase skipped.\n")
        done += 1
        progress(done, total)
        pause(args.pause)

        # --- Phase 3: ports + version (polite, safe scripts) ---
        print("[3] Ports and versions (polite mode, safe scripts)")
        f.write("\n" + "=" * 52 + "\n[3] Ports + version\n" + "=" * 52 + "\n")
        nmap_cmd = [
            "nmap", "-sV", TIMING,
            "--script", "default and safe",
            "--top-ports", str(args.top_ports),
            "--max-rate", MAX_RATE,
            "--scan-delay", SCAN_DELAY,
            "--stats-every", "15s",
            domain,
        ]
        nmap_output = run(nmap_cmd, f)
        open_ports = parse_open_ports(nmap_output)
        web_ports = [p for p, _ in open_ports if p in WEB_PORTS]
        done += 1
        progress(done, total)

        # --- Phase 4: TLS / certificate ---
        print("[4] TLS / certificate")
        f.write("\n" + "=" * 52 + "\n[4] TLS\n" + "=" * 52 + "\n")
        https_open = [p for p in web_ports if p in HTTPS_PORTS]
        if https_open and has_openssl:
            pause(args.pause)
            for p in https_open:
                f.write(f"\n-- Certificate at {domain}:{p} --\n")
                run(
                    ["bash", "-c",
                     f"echo | openssl s_client -connect {domain}:{p} -servername {domain} 2>/dev/null "
                     f"| openssl x509 -noout -issuer -subject -dates -ext subjectAltName"],
                    f, timeout=30,
                )
        else:
            f.write("No open HTTPS ports or openssl missing; phase skipped.\n")
        done += 1
        progress(done, total)

        # --- Phase 5: web fingerprint and public files (follows redirects) ---
        print("[5] Web fingerprint and public files")
        f.write("\n" + "=" * 52 + "\n[5] Web\n" + "=" * 52 + "\n")
        if web_ports:
            pause(args.pause)
            for p in web_ports:
                scheme = "https" if p in HTTPS_PORTS else "http"
                b = f"{scheme}://{domain}:{p}"
                f.write(f"\n-- {b} --\n")
                if has_curl:
                    run(["curl", "-skIL", "--max-time", "15", b], f, timeout=25)
                    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
                        run(["curl", "-skL", "--max-time", "15", b + path], f, timeout=25)
                if has_whatweb:
                    run(["whatweb", "--no-errors", b], f, timeout=40)
        else:
            f.write("No open web ports detected; phase skipped.\n")
        done += 1
        progress(done, total)

        # --- Phase 6: passive surface mapping ---
        print("[6] Surface mapping (passive)")
        f.write("\n" + "=" * 52 + "\n[6] Web surface mapping (passive)\n" + "=" * 52 + "\n")
        if web_ports:
            pause(args.pause)
            map_surface(domain, f)
        else:
            f.write("No open web ports detected; phase skipped.\n")
        done += 1
        progress(done, total)

        # --- Phase 7: summary + manual checklist ---
        print("[7] Summary")
        f.write("\n" + "=" * 52 + "\n[7] Open ports summary\n" + "=" * 52 + "\n")
        if open_ports:
            for port, service in open_ports:
                line = f"  {port}/tcp  {service}\n"
                print("    " + line, end="")
                f.write(line)
        else:
            line = "No open ports detected in the scanned range.\n"
            print("    " + line, end="")
            f.write(line)
        write_manual_checklist(f)
        done += 1
        progress(done, total)

        f.write("\nEnd of reconnaissance.\n")

    print("=" * 66)
    print(f"[OK] Results saved to: {out_name}")
    print("Remember: an open port, a version or a mapped form is NOT a valid report.")
    print("Confirm exploitability with a minimal PoC (manually), then stop and report.")
    print("=" * 66)


if __name__ == "__main__":
    main()
