# quiet-recon

A **low-impact, read-only reconnaissance** scanner for Vulnerability Disclosure Programs (VDP) and bug bounty. It is meant to be used **only** against domains you are explicitly authorized to test (for example, the *in-scope* domains of NASA's VDP).

> ⚠️ **Authorized use only.** Scanning systems without permission may be illegal (in the US, under laws such as the CFAA). This tool only reconnoiters; it does not exploit. Use it within the scope of a program that authorizes you, follow its policy, and stop as soon as you confirm a finding.

## What it does

It runs a polite, phased reconnaissance (with scheduled pauses, to avoid degrading the service), read-only:

1. **DNS** — A, AAAA, MX, NS, TXT, CNAME, SOA records and reverse PTR.
2. **WHOIS** — domain registration data.
3. **Ports + version** — `nmap` in polite mode (`-T2`, rate limit and delay between probes) with safe (non-intrusive) scripts.
4. **TLS** — certificate and validity for detected HTTPS ports.
5. **Web** — HTTP headers, technology fingerprint (`whatweb`) and public files (`robots.txt`, `sitemap.xml`, `/.well-known/security.txt`), following redirects.
6. **Surface mapping (passive)** — forms, input/query parameters, login endpoints and public WordPress REST routes (read-only; skips the `wp/v2/users` and `xmlrpc.php` endpoints the NASA brief marks out of scope).
7. **Summary** — open ports plus a manual testing checklist (IDOR, injection, XSS, access control) that you perform by hand.

It shows the completion percentage and saves everything to a timestamped `.txt` file.

### What it does NOT do (on purpose)

- No exploitation, no brute force, no intrusive scripts, no DoS.
- No directory brute forcing (e.g. `gobuster`/`ffuf`): it is noisy against production. If you need it, do it as a manual, deliberate, moderate step, not automated.

## Requirements

Ubuntu with Python 3.8+ and these tools:

```bash
sudo apt update && sudo apt install -y nmap whatweb dnsutils whois curl openssl
```

`nmap` is required; the rest are optional (missing phases are skipped).

## Usage

```bash
python3 recon_vdp.py
# or specifying the domain and the pause between phases:
python3 recon_vdp.py --domain sub.in-scope-domain --pause 15
# a slightly wider scan:
python3 recon_vdp.py --domain in-scope-domain --top-ports 1000 --pause 20
```

| Option | Description | Default |
| --- | --- | --- |
| `--domain` | Domain or host to scan | prompted |
| `--pause` | Seconds to pause between phases | 10 |
| `--top-ports` | Number of most common ports to check | 200 |

Before scanning, the script asks you to **confirm you are authorized** to test that domain.

## Important: a scan is not a report

An open port or a software version, on their own, are **not** a reportable vulnerability. Most VDPs (NASA's included) reject scan results without demonstrated exploitability. The correct flow is:

1. Scan and detect something suspicious.
2. Confirm it is **exploitable** with a **minimal** proof of concept.
3. **Stop** there (do not exfiltrate data, do not get a shell, do not pivot).
4. Document it and report through the official channel.

## Reference

- NASA Vulnerability Disclosure Policy: <https://www.nasa.gov/vulnerability-disclosure-policy/>
- Reporting channel (NASA): <https://bugcrowd.com/engagements/nasa-vdp>

## License

MIT. See [LICENSE](LICENSE).
