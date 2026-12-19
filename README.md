<div align="center">

# Phishing Hunter

**Real-time look-alike domain discovery, live infrastructure reconnaissance, and graded phishing risk scoring.**

[![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Async](https://img.shields.io/badge/Engine-AsyncIO%20%2B%20HTTPX-009688?style=flat-square)](#architecture)
[![Zero API Keys](https://img.shields.io/badge/API%20Keys-None%20Required-2EA44F?style=flat-square)](#key-features)
[![Defensive OSINT](https://img.shields.io/badge/Focus-Defensive%20Brand%20Recon-D73A49?style=flat-square)](#ethical-use--disclaimer)

*Identify typosquats, homoglyph attacks, newly registered lure domains, and live credential-harvesting infrastructure targeting any brand — using live public telemetry with zero external feed downloads or API keys.*

</div>

---

## Overview

**Phishing Hunter** automates the full defensive reconnaissance pipeline against brand impersonation. Given any website, URL, or brand name (e.g., `paypal.com`, `https://login.sbi.co.in`, or `amazon`), it generates high-probability look-alike permutations, correlates them with live Certificate Transparency logs, filters dead candidates in milliseconds via two-stage async DNS, enriches live hosts with RDAP/WHOIS age, Cloudflare malware-blocking DNS checks, and streaming HTML/favicon inspection, then ranks every finding on a transparent **0–100 risk scale**.

Unlike static blocklist tools, Phishing Hunter performs **100% live lookups** without downloading third-party datasets, keeping execution clean, transparent, and self-contained.

---

## Key Features

- **Smart Look-Alike Permutation Engine** — Generates typos, omissions, repetitions, transpositions, hyphenations, adjacent-key keyboard slips, vowel swaps, visual homoglyphs (`1`/`l`/`i`, `0`/`o`, `rn`/`m`, `vv`/`w`), IDN punycode (`xn--`), 30 TLDs, fake-TLD combos (`brand-com.xyz`), and 14 phishing lure patterns (`login`, `verify`, `secure`, `account`, etc.).
- **Multi-Part Suffix & URL Normalization** — Automatically resolves inputs like `https://netbanking.example.co.in/auth` to their registrable eTLD+1 domain (`example.co.in`) instead of misidentifying subdomains as brands.
- **Certificate Transparency Intelligence** — Queries `crt.sh` for TLS certificates referencing the brand, extracts newest certificate age, and applies visual-skeleton + Levenshtein filtering to drop unrelated substring noise.
- **Two-Stage Async DNS Resolution** — Queries `A` records first (up to 200 concurrent lookups) to eliminate `NXDOMAIN` targets in a single packet before resolving `AAAA`, `MX`, `NS`, `www.` fallbacks, and parent nameservers.
- **Direct Authoritative RDAP + WHOIS Fallback** — Hits registry RDAP servers directly (Verisign, PIR, CentralNic, Google Registry, etc.) with `rdap.org` and `python-whois` fallback, deduplicated in memory per registered domain.
- **Cloudflare `1.1.1.2` Threat Verification** — Cross-checks every candidate against Cloudflare's malware/phishing-blocking resolver (`1.1.1.2`) for high-confidence malicious verdicts.
- **Streaming HTML & Credential-Prompt Inspection** — Streams up to 256 KB per site, follows `<meta http-equiv="refresh">` redirects, strips `<script>`/`<style>` noise, detects both password inputs and Step-1 email/phone/OTP prompts, spots cross-domain `<form action>` exfiltration, and compares validated favicon MD5 hashes against the real target.
- **Anti-Spoofing Brand Ownership Filtering** — Separates legitimate brand-owned infrastructure (`BRAND-OWNED`) using non-spoofable signals (private brand nameservers and corporate brand-protection registrars) while guarding against shared cloud DNS (`Cloudflare`, `AWS`, etc.) and spoofed `MX` tricks.
- **Automatic Reporting & Persistence** — Prints live scan progress with a custom terminal banner, auto-saves timestamped CSV reports into `reports/`, and persists historical scans to SQLite (`hunter.db`).

---

## Architecture

```mermaid
flowchart LR
    A["Target Input<br/>(URL / Domain / Brand)"] --> B["Normalize eTLD+1<br/>& Extract Brand"]
    B --> C["generator.py<br/>Typo & Lure Permutations"]
    B --> D["ctlogs.py<br/>crt.sh Cert Logs + Filter"]
    C --> E["resolver.py<br/>2-Stage Async DNS"]
    D --> E
    E -->|NXDOMAIN| X["Drop"]
    E -->|Live Host| F["enrich.py + intel.py<br/>RDAP/WHOIS • CF 1.1.1.2 • HTTP/Favicon"]
    F --> G["scorer.py<br/>0-100 Risk Score & Verdict"]
    G --> H["db.py<br/>SQLite (hunter.db)"]
    G --> I["reports/<br/>Timestamped CSV / JSON"]
```

### Project Structure

| Module | Responsibility |
|---|---|
| `hunter.py` | CLI entry point, input normalization, async pipeline orchestration, report export |
| `banner.py` | ANSI gradient cybersecurity terminal banner with Windows VT & pure-ASCII fallback |
| `generator.py` | Typo, homoglyph, IDN punycode, multi-TLD, and phishing lure permutation engine |
| `ctlogs.py` | `crt.sh` Certificate Transparency query, cert age parsing, and relevance filter |
| `resolver.py` | Two-stage async DNS (`A` → `AAAA`/`MX`/`NS`) with `www.` and parent-NS fallback |
| `intel.py` | Multi-part domain splitting, cached authoritative RDAP lookups, Cloudflare `1.1.1.2` check |
| `enrich.py` | RDAP/WHOIS fallback coordination, streaming HTML/form/meta-refresh & favicon analyzer |
| `scorer.py` | Anti-spoofing brand-ownership detector and graded 0–100 risk classifier |
| `db.py` | SQLite persistence (`hunter.db`, table `findings_v5`) |
| `requirements.txt` | Python package dependencies (`httpx`, `dnspython`, `python-whois`, `rapidfuzz`) |

---

## Quick Start

### 1. Prerequisites
- **Python 3** with `pip`
- Internet access for live DNS, CT logs, RDAP/WHOIS, and HTTP checks

### 2. Installation
```bash
git clone https://github.com/arghyadipadhikary/phishing-hunter.git
cd phishing-hunter
pip install -r requirements.txt
```

### 3. Run
**Interactive mode** (displays banner, prompts for target, auto-saves CSV to `reports/`):
```bash
python hunter.py
```

**Direct CLI usage:**
```bash
# Scan a domain and auto-save full report to reports/
python hunter.py sbi.co.in

# Skip crt.sh Certificate Transparency lookup for a faster permutation-only scan
python hunter.py amazon.com --no-ct

# Save only findings scoring >= 45 as JSON to a custom path
python hunter.py paypal.com --min-score 45 --out suspects.json

# Include brand-owned domains (MarkMonitor, corporate DNS, official redirects)
python hunter.py paypal.com --show-owned
```

### CLI Options

| Flag | Description |
|---|---|
| `target` | Optional target URL, domain, or bare brand name (e.g., `netflix`, `sbi.co.in`) |
| `--out PATH` | Custom output file path (`.csv` or `.json`). Default: `reports/<domain>_<timestamp>.csv` |
| `--no-ct` | Skip Certificate Transparency log search (`crt.sh`) |
| `--min-score N` | Minimum score filter for saved report & summary (terminal summary highlights `>= 20`) |
| `--show-owned` | Include `BRAND-OWNED` infrastructure in the summary and exported report |

---

## Risk Scoring & Verdicts

Every live domain is evaluated across multiple independent signal groups rather than binary flags:

| Signal Category | Max Weight | Indicators Evaluated |
|---|---|---|
| **Name & Structure** | `0 – 40` | Exact-brand TLD, brand+keyword combo, Levenshtein & visual-skeleton similarity, punycode (`xn--`), risky TLDs, lure words, subdomain lures |
| **Domain & Cert Age** | `-8 – +38` | Logarithmic decay on RDAP/WHOIS domain age (`+26` max; `-8` for `5+ years` established) + newest TLS certificate age (`+12` max) |
| **Page Content (Active)** | `0 – 46` | Password input (`+15`) or Step-1 login prompt (`+9`), brand in title/body (`+8`/`+5`), copied favicon (`+12`), cross-domain `<form action>` (`+9`), combined credential-harvest boost (`+10`) |
| **Threat Override** | `>= 92` | Cloudflare `1.1.1.2` DNS malware/phishing block (`0.0.0.0`) |

### Verdict Levels

| Verdict | Score Range | Meaning & Recommended Action |
|---|---|---|
| `PHISHING-LIKELY` | `70 – 100` | High-confidence active clone, credential harvester, or Cloudflare-blocked malicious host. Investigate safely and report for takedown. |
| `SUSPICIOUS` | `45 – 69` | Multiple strong risk indicators (e.g., recent registration + lure naming or login prompt). Manually triage via sandboxed tools. |
| `WATCH` | `22 – 44` | Young domain, newly parked look-alike (`<45d`), new redirect (`<90d`), lure TLD/keywords, or active mail-only (`MX`) setup. Monitor for activation. |
| `LOW` | `0 – 21` | Established unrelated domain or loose look-alike lacking malicious indicators. |
| `PARKED` | `5 – 16` | Registered typo or look-alike sitting on a parking/for-sale landing page. |
| `BRAND-OWNED` | `0` | Verified corporate asset (private brand DNS, corporate registrar, or established official redirect). Excluded from reports by default. |

---

## Independent Verification

Every row in the exported CSV includes raw telemetry columns (`a`, `aaaa`, `mx`, `ns`, `age_days`, `cert_age`, `registrar`, `http_status`, `final_url`, `cf_blocked`, `reasons`) so analysts can independently audit any finding:

- **DNS records:** `Resolve-DnsName <domain> -Type A` / `NS` (PowerShell) or `dig <domain>` (Linux/macOS)
- **Cloudflare threat block:** `nslookup <domain> 1.1.1.2` (`0.0.0.0` confirms block)
- **Domain age & registrar:** [ICANN Lookup](https://lookup.icann.org/) or `https://rdap.org/domain/<domain>`
- **Certificate history:** `https://crt.sh/?q=<domain>`
- **Safe page triage:** Check flagged domains via [urlscan.io](https://urlscan.io/) or [VirusTotal](https://www.virustotal.com/) rather than opening `PHISHING-LIKELY` URLs directly in a personal browser.

---

## Scope & Known Limitations

- **Domain-centric discovery:** Targets look-alike domains and CT entries containing/resembling the brand. Phishing pages hosted on unrelated third-party paths (e.g., compromised blogs or cloud form services without the brand in the hostname) are outside domain-permutation scope.
- **Static HTTP analysis:** Inspects raw streaming HTML without executing client-side JavaScript; heavy single-page apps or anti-bot interstitials (`bot-challenge`) are marked `unverified` rather than falsely scored as active credential pages.

---

## Ethical Use & Disclaimer

This tool is intended **solely for authorized defensive security monitoring, threat intelligence, and brand protection**. It queries only publicly accessible DNS, Certificate Transparency, RDAP/WHOIS, and HTTP endpoints. Users are responsible for complying with applicable laws, rate limits, and organizational policies when scanning or investigating third-party domains.

---

<div align="center">

Developed by **[Arghyadip Adhikary](https://github.com/arghyadipadhikary)** © 2026

</div>
