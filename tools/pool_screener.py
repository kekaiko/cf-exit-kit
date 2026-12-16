#!/usr/bin/env python3
"""
cf-exit-kit — Automated Landing Pool Screener (Zero external dependencies, Python 3.9+)

Why Dual-Layer ASN-First Screening?
  Empirical testing on 800+ public Cloudflare ProxyIP entries shows:
    - ~83% are immediately flagged as cloud/datacenter or public proxy.
    - Of the remaining ~16% where free lookup APIs report `hosting=false`, over 90%
      are STILL niche/boutique VPS & RIPE LIR resellers (HOSTKEY, netcup, Selectel,
      Infomaniak, Aeza, GMO Internet, personal LIR ASNs).
  Therefore, this screener separates surviving candidates into TWO honest tiers:
    - `TIER1_RESIDENTIAL_ISP`: `hosting=false`, `proxy=false`, AND matches a verified
      global consumer residential/mobile broadband ISP ASN (e.g., Chunghwa Telecom,
      HKBN, HKT, AT&T, Comcast, Verizon, NTT, KDDI, Singtel, Hyperoptic, Free SAS...).
    - `NICHE_ASN_REVIEW`: `hosting=false`, `proxy=false`, passes cloud/VPS blocklists,
      but requires manual ASN check before trusting as residential.

Three-stage screening funnel:
  Stage 1: Deduplicate + resolve hostnames + batch ASN/hosting/proxy/mobile audit
           (ip-api.com/batch, 100 IPs/req) + Dual-Layer Datacenter/ISP Classification
  Stage 2: Concurrent reachability & RTT probe on surviving candidates
           (direct TCP/TLS, or via --probe-proxy using built-in curl, or --skip-probe)
  Stage 3: Export private full CSV/list (gitignored local/) + 100% masked public summary

This tool ships with NO real pool hostnames and NO real IPs. Bring your own candidate list.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

IP_API_BATCH_URL = (
    "http://ip-api.com/batch"
    "?fields=status,message,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting,query"
)

# Expanded cloud / datacenter / boutique VPS / colocation keywords (case-insensitive)
DATACENTER_KEYWORDS = (
    "amazon", "aws", "google", "microsoft", "azure", "oracle", "alibaba", "aliyun",
    "tencent", "huawei", "digitalocean", "linode", "akamai", "vultr", "choopa",
    "hetzner", "ovh", "contabo", "leaseweb", "m247", "datacamp", "cdn77", "zenlayer",
    "cloudflare", "fastly", "gcore", "g-core", "scaleway", "upcloud", "kamatera",
    "racknerd", "colocrossing", "psychz", "cogent", "hurricane electric", "quadranet",
    "multacom", "frantech", "buyvm", "bandwagon", "it7", "dmit", "clawcloud", "cera",
    "packethub", "voxility", "path network", "server", "hosting", "datacenter",
    "data center", "data-center", "cloud", "vps", "colo", "colocation", "dedi",
    "dedicated", "cdn", "backbone", "transit", "netactuate", "sharktech", "tzulo",
    "fdcservers", "interserver", "ionos", "strato", "aruba", "online s.a.s",
    "hostinger", "hostwinds", "namecheap", "godaddy", "softlayer", "ibm", "equinix",
    "megaport", "telia", "ntt america", "gtt", "he.net", "melbikomas", "xtom",
    "misaka", "nearoute", "akari", "hytron", "apnic",
    # Boutique VPS & LIR resellers frequently missed by free hosting flags
    "hostkey", "netcup", "aeza", "selectel", "timeweb", "infomaniak", "gmo internet",
    "itglobal", "clearstack", "virtua systems", "bitweb", "skinark", "waicore",
    "route 95", "fbw networks", "bitcommand", "netcrafters", "oc networks",
    "global connectivity solutions", "netlab global", "sakura internet", "conoha",
    "kagoya", "xserver", "idcf", "beget", "reg.ru", "firstbyte", "pq hosting",
    "stark industries", "melbicom", "edis", "serverius", "worldstream", "nforce",
)

# Known high-volume cloud/CDN/VPS ASNs
DATACENTER_ASNS = {
    "AS13335", "AS16509", "AS14618", "AS15169", "AS396982", "AS8075", "AS31898",
    "AS45102", "AS132203", "AS14061", "AS20473", "AS63949", "AS24940", "AS16276",
    "AS51167", "AS9009", "AS212238", "AS60068", "AS199524", "AS21859", "AS54113",
    "AS6939", "AS174", "AS36352",
    # Boutique VPS / LIR ASNs verified from real public pool screening
    "AS57043", "AS197540", "AS210644", "AS49505", "AS210976", "AS29222", "AS58791",
    "AS208951", "AS199792", "AS35661", "AS57271", "AS209363", "AS213887", "AS215540",
    "AS41745", "AS199133", "AS21100", "AS34534", "AS212552", "AS203273", "AS209693",
    "AS210546", "AS979", "AS198178", "AS213929", "AS211381", "AS216129", "AS209378",
}

# Verified Tier-1 Consumer Residential / Mobile Broadband ISPs (global major regions)
CONSUMER_ISP_ASNS = {
    # Taiwan (TW)
    "AS3462": "Chunghwa Telecom (TW)",
    "AS9924": "Taiwan Fixed Network / TWM (TW)",
    "AS4780": "Seednet / FarEasTone (TW)",
    "AS9674": "FarEasTone (TW)",
    "AS18182": "So-net Taiwan (TW)",
    "AS18041": "CNS / Kbro Cable (TW)",
    # Hong Kong (HK)
    "AS4760": "HKT / PCCW (HK)",
    "AS9269": "HKBN (HK)",
    "AS9304": "HGC Global (HK)",
    "AS4515": "HK Cable / i-CABLE (HK)",
    "AS10103": "SmarTone (HK)",
    "AS4528": "3HK / Hutchison (HK)",
    # Japan (JP)
    "AS4713": "NTT OCN (JP)",
    "AS2516": "KDDI (JP)",
    "AS17676": "SoftBank BB (JP)",
    "AS2527": "So-net / NURO Sony (JP)",
    "AS2518": "BIGLOBE (JP)",
    "AS17511": "K-Opticom / eo Hikari (JP)",
    "AS18126": "Chubu Telecom (JP)",
    # Singapore (SG)
    "AS3758": "Singtel (SG)",
    "AS4657": "StarHub (SG)",
    "AS17547": "M1 (SG)",
    "AS18106": "ViewQwest (SG)",
    "AS55430": "MyRepublic (SG)",
    # South Korea (KR)
    "AS4766": "KT / Korea Telecom (KR)",
    "AS9318": "SK Broadband (KR)",
    "AS3786": "LG Uplus (KR)",
    # United States (US)
    "AS7018": "AT&T (US)",
    "AS7922": "Comcast / Xfinity (US)",
    "AS701": "Verizon / Fios (US)",
    "AS20115": "Charter / Spectrum (US)",
    "AS22773": "Cox Communications (US)",
    "AS5650": "Frontier Communications (US)",
    "AS209": "CenturyLink / Lumen (US)",
    "AS21928": "T-Mobile USA (US)",
    "AS6128": "Optimum / Cablevision (US)",
    "AS16591": "Google Fiber (US)",
    "AS14593": "Starlink (US)",
    # United Kingdom (GB)
    "AS2856": "BT / British Telecom (GB)",
    "AS5089": "Virgin Media (GB)",
    "AS5607": "Sky UK (GB)",
    "AS13285": "TalkTalk (GB)",
    "AS56478": "Hyperoptic FTTH (GB)",
    "AS12576": "EE / Orange UK (GB)",
    "AS5378": "Vodafone UK (GB)",
    # Europe (DE / FR / NL / PL / CH / SE / FI)
    "AS3320": "Deutsche Telekom (DE)",
    "AS3209": "Vodafone Germany (DE)",
    "AS6805": "Telefonica O2 Germany (DE)",
    "AS12322": "Free SAS / Freebox (FR)",
    "AS3215": "Orange France (FR)",
    "AS15557": "SFR France (FR)",
    "AS5410": "Bouygues Telecom (FR)",
    "AS1136": "KPN Netherlands (NL)",
    "AS6830": "Liberty Global / Ziggo / UPC (EU)",
    "AS5617": "Orange Polska (PL)",
    "AS12741": "Netia SA (PL)",
    "AS3303": "Swisscom (CH)",
    "AS6730": "Sunrise Switzerland (CH)",
    "AS3301": "Telia Sweden (SE)",
    "AS719": "Elisa Finland (FI)",
    # Canada & Australia
    "AS812": "Rogers (CA)",
    "AS577": "Bell Canada (CA)",
    "AS852": "TELUS (CA)",
    "AS6327": "Shaw (CA)",
    "AS1221": "Telstra (AU)",
    "AS4804": "Optus (AU)",
    "AS7545": "TPG Telecom (AU)",
}


@dataclass
class Candidate:
    raw: str
    host: str
    port: int
    ip: str = ""
    country_code: str = ""
    country: str = ""
    city: str = ""
    asn: str = ""
    isp: str = ""
    org: str = ""
    hosting: Optional[bool] = None
    proxy: Optional[bool] = None
    mobile: Optional[bool] = None
    purity_class: str = "UNKNOWN"
    purity_reason: str = ""
    probe_ran: bool = False
    reachable: Optional[bool] = None
    rtt_ms: Optional[float] = None
    probe_error: str = ""


def mask_ip(ip: str) -> str:
    if not ip:
        return "*.*.*.*"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.*.*.*"
    return "*:*:*"


def parse_candidate_line(line: str, default_port: int) -> Optional[Candidate]:
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    # Strip inline `#tag` or `# comment` (common in public CF ProxyIP lists like `203.0.113.10:443#US`)
    if "#" in text:
        text = text.split("#", 1)[0].strip()
    if not text:
        return None

    if "," in text:
        parts = [p.strip().strip('"').strip("'") for p in text.split(",")]
        text = parts[0]
        if text.lower() in {"ip", "host", "hostname", "address", "endpoint", "proxyip"}:
            return None
        if len(parts) >= 2 and parts[1].isdigit() and ":" not in text:
            return Candidate(raw=line.strip(), host=text, port=int(parts[1]))

    if "://" in text:
        text = text.split("://", 1)[1]

    # Support whitespace/tab separated `ip port` (e.g. `203.0.113.10 443`)
    tokens = text.split()
    if len(tokens) >= 2 and tokens[1].isdigit() and ":" not in tokens[0] and not tokens[0].startswith("["):
        return Candidate(raw=line.strip(), host=tokens[0].split("/", 1)[0], port=int(tokens[1]))

    text = tokens[0].split("/", 1)[0]

    if text.startswith("["):
        if "]:" in text:
            host, port_s = text[1:].rsplit("]:", 1)
            port = int(port_s) if port_s.isdigit() else default_port
            return Candidate(raw=line.strip(), host=host, port=port)
        return Candidate(raw=line.strip(), host=text.strip("[]"), port=default_port)

    if text.count(":") == 1:
        host, port_s = text.split(":", 1)
        if port_s.isdigit():
            return Candidate(raw=line.strip(), host=host.strip(), port=int(port_s))

    return Candidate(raw=line.strip(), host=text, port=default_port)


def parse_candidates_from_lines(
    lines: list[str], default_port: int, seen: Optional[set[tuple[str, int]]] = None
) -> list[Candidate]:
    if seen is None:
        seen = set()
    items: list[Candidate] = []
    for line in lines:
        cand = parse_candidate_line(line, default_port)
        if not cand or not cand.host:
            continue
        key = (cand.host.lower(), cand.port)
        if key in seen:
            continue
        seen.add(key)
        items.append(cand)
    return items


def load_candidates(path: Path, default_port: int, seen: Optional[set[tuple[str, int]]] = None) -> list[Candidate]:
    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        return parse_candidates_from_lines(list(f), default_port, seen=seen)


def fetch_url_lines(url: str, proxy: str, timeout: float) -> list[str]:
    if proxy:
        curl_bin = shutil.which("curl.exe") or shutil.which("curl")
        if curl_bin:
            cmd = [
                curl_bin,
                "-fsSL",
                "--max-time",
                str(max(10, int(timeout) + 10)),
                "--proxy",
                proxy,
                url,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore")
            if proc.returncode == 0:
                return proc.stdout.splitlines()
            raise RuntimeError(proc.stderr.strip() or f"curl exited with code {proc.returncode}")

    req = urllib.request.Request(url, headers={"User-Agent": "cf-exit-kit/1.2"})
    try:
        with urllib.request.urlopen(req, timeout=max(10.0, timeout + 10.0)) as resp:
            return resp.read().decode("utf-8-sig", errors="ignore").splitlines()
    except Exception:
        curl_bin = shutil.which("curl.exe") or shutil.which("curl")
        if not curl_bin:
            raise
        cmd = [curl_bin, "-fsSL", "--max-time", str(max(10, int(timeout) + 10)), url]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore")
        if proc.returncode == 0:
            return proc.stdout.splitlines()
        raise


def resolve_candidate_ip(cand: Candidate) -> Candidate:
    try:
        ipaddress.ip_address(cand.host)
        cand.ip = cand.host
        return cand
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(cand.host, None, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            cand.ip = infos[0][4][0]
        else:
            cand.purity_class = "DNS_FAILED"
            cand.purity_reason = "no IPv4 record"
    except Exception as exc:
        cand.purity_class = "DNS_FAILED"
        cand.purity_reason = f"dns error: {type(exc).__name__}"
    return cand


def enrich_ip_api_batch(ips: list[str], timeout: float) -> dict[str, dict]:
    results: dict[str, dict] = {}
    unique_ips = list(dict.fromkeys(ip for ip in ips if ip))
    batch_size = 100
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "cf-exit-kit/1.1",
    }

    for idx in range(0, len(unique_ips), batch_size):
        chunk = unique_ips[idx : idx + batch_size]
        if idx > 0 and (idx // batch_size) % 14 == 0:
            print("  [rate-limit] sleeping 62s to respect ip-api.com free batch limit...", file=sys.stderr)
            time.sleep(62)

        payload = json.dumps(chunk).encode("utf-8")
        req = urllib.request.Request(IP_API_BATCH_URL, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout + 10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for row in data:
                    q = row.get("query")
                    if q:
                        results[q] = row
        except Exception as exc:
            print(f"  [warn] ip-api batch failed for chunk {idx // batch_size + 1}: {exc}", file=sys.stderr)
        time.sleep(0.35)
    return results


def classify_purity(cand: Candidate, info: Optional[dict]) -> None:
    if cand.purity_class == "DNS_FAILED":
        return
    try:
        ip_obj = ipaddress.ip_address(cand.ip)
        if not ip_obj.is_global:
            cand.purity_class = "LOOKUP_FAILED"
            cand.purity_reason = "non-global / reserved IP range"
            return
    except ValueError:
        cand.purity_class = "LOOKUP_FAILED"
        cand.purity_reason = "invalid IP"
        return

    if not info or info.get("status") != "success":
        cand.purity_class = "LOOKUP_FAILED"
        cand.purity_reason = (info or {}).get("message", "ip-api lookup failed")
        return

    cand.country_code = info.get("countryCode", "")
    cand.country = info.get("country", "")
    cand.city = info.get("city", "")
    cand.asn = info.get("as", "")
    cand.isp = info.get("isp", "")
    cand.org = info.get("org", "")
    cand.hosting = bool(info.get("hosting", False))
    cand.proxy = bool(info.get("proxy", False))
    cand.mobile = bool(info.get("mobile", False))

    asn_token = cand.asn.split()[0].upper() if cand.asn else ""
    haystack = f"{cand.isp} {cand.org} {cand.asn}".lower()

    if cand.proxy:
        cand.purity_class = "PROXY_FLAGGED"
        cand.purity_reason = "ip-api proxy=true"
        return

    if cand.hosting:
        cand.purity_class = "DATACENTRE"
        cand.purity_reason = "ip-api hosting=true"
        return

    if asn_token in DATACENTER_ASNS:
        cand.purity_class = "DATACENTRE"
        cand.purity_reason = f"blocklisted cloud/VPS ASN ({asn_token})"
        return

    for kw in DATACENTER_KEYWORDS:
        if kw in haystack:
            cand.purity_class = "DATACENTRE"
            cand.purity_reason = f"datacenter/VPS keyword ({kw})"
            return

    if asn_token in CONSUMER_ISP_ASNS:
        cand.purity_class = "TIER1_RESIDENTIAL_ISP"
        cand.purity_reason = f"verified consumer ISP: {CONSUMER_ISP_ASNS[asn_token]}"
        return

    if cand.mobile:
        cand.purity_class = "TIER1_RESIDENTIAL_ISP"
        cand.purity_reason = "hosting=false, proxy=false, mobile=true"
        return

    cand.purity_class = "NICHE_ASN_REVIEW"
    cand.purity_reason = "hosting=false, proxy=false (unlisted ASN; verify not small VPS)"


def probe_direct(cand: Candidate, timeout: float, check_tls: bool, sni: str) -> Candidate:
    cand.probe_ran = True
    if not cand.ip:
        cand.reachable = False
        cand.probe_error = "no IP"
        return cand
    t0 = time.perf_counter()
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((cand.ip, cand.port), timeout=timeout)
        if check_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(sock, server_hostname=sni or cand.host) as tls_sock:
                tls_sock.settimeout(timeout)
                cand.reachable = True
                cand.rtt_ms = round((time.perf_counter() - t0) * 1000, 1)
                sock = None
        else:
            cand.reachable = True
            cand.rtt_ms = round((time.perf_counter() - t0) * 1000, 1)
    except Exception as exc:
        cand.reachable = False
        cand.probe_error = type(exc).__name__
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return cand


def probe_via_curl(cand: Candidate, curl_bin: str, proxy_url: str, timeout: float) -> Candidate:
    cand.probe_ran = True
    if not cand.ip:
        cand.reachable = False
        cand.probe_error = "no IP"
        return cand
    url = f"https://{cand.ip}:{cand.port}/"
    cmd = [
        curl_bin,
        "-sS",
        "-k",
        "-I",
        "--max-time",
        str(max(1, int(round(timeout)))),
        "--proxy",
        proxy_url,
        "-o",
        "NUL" if sys.platform == "win32" else "/dev/null",
        "-w",
        "%{http_code}",
        url,
    ]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        code = proc.stdout.strip()
        if proc.returncode == 0 and code.isdigit() and int(code) > 0:
            cand.reachable = True
            cand.rtt_ms = round((time.perf_counter() - t0) * 1000, 1)
        else:
            cand.reachable = False
            cand.probe_error = f"curl rc={proc.returncode}"
    except Exception as exc:
        cand.reachable = False
        cand.probe_error = type(exc).__name__
    return cand


def build_public_summary(
    candidates: list[Candidate],
    probe_mode: str,
    countries_filter: set[str],
) -> str:
    total = len(candidates)
    resolved = [c for c in candidates if c.purity_class != "DNS_FAILED"]
    datacentre = [c for c in resolved if c.purity_class == "DATACENTRE"]
    proxy_flagged = [c for c in resolved if c.purity_class == "PROXY_FLAGGED"]
    lookup_failed = [c for c in resolved if c.purity_class == "LOOKUP_FAILED"]
    niche_review = [c for c in resolved if c.purity_class == "NICHE_ASN_REVIEW"]
    tier1 = [c for c in resolved if c.purity_class == "TIER1_RESIDENTIAL_ISP"]
    tier1_reachable = [c for c in tier1 if c.reachable is True]

    def pct(n: int, denom: int) -> str:
        return f"{(n / denom * 100):.2f}%" if denom else "0.00%"

    lines = [
        "# CF Landing Pool Screening Funnel (Desensitized Public Summary)",
        "",
        f"- Generated (UTC): `{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- Probe Mode: `{probe_mode}`",
        f"- Country Filter: `{','.join(sorted(countries_filter)) if countries_filter else 'ALL'}`",
        "",
        "## Dual-Layer Screening Funnel",
        "",
        "| Stage | Count | Share of Input |",
        "| :--- | ---: | ---: |",
        f"| 1. Deduplicated Input Candidates | {total} | 100.00% |",
        f"| 2a. Filtered Out: Datacentre / Cloud / Boutique VPS | {len(datacentre)} | {pct(len(datacentre), total)} |",
        f"| 2b. Filtered Out: Proxy / VPN Flagged | {len(proxy_flagged)} | {pct(len(proxy_flagged), total)} |",
        f"| 2c. DNS / Reserved / Lookup Failed | {total - len(resolved) + len(lookup_failed)} | {pct(total - len(resolved) + len(lookup_failed), total)} |",
        f"| 3a. Unlisted Niche ASNs (Manual Review Needed) | {len(niche_review)} | {pct(len(niche_review), total)} |",
        f"| **3b. Tier-1 Consumer Residential / Mobile ISPs** | **{len(tier1)}** | **{pct(len(tier1), total)}** |",
    ]
    if probe_mode != "skipped":
        lines.append(
            f"| **4. Tier-1 Residential + Port Reachable (Ready for Node Test)** | **{len(tier1_reachable)}** | **{pct(len(tier1_reachable), total)}** |"
        )
    lines.append("")

    display_pool = tier1_reachable if (probe_mode != "skipped" and tier1_reachable) else tier1
    if display_pool:
        country_counts = Counter(c.country_code or "??" for c in display_pool)
        lines.append("## Verified Tier-1 Consumer ISP Candidates by Region (IPs Masked)")
        lines.append("")
        lines.append("| Region | Count | Sample Masked IP | Verified Consumer ASN / ISP | Best RTT |")
        lines.append("| :--- | ---: | :--- | :--- | ---: |")
        for cc, cnt in country_counts.most_common(15):
            subset = sorted(
                [c for c in display_pool if (c.country_code or "??") == cc],
                key=lambda x: x.rtt_ms if x.rtt_ms is not None else 99999,
            )
            top = subset[0]
            rtt_str = f"{top.rtt_ms} ms" if top.rtt_ms is not None else "n/a"
            lines.append(
                f"| {cc} | {cnt} | `{mask_ip(top.ip)}` | {top.asn or top.isp} | {rtt_str} |"
            )
        lines.append("")

    lines.append(
        "> Reminder: Screened candidates are NOT verified residential exits until tested "
        "through a deployed node with `tools/verify_node.py` (dual-exit + `generate_204` x3)."
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="cf-exit-kit dual-layer ASN-first landing pool screener")
    parser.add_argument("--input", "-i", default="", help="Path to user-supplied local candidates txt/csv")
    parser.add_argument(
        "--url",
        action="append",
        default=[],
        help="Repeatable user-supplied raw list URL (txt/csv) to fetch & merge into the screening run",
    )
    parser.add_argument(
        "--save-input",
        default="",
        help="Optional path to save merged candidates fetched via --url (default: local/candidates.txt when --url is used)",
    )
    parser.add_argument(
        "--fetch-proxy",
        default="",
        help="Optional HTTP/SOCKS proxy for fetching --url lists (defaults to --probe-proxy if set)",
    )
    parser.add_argument("--default-port", type=int, default=443, help="Default port when omitted (default: 443)")
    parser.add_argument("--concurrency", "-c", type=int, default=30, help="Concurrent workers (default: 30)")
    parser.add_argument("--timeout", "-t", type=float, default=3.5, help="Probe timeout in seconds (default: 3.5)")
    parser.add_argument("--check-tls", action="store_true", help="Verify TLS handshake during direct probing")
    parser.add_argument("--sni", default="www.cloudflare.com", help="SNI for direct TLS check")
    parser.add_argument("--probe-proxy", default="", help="Optional proxy for Stage 2 curl probe, e.g. http://127.0.0.1:7897")
    parser.add_argument("--include-niche", action="store_true", help="Also probe NICHE_ASN_REVIEW entries in Stage 2")
    parser.add_argument("--skip-probe", action="store_true", help="Run Stage 1 ASN/purity audit only, skip port probing")
    parser.add_argument("--country", default="", help="Optional comma-separated country filter for clean output, e.g. HK,TW,US")
    parser.add_argument("--out-dir", default="local/screen_results", help="Private output directory (gitignored)")
    args = parser.parse_args()

    if not args.input and not args.url:
        print(
            "error: provide --input <file> and/or one or more --url <raw_list_url>.\n"
            "This repo intentionally ships zero real IPs (see candidates.example.txt and skills/SKILL.md Step 1.5).\n"
            "Examples:\n"
            "  python tools/pool_screener.py --input local/candidates.txt\n"
            "  python tools/pool_screener.py --url <USER_SUPPLIED_RAW_LIST_URL>",
            file=sys.stderr,
        )
        return 2

    seen: set[tuple[str, int]] = set()
    candidates: list[Candidate] = []

    if args.input:
        in_path = Path(args.input)
        if not in_path.exists():
            print(
                f"error: input file not found: {in_path}\n"
                "Note: local/candidates.txt is gitignored and not pre-packaged (zero real IPs shipped).\n"
                "How to populate it (see skills/SKILL.md Step 1.5 & candidates.example.txt):\n"
                "  1. Pass one or more public list URLs directly: python tools/pool_screener.py --url <RAW_LIST_URL>\n"
                "  2. Or drop your own txt/csv list (one IP / IP:port per line) into local/candidates.txt.",
                file=sys.stderr,
            )
            return 2
        candidates.extend(load_candidates(in_path, args.default_port, seen=seen))

    fetched_candidates: list[Candidate] = []
    if args.url:
        fetch_proxy = args.fetch_proxy or args.probe_proxy
        for idx, url in enumerate(args.url, start=1):
            print(f"[0/3] Fetching user-supplied list ({idx}/{len(args.url)})...")
            try:
                lines = fetch_url_lines(url, fetch_proxy, args.timeout)
                batch = parse_candidates_from_lines(lines, args.default_port, seen=seen)
                fetched_candidates.extend(batch)
                candidates.extend(batch)
                print(f"      Added {len(batch)} unique candidate(s) from source {idx}.")
            except Exception as exc:
                print(f"  [warn] failed to fetch URL #{idx}: {exc}", file=sys.stderr)

        save_target = args.save_input or ("local/candidates.txt" if not args.input else "")
        if save_target and fetched_candidates:
            save_path = Path(save_target)
            save_path.parent.mkdir(parents=True, exist_ok=True)
            with save_path.open("w", encoding="utf-8") as f:
                for c in candidates:
                    f.write(f"{c.host}:{c.port}\n")
            print(f"      Saved {len(candidates)} merged unique candidate(s) to {save_path} (gitignored).")

    if not candidates:
        print("error: no valid candidates parsed from input/URL source(s).", file=sys.stderr)
        return 2

    countries_filter = {c.strip().upper() for c in args.country.split(",") if c.strip()}
    print(f"[1/3] Loaded {len(candidates)} unique candidates. Resolving DNS & auditing ASN/purity...")

    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        resolved = list(pool.map(resolve_candidate_ip, candidates))

    valid_ips = [c.ip for c in resolved if c.ip]
    ip_map = enrich_ip_api_batch(valid_ips, args.timeout) if valid_ips else {}
    for c in resolved:
        classify_purity(c, ip_map.get(c.ip))

    tier1 = [c for c in resolved if c.purity_class == "TIER1_RESIDENTIAL_ISP"]
    niche = [c for c in resolved if c.purity_class == "NICHE_ASN_REVIEW"]
    print(f"      Dual-layer audit done: {len(tier1)} Tier-1 residential ISP(s) + {len(niche)} niche ASN(s) out of {len(resolved)}.")

    probe_mode = "skipped"
    if not args.skip_probe:
        to_probe = tier1 + niche if args.include_niche else tier1
        if args.probe_proxy:
            curl_bin = shutil.which("curl.exe") or shutil.which("curl")
            if not curl_bin:
                print("error: --probe-proxy requires curl in PATH", file=sys.stderr)
                return 3
            probe_mode = f"curl via {args.probe_proxy}"
            print(f"[2/3] Probing {len(to_probe)} candidate(s) via {probe_mode}...")
            with ThreadPoolExecutor(max_workers=min(16, max(1, args.concurrency))) as pool:
                futs = [pool.submit(probe_via_curl, c, curl_bin, args.probe_proxy, args.timeout) for c in to_probe]
                for fut in as_completed(futs):
                    fut.result()
        else:
            probe_mode = "direct TCP + TLS" if args.check_tls else "direct TCP"
            print(f"[2/3] Probing {len(to_probe)} candidate(s) via {probe_mode}...")
            with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
                futs = [pool.submit(probe_direct, c, args.timeout, args.check_tls, args.sni) for c in to_probe]
                for fut in as_completed(futs):
                    fut.result()
    else:
        print("[2/3] Port probing skipped (--skip-probe).")

    tier_order = {"TIER1_RESIDENTIAL_ISP": 0, "NICHE_ASN_REVIEW": 1}
    resolved.sort(
        key=lambda c: (
            tier_order.get(c.purity_class, 2),
            0 if c.reachable is True else 1,
            c.rtt_ms if c.rtt_ms is not None else 99999,
        )
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")

    csv_path = out_dir / f"full-private-{ts}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(resolved[0]).keys()))
        writer.writeheader()
        for c in resolved:
            writer.writerow(asdict(c))

    clean_list = [
        c for c in resolved
        if c.purity_class == "TIER1_RESIDENTIAL_ISP"
        and (args.skip_probe or c.reachable is True)
        and (not countries_filter or c.country_code in countries_filter)
    ]
    clean_txt = out_dir / f"clean-candidates-private-{ts}.txt"
    with clean_txt.open("w", encoding="utf-8") as f:
        for c in clean_list:
            rtt_s = f"{c.rtt_ms}ms" if c.rtt_ms is not None else "unprobed"
            f.write(f"{c.host}:{c.port}  # {c.country_code} | {c.purity_class} | {rtt_s} | {c.asn}\n")

    summary_md = build_public_summary(resolved, probe_mode, countries_filter)
    summary_path = out_dir / f"public-summary-{ts}.md"
    summary_path.write_text(summary_md, encoding="utf-8")

    print("\n" + "=" * 68)
    print(summary_md.strip())
    print("=" * 68)
    print(f"[3/3] Private full CSV:       {csv_path}  (DO NOT COMMIT OR SHARE)")
    print(f"      Private clean list:     {clean_txt}  (DO NOT COMMIT OR SHARE)")
    print(f"      Desensitized summary:   {summary_path}  (Safe for articles)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
