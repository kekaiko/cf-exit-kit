#!/usr/bin/env python3
"""
cf-exit-kit — Cross-Platform Dual-Exit Node Verifier (Windows / macOS / Linux)

Why Dual-Exit Verification matters:
  Many naive scripts only query ipinfo.io (often non-CF) and miss the borrowed exit,
  OR trust free ipinfo fields that don't expose `hosting`/`proxy` flags.
  This verifier tests BOTH paths through your local SOCKS5 proxy:
    1. Connectivity: https://www.gstatic.com/generate_204 x3 + latency (ms)
    2. CF-Fronted Exit: https://speed.cloudflare.com/meta (fallback: cloudflare.com/cdn-cgi/trace)
       -> Shows the real exit IP that Cloudflare-fronted targets see (your PROXYIP landing exit!)
    3. Non-CF Direct Exit: http://ip-api.com/json
       -> Shows the real exit IP that non-CF targets see (usually Cloudflare datacenter direct exit)
    4. Purity Audit: queries ip-api.com for real `hosting`, `proxy`, `mobile`, `isp`, `org`, `as`
    5. Masked output by default (`203.*.*.*`) so you can screenshot terminal results safely!

Usage:
  python tools/verify_node.py --socks 127.0.0.1:10808
  python tools/verify_node.py --socks 127.0.0.1:10808 --label "Hong Kong"
  python tools/verify_node.py --socks 127.0.0.1:10808 --client sing-box --config local/client.json
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import urllib.request
from typing import Optional

from pool_screener import DATACENTER_ASNS, DATACENTER_KEYWORDS, mask_ip


def find_curl() -> str:
    for candidate in ("curl.exe", "curl"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError("curl was not found in PATH")


def curl_get(
    curl_bin: str,
    url: str,
    socks_proxy: str,
    timeout: int = 15,
    headers: Optional[dict[str, str]] = None,
    head_status_only: bool = False,
) -> tuple[int, str, float]:
    cmd = [
        curl_bin,
        "-sS",
        "--max-time",
        str(timeout),
        "--proxy",
        f"socks5h://{socks_proxy}",
        "-A",
        "curl/8.7.1",
    ]
    for k, v in (headers or {}).items():
        cmd.extend(["-H", f"{k}: {v}"])
    if head_status_only:
        cmd.extend(["-o", "NUL" if sys.platform == "win32" else "/dev/null", "-w", "%{http_code}"])
    cmd.append(url)

    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    if proc.returncode != 0:
        return 0, proc.stderr.strip(), elapsed_ms
    if head_status_only:
        code = int(proc.stdout.strip()) if proc.stdout.strip().isdigit() else 0
        return code, "", elapsed_ms
    return 200, proc.stdout.strip(), elapsed_ms


def lookup_purity(ip: str, timeout: int = 10) -> dict:
    url = (
        f"http://ip-api.com/json/{ip}"
        "?fields=status,message,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting,query"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "cf-exit-kit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def classify_exit(purity: dict, conn_ok: bool) -> tuple[str, str]:
    if not conn_ok:
        return "UNVERIFIED", "generate_204 did not pass 3/3"
    if not purity or purity.get("status") != "success":
        return "UNVERIFIED", "ip-api purity lookup failed"

    if purity.get("proxy"):
        return "PROXY_FLAGGED", "ip-api proxy=true"
    if purity.get("hosting"):
        return "DATACENTRE", "ip-api hosting=true"

    asn_str = purity.get("as", "")
    asn_token = asn_str.split()[0].upper() if asn_str else ""
    haystack = f"{purity.get('isp', '')} {purity.get('org', '')} {asn_str}".lower()
    if asn_token in DATACENTER_ASNS:
        return "DATACENTRE", f"blocklisted ASN ({asn_token})"
    for kw in DATACENTER_KEYWORDS:
        if kw in haystack:
            return "DATACENTRE", f"datacenter keyword ({kw})"

    if purity.get("mobile"):
        return "MOBILE_RESIDENTIAL (verified)", "204 x3 pass, hosting=false, proxy=false, mobile=true"
    return "RESIDENTIAL (verified)", "204 x3 pass, hosting=false, proxy=false, consumer ISP"


def get_cf_fronted_exit(curl_bin: str, socks_proxy: str, timeout: int) -> tuple[str, dict]:
    # Primary: speed.cloudflare.com/meta (JSON, 100% Cloudflare-fronted)
    code, body, _ = curl_get(
        curl_bin,
        "https://speed.cloudflare.com/meta",
        socks_proxy,
        timeout=timeout,
        headers={"Referer": "https://speed.cloudflare.com/"},
    )
    if code == 200 and body.startswith("{"):
        data = json.loads(body)
        if data.get("clientIp"):
            return data["clientIp"], data

    # Fallback: www.cloudflare.com/cdn-cgi/trace
    code, body, _ = curl_get(
        curl_bin,
        "https://www.cloudflare.com/cdn-cgi/trace",
        socks_proxy,
        timeout=timeout,
    )
    if code == 200 and "ip=" in body:
        kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        return kv.get("ip", ""), kv
    return "", {}


def get_non_cf_exit(curl_bin: str, socks_proxy: str, timeout: int) -> tuple[str, dict]:
    code, body, _ = curl_get(
        curl_bin,
        "http://ip-api.com/json?fields=status,countryCode,city,isp,org,as,hosting,proxy,mobile,query",
        socks_proxy,
        timeout=timeout,
    )
    if code == 200 and body.startswith("{"):
        data = json.loads(body)
        if data.get("status") == "success":
            return data.get("query", ""), data
    return "", {}


def main() -> int:
    parser = argparse.ArgumentParser(description="cf-exit-kit dual-exit node verifier")
    parser.add_argument("--socks", default="127.0.0.1:10808", help="Local SOCKS5 proxy host:port (default: 127.0.0.1:10808)")
    parser.add_argument("--label", default="Node", help="Human label for display (e.g. 'Hong Kong')")
    parser.add_argument("--timeout", type=int, default=15, help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--client", choices=("xray", "sing-box"), help="Optional local proxy binary to launch")
    parser.add_argument("--config", help="Optional local client config JSON (requires --client)")
    parser.add_argument("--unmask", action="store_true", help="Show full IPs locally (DO NOT screenshot with --unmask!)")
    args = parser.parse_args()

    try:
        curl_bin = find_curl()
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    proc: Optional[subprocess.Popen] = None
    if args.config:
        if not args.client:
            print("error: --config requires --client (xray or sing-box)", file=sys.stderr)
            return 2
        client_bin = shutil.which(args.client)
        if not client_bin:
            print(f"error: '{args.client}' not found in PATH", file=sys.stderr)
            return 3
        client_cmd = [client_bin, "run", "-config" if args.client == "xray" else "-c", args.config]
        proc = subprocess.Popen(client_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2.0)

    try:
        print(f"=== cf-exit-kit Dual-Exit Verification [{args.label}] ===")
        print(f"Local SOCKS5: {args.socks} | Display Mode: {'RAW (PRIVATE!)' if args.unmask else 'MASKED (SCREENSHOT SAFE)'}\n")

        # 1. Connectivity generate_204 x3
        print("[1/3] Connectivity check (generate_204 x3)...")
        passed = 0
        rtts: list[float] = []
        for i in range(1, 4):
            code, err, rtt = curl_get(
                curl_bin,
                "https://www.gstatic.com/generate_204",
                args.socks,
                timeout=args.timeout,
                head_status_only=True,
            )
            ok = code == 204
            if ok:
                passed += 1
                rtts.append(rtt)
            print(f"  Attempt {i}/3: HTTP {code} ({rtt} ms){'  [OK]' if ok else f'  [FAIL] {err}'}")

        conn_ok = passed == 3
        avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else None
        print(f"  Connectivity Verdict: {passed}/3 {'PASS' if conn_ok else 'FAIL'}" + (f" (avg {avg_rtt} ms)" if avg_rtt else ""))

        if not conn_ok:
            print("\nFinal Verdict: UNVERIFIED (connectivity check failed)")
            return 4

        # 2. CF-Fronted Exit (PROXYIP path)
        print("\n[2/3] Checking Cloudflare-fronted exit (borrowed PROXYIP path)...")
        cf_ip, _ = get_cf_fronted_exit(curl_bin, args.socks, args.timeout)
        cf_purity = lookup_purity(cf_ip, args.timeout) if cf_ip else {}
        cf_verdict, cf_reason = classify_exit(cf_purity, conn_ok)
        shown_cf_ip = cf_ip if args.unmask else mask_ip(cf_ip)
        print(f"  Exit IP:        {shown_cf_ip or 'unknown'}")
        print(f"  Region / City:  {cf_purity.get('countryCode', '?')} / {cf_purity.get('city', '?')}")
        print(f"  ASN / ISP:      {cf_purity.get('as', '?')} | {cf_purity.get('isp', '?')}")
        print(f"  Flags:          hosting={cf_purity.get('hosting')} | proxy={cf_purity.get('proxy')} | mobile={cf_purity.get('mobile')}")
        print(f"  Classification: {cf_verdict} ({cf_reason})")

        # 3. Non-CF Direct Exit
        print("\n[3/3] Checking Non-Cloudflare exit (direct Worker outbound path)...")
        direct_ip, direct_purity = get_non_cf_exit(curl_bin, args.socks, args.timeout)
        shown_direct_ip = direct_ip if args.unmask else mask_ip(direct_ip)
        print(f"  Exit IP:        {shown_direct_ip or 'unknown'}")
        print(f"  Region / City:  {direct_purity.get('countryCode', '?')} / {direct_purity.get('city', '?')}")
        print(f"  ASN / ISP:      {direct_purity.get('as', '?')} | {direct_purity.get('isp', '?')}")
        print(f"  Flags:          hosting={direct_purity.get('hosting')} | proxy={direct_purity.get('proxy')}")

        print("\n=== Summary ===")
        same_exit = bool(cf_ip and direct_ip and cf_ip == direct_ip)
        print(f"CF-Fronted Path:     {cf_verdict}")
        print(f"Path Split Observed: {'NO (same IP on both paths)' if same_exit else 'YES (CF targets use borrowed exit; non-CF targets use direct CF outbound)'}")
        print(f"Suggested Label:     {args.label} + {'Residential' if 'RESIDENTIAL' in cf_verdict else 'Datacentre'}")
        return 0
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
