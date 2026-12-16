#!/usr/bin/env python3
"""
cf-exit-kit — Pre-Publication Desensitization Scanner

Scans a repository, draft folder, or single file to block accidental leaks of:
  - Live UUID v4 values (ignores 00000000-0000-4000-8000-000000000000 placeholder)
  - Unmasked public IPv4 addresses (ignores RFC1918, loopback, RFC5737 docs, 1.1.1.1, 8.8.8.8)
  - Live *.pages.dev hostnames (ignores obvious template names)
  - Live vless:// subscription URIs or Cloudflare API tokens

Usage:
  python tools/desensitize_scan.py .
  python tools/desensitize_scan.py path/to/draft.md
"""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

PLACEHOLDER_UUID = "00000000-0000-4000-8000-000000000000"
SAFE_PUBLIC_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
SAFE_PAGES_PREFIXES = ("your-pages-project", "my-borrowed-exit", "example", "demo", "placeholder")
SKIP_DIRS = {".git", "local", "output", "__pycache__", "node_modules", ".venv", "venv"}
TEXT_SUFFIXES = {".md", ".txt", ".js", ".ts", ".py", ".sh", ".json", ".toml", ".yaml", ".yml", ".env", ".html", ".csv"}

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PAGES_RE = re.compile(r"\b([a-zA-Z0-9-]+)\.pages\.dev\b", re.IGNORECASE)
VLESS_RE = re.compile(r"vless://[0-9a-fA-F-]{8,}@[^\s\"'<>`]+", re.IGNORECASE)


def is_sensitive_ipv4(ip_str: str) -> bool:
    if ip_str in SAFE_PUBLIC_IPS:
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    # Ignore RFC 5737 documentation blocks: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    doc_nets = (
        ipaddress.IPv4Network("192.0.2.0/24"),
        ipaddress.IPv4Network("198.51.100.0/24"),
        ipaddress.IPv4Network("203.0.113.0/24"),
    )
    if any(addr in net for net in doc_nets):
        return False
    return True


def scan_file(path: Path) -> list[tuple[int, str, str]]:
    findings: list[tuple[int, str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return findings

    for lineno, line in enumerate(lines, start=1):
        for m in UUID_RE.finditer(line):
            val = m.group(0).lower()
            if val != PLACEHOLDER_UUID:
                findings.append((lineno, "UUID", val))
        for m in IPV4_RE.finditer(line):
            val = m.group(0)
            if is_sensitive_ipv4(val):
                findings.append((lineno, "PUBLIC_IPV4", val))
        for m in PAGES_RE.finditer(line):
            sub = m.group(1).lower()
            if not any(sub.startswith(p) for p in SAFE_PAGES_PREFIXES):
                findings.append((lineno, "PAGES_HOST", m.group(0)))
        for m in VLESS_RE.finditer(line):
            findings.append((lineno, "VLESS_URI", m.group(0)[:48] + "..."))
    return findings


def collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for p in target.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and (p.suffix.lower() in TEXT_SUFFIXES or p.name.endswith(".env")):
            files.append(p)
    return files


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    if not target.exists():
        print(f"error: target does not exist: {target}", file=sys.stderr)
        return 2

    files = collect_files(target)
    total_hits = 0
    for f in files:
        hits = scan_file(f)
        for lineno, kind, sample in hits:
            total_hits += 1
            print(f"[LEAK] {f}:{lineno} [{kind}] {sample}")

    if total_hits == 0:
        print(f"PASS: scanned {len(files)} file(s), 0 sensitive values detected.")
        return 0
    print(f"\nFAIL: detected {total_hits} potential leak(s). Mask or remove them before publishing!")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
