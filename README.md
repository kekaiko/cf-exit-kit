# cf-exit-kit

**Universal, cross-platform toolkit for screening Cloudflare landing pools, deploying a hardened Pages `_worker.js` in one pass, and verifying dual-exit residential purity — zero proprietary AI lock-in.**

> Inspired by [@404jsh](https://x.com/404jsh)'s borrowed-exit framing and one-deployment discipline (`free-dam-man/cf-borrowed-exit`). This repository audits the original minimal skeleton, fixes 5 engineering gaps in the Worker & verification scripts, removes Muse lock-in so **any** AI agent (Claude Code / Codex / Cursor / Antigravity) or plain CLI can run it, and ships an actual **automated 3-stage pool screener**.

---

## What Changed vs. Minimal Skeletons

| Component | Original Skeleton (`cf-borrowed-exit`) | `cf-exit-kit` (This Repo) |
| :--- | :--- | :--- |
| **AI Agent Support** | Locked to `Muse` | Universal `skills/SKILL.md` + prompts for **Claude Code, Codex, Cursor, Antigravity, or plain CLI** |
| **Pool Screening** | Mentioned in text; **no screening script shipped** | **`tools/pool_screener.py`**: ASN-first dual-layer funnel — `ip-api.com/batch` (100 IPs/req) real `hosting`/`proxy`/`mobile` flags + boutique VPS/LIR blocklist + Tier-1 consumer ISP whitelist (`TIER1_RESIDENTIAL_ISP` vs `NICHE_ASN_REVIEW`) + proxied/direct port probe + masked funnel summary |
| **Pages Worker** | `worker/worker.js` (wrong filename for Pages), hardcoded port `443`, no Early Data, plaintext `"Borrowed-exit worker"` 200 banner, no empty-EOF retry | **`worker/_worker.js`**: ready for Pages Advanced Mode, supports `ip:port` / `[ipv6]:port` / multi-candidate `PROXYIP`, WebSocket Early Data (`ed=2048`), true connect+EOF fallback, UDP/53 DoH, clean 404 / optional `FALLBACK_URL` |
| **Node Verification** | Bash-only `verify.sh`, queries `ipinfo.io` (often non-CF & no free `hosting`/`proxy` flags), 15-word grep | **`tools/verify_node.py`**: Windows/macOS/Linux native Python, tests **both CF-fronted exit (`speed.cloudflare.com/meta`) and Non-CF exit**, audits real `hosting`/`proxy`/`mobile` flags, masks IPs by default for safe screenshots |
| **Desensitization** | Manual Markdown checklist only | Manual checklist + **`tools/desensitize_scan.py`** automated leak gate |

---

## Honest Architecture & Boundaries (Read First)

```text
Client (xray / sing-box)
   │  WSS :443 (pages.dev)
   ▼
Cloudflare Pages (_worker.js)
   ├── Target NOT behind Cloudflare ──▶ Direct Worker outbound (CF datacenter IP, NOT WARP)
   └── Target behind Cloudflare ──────▶ Direct connect blocked/EOF
                                        ──▶ Replay payload via PROXYIP (borrowed landing host)
                                            ──▶ Target sees landing host IP
```

- **This is a borrowed exit, not owned home broadband.** The landing machine belongs to a stranger/public pool and can rotate or go offline at any time.
- **Applies only to Cloudflare-fronted targets.** Non-CF targets exit directly from Cloudflare Worker's outbound network (unless you separately configure an upstream proxy/WARP outbound).
- **No real IPs or pool hostnames are included.** Bring your own candidate list and verify everything empirically.
- **One-Deployment Discipline:** Decide `UUID` and `PROXYIP` first, set them **once**, and deploy **once**. Repeated variable-edit + redeploy cycles have been observed to trigger Cloudflare Pages abuse blocks.

---

## Quick Start (Zero `pip install`, Python 3.9+)

### 1. Prepare & Screen Your Candidate Pool

Because `local/` is gitignored and this repo intentionally ships **zero real IPs and zero hardcoded pool URLs** (publishing live IPs in a repo burns them immediately), you can populate your candidates in any of 3 ways:

- **AI Agent Auto-Discovery (Easiest)**: Hand this repo to Claude Code / Codex / Cursor using [`skills/PROMPTS.md`](skills/PROMPTS.md). If `local/candidates.txt` is missing, `skills/SKILL.md` Step 1.5 guides the agent to search public GitHub `Cloudflare ProxyIP` lists (with your confirmation) and merge them into `local/candidates.txt`.
- **Direct URL Fetch (Zero manual formatting)**: Pass one or more public raw list URLs straight to `tools/pool_screener.py` — it fetches, parses, deduplicates, saves to gitignored `local/candidates.txt`, and screens in one command:
  ```bash
  python tools/pool_screener.py --url <RAW_LIST_URL_1> --url <RAW_LIST_URL_2>
  ```
- **Local File**: Drop your own `txt`/`csv` (supports `ip`, `ip:port`, `ip:port#tag`, `ip port`, `hostname:port`, CSV — see [`candidates.example.txt`](candidates.example.txt)) into `local/candidates.txt` and run:
  ```bash
  # Direct network / TUN proxy:
  python tools/pool_screener.py --input local/candidates.txt --concurrency 40 --check-tls

  # Behind a non-TUN local HTTP/SOCKS proxy (e.g. mainland China system proxy):
  python tools/pool_screener.py --input local/candidates.txt --probe-proxy http://127.0.0.1:7897
  ```

Outputs:
- `local/screen_results/full-private-*.csv` — full private results (gitignored, never share)
- `local/screen_results/clean-candidates-private-*.txt` — vetted `TIER1_RESIDENTIAL_ISP` candidates sorted by RTT
- `local/screen_results/public-summary-*.md` — 100% masked funnel report safe to quote in posts

### 2. Deploy `worker/_worker.js` Once

1. Generate a fresh UUID v4:
   ```bash
   python -c "import uuid; print(uuid.uuid4())"
   ```
2. Create a new Cloudflare Pages project (use the native `<project>.pages.dev` hostname; do not bind a custom domain for node addresses).
3. Upload the `worker/` directory (containing `_worker.js`), set environment variables `UUID` and `PROXYIP` **in a single pass**, and deploy **once**.

### 3. Run Dual-Exit Verification

Start your local `xray` or `sing-box` client pointing at `<project>.pages.dev:443` (WebSocket + TLS, `ed=2048` supported) with a local SOCKS5 inbound on `127.0.0.1:10808`, then run:

```bash
python tools/verify_node.py --socks 127.0.0.1:10808 --label "Hong Kong"
```

It checks `generate_204` x3, measures latency, compares **CF-fronted exit vs. Non-CF direct exit**, audits real `hosting`/`proxy`/`mobile` flags, and masks all IPs by default so the output is safe to screenshot.

### 4. Run the Desensitization Scanner Before Sharing

```bash
python tools/desensitize_scan.py .
```

---

## Using With AI Coding Agents

Hand this repo to **Claude Code**, **OpenAI Codex CLI**, **Cursor**, **Windsurf**, or **Antigravity** and copy a ready-made prompt from [`skills/PROMPTS.md`](skills/PROMPTS.md) (which runs [`skills/SKILL.md`](skills/SKILL.md)).

---

## Repository Structure

```text
cf-exit-kit/
├── worker/
│   ├── _worker.js                  # Hardened Cloudflare Pages Advanced Mode Worker
│   └── wrangler.toml.example       # Optional Wrangler CLI template
├── tools/
│   ├── pool_screener.py            # 3-stage concurrent pool screener (zero deps)
│   ├── verify_node.py              # Cross-platform dual-exit verifier (zero deps)
│   └── desensitize_scan.py         # Automated leak scanner for repos & drafts
├── skills/
│   ├── SKILL.md                    # Universal AI Agent Skill (no Muse lock-in)
│   └── PROMPTS.md                  # Copy-paste prompts for Claude Code / Cursor / Codex / CLI
├── config.example.env              # Placeholder config template
├── candidates.example.txt          # Format reference (RFC 5737 doc IPs only, zero real IPs)
├── DESENSITIZATION-CHECKLIST.md    # Pre-publication visual & text gate
└── LICENSE                         # MIT
```

---

## Credits & License

- Concept & operational discipline inspired by `@404jsh` (`free-dam-man/cf-borrowed-exit`).
- Re-engineered & maintained under the MIT License.
