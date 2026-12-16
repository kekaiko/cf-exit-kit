---
name: cf-exit-kit
description: >-
  Universal AI Agent Skill (Claude Code / Codex / Cursor / Antigravity / OpenClaw)
  for screening public Cloudflare landing pools, deploying a Cloudflare Pages
  borrowed-exit `_worker.js` in one pass, running dual-exit residential purity
  verification, and enforcing pre-publication desensitization.
---

# cf-exit-kit — Universal Deployment & Screening Skill

> Works with **any** coding agent (Claude Code, OpenAI Codex CLI, Cursor, Antigravity, OpenClaw) or plain terminal. No proprietary agent lock-in.

## Honest Scope & Boundaries

1. **Borrowed exit, not owned broadband**: `PROXYIP` points at a third-party machine from a user-supplied public pool. You only control the Cloudflare Pages front door, never the landing host.
2. **Cloudflare-fronted targets only**: When a target is behind Cloudflare, Worker direct `connect()` is refused / returns EOF and falls back to `PROXYIP`, so the target sees the landing host's IP. Non-Cloudflare targets exit directly from Cloudflare Worker's datacenter egress (NOT WARP unless separately configured).
3. **Never promise residential before verification**: Most public pool entries are datacenter machines. Always screen first, then dual-exit verify through a real client.

---

## Hard Operational Discipline: One-Pass Deploy

Cloudflare's abuse detection frequently blocks Pages projects after repeated edit-variable-and-redeploy loops.

1. Run `tools/pool_screener.py` **before** touching Cloudflare so you already have a vetted `PROXYIP` candidate.
2. Generate a fresh UUID v4 locally (`python -c "import uuid; print(uuid.uuid4())"`).
3. Set `UUID` and `PROXYIP` **once**, then deploy **`worker/_worker.js` once**.
4. If Cloudflare refuses or blocks a project, **stop immediately** — do not spam replacement projects in a burst.

---

## Step-by-Step Agent Workflow

### Step 1: Check Prerequisites
Verify the local machine has:
- `python` (3.9+, zero third-party packages required)
- `curl` (built-in on Windows 10/11, macOS, Linux)
- `npx wrangler` (optional, for CLI deploy; Cloudflare Dashboard works too)
- A local proxy client (`xray` or `sing-box`) for real-dial verification
- A candidate list file at `local/candidates.txt` (gitignored; this repo intentionally ships **zero real IPs** and **zero hardcoded pool URLs**)

If `python` or `curl` is missing, report it clearly.
**If `local/candidates.txt` is missing or empty, DO NOT dead-end or stop the workflow — proceed immediately to Step 1.5.**

### Step 1.5: Acquire & Populate `local/candidates.txt` (When Missing)
This repository never pre-packages live IPs or fixed pool URLs (shipping live IPs in a public repo burns them immediately). When `local/candidates.txt` does not exist yet, present these **3 concrete options** to the user and offer to execute Option A right away upon confirmation:

1. **Option A — Agent-Assisted Public Discovery (Recommended & Fastest)**:
   - Ask the user for confirmation, then search GitHub (via web search, `gh search repos`, or GitHub Search API) for 2~3 recently updated public `Cloudflare ProxyIP` / `CF reverse proxy IP` lists (`txt`/`csv`).
   - Fetch, parse, deduplicate, and save them locally into gitignored `local/candidates.txt` using `tools/pool_screener.py --url <RAW_URL_1> --url <RAW_URL_2> ...` (automatically saves merged results to `local/candidates.txt` and starts screening in one step).
2. **Option B — User-Supplied URL(s) or Local File**:
   - The user provides any public raw list URL(s) or a local `txt`/`csv` file (format reference: `candidates.example.txt`, supporting `ip`, `ip:port`, `ip:port#tag`, `ip port`, `hostname:port`, and CSV).
   - Run `python tools/pool_screener.py --url <URL>` (repeatable) or copy the user's file to `local/candidates.txt`.
3. **Option C — Self-Gathered Public Recon Export**:
   - The user exports fresh candidates from their own internet search query (e.g., FOFA / Censys / Shodan filtering non-Cloudflare ASNs serving Cloudflare reverse-proxy responses) and drops the file into `local/candidates.txt`.

> Note: Keep all fetched/downloaded lists strictly inside gitignored `local/` and **never** commit or print full live IPs in public summaries.

### Step 2: Screen the Candidate Pool Locally
Run the dual-layer ASN-first funnel screener (deduplicate + `ip-api.com/batch` real `hosting`/`proxy`/`mobile` flags + cloud/boutique VPS blocklist + Tier-1 consumer broadband ISP whitelist + concurrent port reachability probe):

```bash
# Direct network (or TUN proxy):
python tools/pool_screener.py --input local/candidates.txt --concurrency 40 --check-tls

# Behind a non-TUN local HTTP/SOCKS proxy (e.g. mainland China system proxy):
python tools/pool_screener.py --input local/candidates.txt --probe-proxy http://127.0.0.1:7897

# Or fetch one or more user-supplied raw list URLs + save to local/candidates.txt + screen in one command:
python tools/pool_screener.py --url <RAW_LIST_URL_1> --url <RAW_LIST_URL_2> --probe-proxy http://127.0.0.1:7897
```

- Private full CSV & clean candidate list are saved inside `local/screen_results/` (gitignored).
- A 100% masked Markdown funnel summary is printed and saved as `local/screen_results/public-summary-*.md`.
- Results are honestly separated into `TIER1_RESIDENTIAL_ISP` (verified consumer broadband/mobile ISP ASN) and `NICHE_ASN_REVIEW` (unlisted small ASN requiring manual check).
- Pick 1~3 reachable `TIER1_RESIDENTIAL_ISP` entries with lowest RTT for `PROXYIP`.

### Step 3: Prepare Private Config & Deploy Once
1. Copy `config.example.env` to `local/.env` (gitignored).
2. Generate a fresh UUID v4 and pick a lowercase `PROJECT_NAME`.
3. Fill `UUID` and `PROXYIP` (`ip:port` supported, e.g. `203.0.113.10:443`).
4. Deploy `worker/_worker.js` to a new Cloudflare Pages project **without binding a custom domain** (use `<PROJECT_NAME>.pages.dev` on port 443 — custom domains frequently time out on mobile networks even when server-side tests pass):
   - **Dashboard path**: Create Pages project → Direct Upload `worker/` folder (containing `_worker.js`) → set `UUID` and `PROXYIP` once in Settings → Deploy once.
   - **Wrangler path**:
     ```bash
     npx wrangler pages project create <PROJECT_NAME> --production-branch main
     npx wrangler pages secret put UUID --project-name <PROJECT_NAME>
     npx wrangler pages secret put PROXYIP --project-name <PROJECT_NAME>
     npx wrangler pages deploy worker --project-name <PROJECT_NAME>
     ```

### Step 4: Dual-Exit Verification (Real Dialling)
Configure the user's local `xray` or `sing-box` client against `<PROJECT_NAME>.pages.dev:443` (WebSocket + TLS, `ed=2048` Early Data supported), exposing local SOCKS5 on `127.0.0.1:10808`.

Run the dual-exit verifier:

```bash
python tools/verify_node.py --socks 127.0.0.1:10808 --label "TargetRegion"
```

Verify **all three outputs**:
1. `generate_204`: **3/3 PASS**
2. **CF-Fronted Exit** (`speed.cloudflare.com/meta`): shows your borrowed landing IP, `hosting=False`, `proxy=False`, consumer ISP ASN.
3. **Non-CF Direct Exit** (`ip-api.com/json`): confirms path split behavior honestly.
4. Confirm on the actual end client (phone / mobile network) before calling delivery complete.

### Step 5: Mandatory Desensitization Gate
Before committing code, sharing logs, or publishing screenshots/articles, run:

```bash
python tools/desensitize_scan.py .
```

Must return `PASS (0 sensitive values detected)` and clear every visual item in `DESENSITIZATION-CHECKLIST.md`.
