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
- A user-supplied candidate list file at `local/candidates.txt` (gitignored; this repo ships zero real IPs)
- A local proxy client (`xray` or `sing-box`) for real-dial verification

If any prerequisite is missing, report the exact missing item and wait for the user.

### Step 2: Screen the Candidate Pool Locally
Run the 3-stage funnel screener (deduplicate + concurrent TCP/TLS RTT probe + `ip-api.com/batch` real `hosting`/`proxy`/`mobile` + 70+ datacenter ASN/keyword filter):

```bash
python tools/pool_screener.py --input local/candidates.txt --concurrency 40 --check-tls
```

- Private full CSV & clean candidate list are saved inside `local/screen_results/` (gitignored).
- A 100% masked Markdown funnel summary is printed and saved as `local/screen_results/public-summary-*.md`.
- Pick 1~3 clean `RESIDENTIAL_CANDIDATE` entries with lowest RTT for `PROXYIP`.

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
