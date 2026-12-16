# Desensitization Checklist (Pre-Publication Gate)

Run both the **automated scanner** AND the **visual checklist** before committing code, sharing logs, or posting articles/screenshots.

## 1. Automated Gate (Mandatory)

```bash
python tools/desensitize_scan.py .
python tools/desensitize_scan.py path/to/your-article.md
```

- [ ] Scanner returned `PASS: 0 sensitive values detected`.

## 2. Text & Config Hygiene

- [ ] No live UUID v4 anywhere outside gitignored `local/` (only `00000000-0000-4000-8000-000000000000` in templates).
- [ ] No live `*.pages.dev` project hostname or personal domain.
- [ ] No real landing IP, pinned IP, or third-party landing-pool hostname (only masked `203.*.*.*` or RFC 5737 `203.0.113.x` / `example.com`).
- [ ] No Cloudflare Account ID, API Token, or live `vless://` subscription URI.
- [ ] `local/` directory and `.env` / `wrangler.toml` remain untracked (`git status` verified).

## 3. Visual Screenshot Hygiene (Text Scanners Cannot Read Images!)

- [ ] Every IP detection screenshot has the host octets masked or cropped if it belongs to a private/live landing host.
- [ ] Every Cloudflare dashboard screenshot hides Account ID, email address, and live `pages.dev` URL.
- [ ] Terminal screenshots use `verify_node.py` default masked mode (without `--unmask`).

## 4. Honest Claims Gate

- [ ] Clearly states the exit is a **borrowed public-pool exit**, not an owned residential broadband line.
- [ ] Clearly states it only applies to **Cloudflare-fronted targets** (non-CF targets exit via Worker direct outbound).
- [ ] Clearly warns about Cloudflare's **one-pass deployment discipline** (do not loop edit-and-redeploy).
