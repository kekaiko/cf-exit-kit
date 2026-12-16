# One-Click Prompts for Any AI Coding Agent

Pick the tool you already use and paste the prompt below.
No `local/candidates.txt` yet? No problem — the agent will follow `skills/SKILL.md` Step 1.5 to help you fetch public candidate lists or load your own URL/file (this repo intentionally ships zero real IPs).

---

## 1. Claude Code / OpenAI Codex CLI / Antigravity

```text
请阅读仓库里的 skills/SKILL.md，按里面的流程严格执行：
1. 先检查我本地的 Python、curl 和 wrangler 环境；
2. 检查 local/candidates.txt 是否存在：如果还没有，按 skills/SKILL.md 的 Step 1.5 给我 3 个补齐方案（经我确认后可以直接帮我从 GitHub 现搜 2~3 个近期更新的公开 Cloudflare ProxyIP 列表，拉取合并去重写入 local/candidates.txt，或者直接用我提供的 URL/本地文件）；
3. 用 tools/pool_screener.py 对候选列表做双层筛查（如在我本机非 TUN 代理环境下自动配合 --probe-proxy），把脱敏漏斗汇总汇报给我；
4. 等我确认挑中的候选和项目名后，再帮我准备 local/.env，严格遵守“一次设变量、一次部署到位”的纪律把 worker/_worker.js 部署到我的 Cloudflare Pages；
5. 部署完引导我用 tools/verify_node.py 跑双出口验收（CF 站出口 + 非 CF 站出口 + hosting/proxy 真实标记）；
6. 全程不要在任何公开文件或回复里泄露真实 UUID、完整 IP 或 pages.dev 子域名。
```

---

## 2. Cursor / Windsurf (Composer / Agent Mode)

```text
@skills/SKILL.md @tools/pool_screener.py @tools/verify_node.py

按 skills/SKILL.md 的流程带我完成 Cloudflare Pages 借道出口筛池与一次性部署：
- 如果 local/candidates.txt 不存在，先按 Step 1.5 帮我补齐候选列表（可经我确认后现搜公开 Cloudflare ProxyIP 列表或用我给的 URL/本地文件）；
- 跑 tools/pool_screener.py 筛查候选池，输出脱敏漏斗统计；
- 确认候选后指导我一次性设置 UUID 与 PROXYIP 并部署 worker/_worker.js（不绑自定义域名，严禁反复改变量重部署）；
- 最后用 tools/verify_node.py 验证 generate_204 x3 以及 CF 站与非 CF 站双出口成色。
```

---

## 3. Pure CLI (No AI Agent Needed)

```bash
# 1a. Screen your own local candidate list (see candidates.example.txt for format)
python tools/pool_screener.py --input local/candidates.txt --concurrency 40 --check-tls

# 1b. OR fetch one/more user-supplied raw list URLs + save to local/candidates.txt + screen directly
#     (Add --probe-proxy http://127.0.0.1:<port> if behind a non-TUN local proxy)
python tools/pool_screener.py --url <RAW_LIST_URL_1> --url <RAW_LIST_URL_2>

# 2. Generate a fresh UUID v4
python -c "import uuid; print(uuid.uuid4())"

# 3. Deploy worker/_worker.js once via Cloudflare Dashboard or Wrangler
#    (Set UUID and PROXYIP once before deploying!)

# 4. Run dual-exit verification against your local SOCKS5 proxy
python tools/verify_node.py --socks 127.0.0.1:10808 --label "US"

# 5. Run automated desensitization scan before sharing anything
python tools/desensitize_scan.py .
```
