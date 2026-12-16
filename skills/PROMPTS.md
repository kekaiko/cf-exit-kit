# One-Click Prompts for Any AI Coding Agent

Pick the tool you already use, paste the prompt below, and point it at your local `local/candidates.txt`.

---

## 1. Claude Code / OpenAI Codex CLI / Antigravity

```text
请阅读仓库里的 skills/SKILL.md，按里面的 5 步严格执行：
1. 先检查我本地的 Python、curl 和 wrangler 环境；
2. 用 tools/pool_screener.py 对我放在 local/candidates.txt 的候选列表做三阶段筛查（开启 --check-tls），把脱敏漏斗汇总汇报给我；
3. 等我确认挑中的候选和项目名后，再帮我准备 local/.env，严格遵守“一次设变量、一次部署到位”的纪律把 worker/_worker.js 部署到我的 Cloudflare Pages；
4. 部署完引导我用 tools/verify_node.py 跑双出口验收（CF 站出口 + 非 CF 站出口 + hosting/proxy 真实标记）；
5. 全程不要在任何公开文件或回复里泄露真实 UUID、完整 IP 或 pages.dev 子域名。
```

---

## 2. Cursor / Windsurf (Composer / Agent Mode)

```text
@skills/SKILL.md @tools/pool_screener.py @tools/verify_node.py

按 skills/SKILL.md 的流程带我完成 Cloudflare Pages 借道出口筛池与一次性部署：
- 先跑 tools/pool_screener.py 筛 local/candidates.txt，输出脱敏统计；
- 确认候选后指导我一次性设置 UUID 与 PROXYIP 并部署 worker/_worker.js（不绑自定义域名，严禁反复改变量重部署）；
- 最后用 tools/verify_node.py 验证 generate_204 x3 以及 CF 站与非 CF 站双出口成色。
```

---

## 3. Pure CLI (No AI Agent Needed)

```bash
# 1. Screen your own candidate list (IPs stay in gitignored local/)
python tools/pool_screener.py --input local/candidates.txt --concurrency 40 --check-tls

# 2. Generate a fresh UUID v4
python -c "import uuid; print(uuid.uuid4())"

# 3. Deploy worker/_worker.js once via Cloudflare Dashboard or Wrangler
#    (Set UUID and PROXYIP once before deploying!)

# 4. Run dual-exit verification against your local SOCKS5 proxy
python tools/verify_node.py --socks 127.0.0.1:10808 --label "HK"

# 5. Run automated desensitization scan before sharing anything
python tools/desensitize_scan.py .
```
