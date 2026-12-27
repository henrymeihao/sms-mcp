# sms-mcp

[English](./README.md) | 简体中文

基于 **Cloudflare Workers + D1** 的自托管、严格**只读**个人短信 MCP 服务，使用 **OAuth 2.1 + PKCE + 动态客户端注册（DCR）** 接入 ChatGPT 及其他支持 OAuth 的 MCP 客户端。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/sms-mcp)
[![henrymeihao/sms-mcp MCP server](https://glama.ai/mcp/servers/henrymeihao/sms-mcp/badges/score.svg)](https://glama.ai/mcp/servers/henrymeihao/sms-mcp)

> 个人开源项目（[MITNC-1.0](./LICENSE)，按现状提供 / as-is），目标是让你**不买自定义域名、不开 Cloudflare Zero Trust、不维护 24 小时开机的 Mac mini**，也能把自己的历史与新增手机短信安全接给 ChatGPT 随时检索。

---

## 为什么采用这套架构？

| 维度 | 传统 Mac 常驻型 SMS MCP | `sms-mcp`（Workers + D1） |
| --- | --- | --- |
| 是否需要 24 小时开机的 Mac | 需要（Mac mini 常驻） | **不需要**（MacBook 合盖不影响云端 24/7 查询） |
| 是否需要买域名 / 开 Zero Trust | 需要（Tunnel + Access） | **不需要**（直接使用免费的 `*.workers.dev`） |
| 历史短信怎么进 | 依赖实时读本机 `chat.db` | **Mac `chat.db` 或 iPhone 本地备份一次性导入** |
| 新增短信怎么同步 | 本地常驻监听进程 | **iPhone 快捷指令自动化实时 `POST /ingest`** |
| 提示词注入误发风险 | 需维护发送白名单与限流 | **零发送能力（MCP 严格只读）** |

---

## 核心特性

- **纯 Cloudflare Workers + D1 + KV**：直接跑在 `https://sms-mcp.<你的子域>.workers.dev`，无需自定义域名。
- **OAuth 2.1 + PKCE + DCR**：基于 `@cloudflare/workers-oauth-provider`，内置浏览器 Origin/CSRF 校验、`Referrer-Policy: same-origin`、`CSP form-action` 白名单，以及 `/oauth/register`、`/authorize`、`/ingest` 原生 IP 限流。
- **默认自动过滤一次性验证码**（`FILTER_OTP="true"`）：覆盖简体中文（`验证码`、`动态码`）、港台繁体（`驗證碼`、`保安編碼`、`一次性密碼`）及英文（`verification code`、`OTP`），同时保留航班、银行账单、动账提醒和快递 `取件码`。
- **跨来源智能去重**：iPhone 快捷指令实时推送的新短信，与后续 Mac `chat.db` 增量补齐的同一条短信（±2 分钟内内容指纹一致）会自动合并补全元数据，不重复入库。
- **零原生依赖的苹果短信解析脚本**：基于 Node 24 内置 `node:sqlite`，原生支持现代 macOS/iOS `attributedBody` 二进制解码与 64 位 BigInt 纳秒时间戳。
- **5 个严格只读 MCP 工具**（全部标记 `readOnlyHint: true, destructiveHint: false` 及 `untrusted_content: true` 防提示词注入）：
  - `get_sms_stats`：总条数、时间跨度、数据来源分布与 Top 15 品牌/发件人
  - `list_recent_messages`：按时间倒序分页浏览最新短信（确定性游标）
  - `search_messages`：中英文不区分大小写全文检索（支持 2 字短中文如 `国航` 及多词空格 AND 匹配）
  - `list_senders`：按提取出的 `【品牌签名】` 或原始发件号码聚合统计
  - `get_message_context`：查看单条完整正文（最长 4000 字）及同一品牌/发件人的前后上下文

---

## 快速部署指南

### 1. 本地安装与全量验收

需要 Node.js >= 24（本地导入脚本使用内置 `node:sqlite`）。

```bash
npm install
npm run verify
```

`npm run verify` 会依次执行单元测试、`wrangler deploy --dry-run`，以及基于 Miniflare (`workerd`) 的真实 D1 + KV + OAuth 2.1/PKCE + 5 工具 + IP 限流端到端测试。

### 2. 部署到你自己的 Cloudflare（一键部署或 CLI）

#### 方式 1：一键部署（Deploy to Cloudflare）

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/sms-mcp)

1. 点击上方 **Deploy to Cloudflare** 按钮，Cloudflare 会自动克隆仓库并创建好 `OAUTH_KV` 与 `SMS_DB` D1 数据库。
2. 部署完成后打开 **Cloudflare 控制台 → Workers & Pages → `sms-mcp` → Settings → Variables and Secrets** 配置：
   - `PUBLIC_ORIGIN`（纯文本变量）：你的 Worker HTTPS 地址，不带结尾斜杠或 `/mcp`（如 `https://sms-mcp.<你的子域>.workers.dev`）
   - `DEFAULT_TZ_OFFSET_MINUTES`（纯文本变量，可选）：中国/香港时区填 `480`
   - `OWNER_LOGIN_SECRET`（Secret）：≥32 位随机密钥（仅给 ChatGPT OAuth 授权页用）
   - `INGEST_SECRET`（Secret）：另一个独立的 ≥32 位随机密钥（仅给 `/ingest` 写入和导入脚本用）
3. 确认已对 D1 数据库 `sms-mcp-db` 执行建表迁移 `migrations/0001_init.sql`（可在 D1 Console 直接执行或运行 `npx wrangler d1 migrations apply sms-mcp-db --remote`）。

#### 方式 2：使用 Wrangler CLI 部署（推荐，方便后续本机导入）

个人配置通过 `.gitignore` 忽略的 `wrangler.local.jsonc` 隔离，避免敏感 ID 进入 Git：

```bash
# 1. 创建独立的 OAuth KV 与 D1 数据库
npx wrangler kv namespace create sms-mcp-oauth
npx wrangler d1 create sms-mcp-db

# 2. 复制模板为本地配置，填入 PUBLIC_ORIGIN、OAUTH_KV id、SMS_DB database_id
#    中国/香港时区可将 DEFAULT_TZ_OFFSET_MINUTES 设为 "480"
cp wrangler.jsonc wrangler.local.jsonc

# 3. 执行远程 D1 建表迁移
npm run db:migrate:remote

# 4. 部署 Worker
npm run deploy:local

# 5. 生成两个互不相同的 64 位随机密钥并写入 Worker Secrets
openssl rand -hex 32   # OWNER_LOGIN_SECRET（用于 ChatGPT OAuth 授权页）
openssl rand -hex 32   # INGEST_SECRET（用于导入脚本 & iPhone 快捷指令）
npx wrangler secret put OWNER_LOGIN_SECRET -c wrangler.local.jsonc
npx wrangler secret put INGEST_SECRET -c wrangler.local.jsonc
```

### 3. 导入历史短信（全本地解析，不经第三方）

#### 方式 A：从 Mac 信息数据库导入（`~/Library/Messages/chat.db`，推荐，支持随时增量补齐）

若提示 `Permission denied`，请先在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 中勾选你的终端 App，并完全退出重启终端。

```bash
# 先本地预览统计与 Top 品牌（不上传）
npm run sync:mac -- --dry-run

# 正式导入（会在 ~/.sms-mcp-mac-sync.json 保存增量 ROWID 游标）
export SMS_MCP_URL="https://sms-mcp.<你的子域>.workers.dev"
export SMS_MCP_INGEST_SECRET="<你的 INGEST_SECRET>"
npm run sync:mac
```

常用参数：`--since 2025-01-01`（按日期起）、`--service-only`（仅商业/服务类短信）、`--include-outbound`（包含本人发出）、`--include-otp`（不过滤验证码）、`--reset-cursor`（从头重扫，云端自动去重）。

#### 方式 B：从 iPhone 本地未加密备份导入（Finder / iTunes）

```bash
npm run sync:iphone -- --dry-run

export SMS_MCP_URL="https://sms-mcp.<你的子域>.workers.dev"
export SMS_MCP_INGEST_SECRET="<你的 INGEST_SECRET>"
npm run sync:iphone
```

### 4. 配置 iPhone 快捷指令实时同步（内地 + 港区/英文全覆盖）

推荐采用「**1 个复用捷径 + 2~3 条自动化触发器**」（无需重复填 URL/请求头；同一条短信同时命中多条触发器时，Worker 自动去重）：

1. 打开 **快捷指令（捷徑）** → **所有快捷指令** → `+` 新建，命名为 `同步短信`：
   - 添加操作 **获取 URL 内容（取得 URL 內容）**：
     - **URL**：`https://sms-mcp.<你的子域>.workers.dev/ingest`
     - **方法**：`POST`
     - **请求头**：
       - `Authorization`：`Bearer <你的 INGEST_SECRET>`
       - `Content-Type`：`application/json`
     - **请求体（JSON）** 添加 3 个文本字段：
       - `sender` → 变量 **快捷指令输入 → 发件人（寄件人）**
       - `body` → 变量 **快捷指令输入 → 内容（內容）**
       - `source` → `ios_shortcut`
2. 切到 **自动化（自動化）** → `+` → **信息（訊息）** → 选 **立即运行（立即執行）** → 添加动作 **运行快捷指令（執行捷徑：`同步短信`）** 并将输入设为 **快捷指令输入**：
   - 触发器 1：**信息包含 ` `（单个空格）** — 覆盖英文及带空格的港区/国际短信（如 HSBC、航司、银行）
   - 触发器 2：**信息包含 `【`** — 覆盖内地商业/银行/快递短信
   - *(可选)* 触发器 3：**信息包含 `。`** 或 **`：`** — 兜底无空格的纯繁体中文通知短信

#### 可选：国内无 VPN 直连方案（坚果云 WebDAV 中转队列）

由于国内网络无法直连 `*.workers.dev`，若手机不想常开代理，可将快捷指令改为 `PUT` 写入坚果云专用收件箱目录，由 Worker 的 Cloudflare Cron（默认每 5 分钟）自动拉取入库并删除暂存文件：

1. 在坚果云新建独立的顶层目录（例如 `sms-mcp-inbox`，不要放进 Obsidian 目录），并单独生成一个 WebDAV 应用密码。
2. 在 `wrangler.local.jsonc` 中设置 `"WEBDAV_INBOX_DIR": "sms-mcp-inbox"`，写入两个 Worker Secrets 并重新部署：
   ```bash
   npx wrangler secret put WEBDAV_USERNAME -c wrangler.local.jsonc   # 坚果云邮箱
   npx wrangler secret put WEBDAV_PASSWORD -c wrangler.local.jsonc   # 专用 WebDAV 应用密码
   npm run deploy:local
   ```
3. 在终端生成 `Authorization` 请求头值：
   ```bash
   echo "Basic $(printf '%s' '你的坚果云邮箱:你的专属应用密码' | base64)"
   ```
4. 在 iPhone 快捷指令中只需修改 **获取 URL 内容**（极简 1 张卡片即可，也可在前面加 `如果 内容 包含 验证码 → 停止此快捷指令`）：
   - **URL**：`https://dav.jianguoyun.com/dav/sms-mcp-inbox/` + 变量 `当前日期`（点蓝字将日期格式改为自定义 `yyyyMMddHHmmss`，避免冒号）+ `.json`
   - **方法**：`PUT`
   - **头部**：`Authorization` 粘贴第 3 步输出的整行 `Basic ...`，`Content-Type` 填 `application/json`
   - **请求体（JSON）**：`sender`、`body`、`source`（`ios_shortcut`），若未传 `sent_at` 会自动使用文件的 `Last-Modified` 时间。
5. 如需手动立即触发一次拉取验收，可调用 `POST /ingest/sync-webdav`（携带 `Authorization: Bearer <INGEST_SECRET>`）。

### 5. 接入 ChatGPT

1. ChatGPT → **Plugins → Add → Add custom MCP server**
2. **Server URL**：`https://sms-mcp.<你的子域>.workers.dev/mcp`
3. **Authentication**：`OAuth`（Client ID / Secret 留空自动 DCR）
4. 在授权页填入 `OWNER_LOGIN_SECRET`（不是 `INGEST_SECRET`）点击批准即可。

---

## 安全设计说明

- **严格只读 MCP**：服务端未注册任何发送、修改或删除短信工具。
- **双密钥隔离**：`OWNER_LOGIN_SECRET` 仅用于 OAuth 人工授权页，`INGEST_SECRET` 仅用于 `/ingest` 写入接口。切勿把任一密钥提交到 Git 或贴进对话。
- **一键吊销全部 Token**：将 `AUTH_EPOCH` 加 1（如 `"1"` → `"2"`）后重新 `npm run deploy:local`，所有既有 OAuth 令牌立即失效。
- **防提示词注入**：所有包含短信内容的返回均显式携带 `untrusted_content: true` 与安全提示，防止恶意短信操纵模型行为。

---

## Glama MCP 目录

项目页面：[Glama MCP Servers (`henrymeihao/sms-mcp`)](https://glama.ai/mcp/servers/henrymeihao/sms-mcp)，可通过 [Glama MCP Inspector](https://glama.ai/mcp/inspector) 在线查看工具定义与评分。

## 开源协议

MIT + NO CLAUDE License ([MITNC-1.0](LICENSE)).
