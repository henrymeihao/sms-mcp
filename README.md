# sms-mcp

English | [简体中文](./README.zh-CN.md)

Self-hosted, strictly **read-only** personal SMS MCP server on **Cloudflare Workers + D1**, secured with **OAuth 2.1 + PKCE + Dynamic Client Registration** for ChatGPT and other OAuth-capable MCP clients.

> 独立、单账户、严格只读的自建个人短信 MCP（Cloudflare Workers + D1 + OAuth 2.1 + PKCE），无需自定义域名、无需常驻 Mac mini，支持 Mac / iPhone 历史导入 + iPhone 快捷指令实时同步。完整中文文档请查看 [README.zh-CN.md](./README.zh-CN.md)。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/sms-mcp)
[![henrymeihao/sms-mcp MCP server](https://glama.ai/mcp/servers/henrymeihao/sms-mcp/badges/score.svg)](https://glama.ai/mcp/servers/henrymeihao/sms-mcp)

> Personal open-source project ([MITNC-1.0](./LICENSE), provided as-is) for connecting your own iPhone / Mac SMS archive to ChatGPT without buying a custom domain, setting up Cloudflare Zero Trust, or keeping a Mac mini powered on 24/7.

---

## Why This Architecture?

| Need | Traditional Mac-hosted SMS MCP | `sms-mcp` (Workers + D1) |
| --- | --- | --- |
| Always-on Mac required? | Yes (Mac mini 24/7) | **No** (MacBook can sleep; cloud serves 24/7) |
| Custom domain / Zero Trust? | Yes (Tunnel + Access) | **No** (runs on free `*.workers.dev`) |
| Historical SMS backfill | Live `chat.db` | **Mac `chat.db` or iPhone Finder backup** |
| Real-time new SMS | Local watch daemon | **iPhone Shortcuts Automation (`POST /ingest`)** |
| Sending risk / Prompt injection | Needs allowlists & guardrails | **Zero sending capability (strictly read-only)** |

---

## Key Features

- **Pure Cloudflare Workers + D1 + KV**: runs on `https://sms-mcp.<your-subdomain>.workers.dev` with zero custom domain cost.
- **OAuth 2.1 + PKCE + DCR**: powered by `@cloudflare/workers-oauth-provider`, with browser CSRF/Origin checks, `Referrer-Policy: same-origin`, `CSP form-action` allowlisting, and native IP rate limits on `/oauth/register`, `/authorize`, and `/ingest`.
- **OTP filtering on by default** (`FILTER_OTP="true"`): skips one-time verification codes (Simplified Chinese, Traditional Chinese / HK `驗證碼`/`保安編碼`/`一次性密碼`, and English `verification code`/`OTP`), while keeping flights, bank bills, transactions, and parcel pickup codes (`取件码`).
- **Cross-source deduplication**: real-time iOS Shortcut messages and later Mac `chat.db` incremental syncs merge automatically within a ±2-minute content-hash window without creating duplicate rows.
- **Zero-native-dependency Apple SQLite scripts**: uses Node 24's built-in `node:sqlite`, handles modern macOS/iOS `attributedBody` (`NSAttributedString` streamtyped binary) decoding and 64-bit BigInt nanosecond timestamps.
- **5 strictly read-only MCP tools** (all annotated `readOnlyHint: true, destructiveHint: false` with `untrusted_content` prompt-injection flags):
  - `get_sms_stats` — archive count, time range, ingest sources, and top 15 brands/senders
  - `list_recent_messages` — reverse-chronological listing with deterministic cursor pagination
  - `search_messages` — full-text case-insensitive search (works with short 2-char Chinese keywords and space-separated AND terms)
  - `list_senders` — distinct extracted `【brand】` signatures or raw sender handles with counts
  - `get_message_context` — full message text (up to 4,000 chars) plus surrounding messages in the same brand/sender thread

---

## Quick Start

### 1. Install & Verify Locally

Requires Node.js >= 24 (for `node:sqlite` in local sync scripts).

```bash
npm install
npm run verify
```

`npm run verify` runs unit tests (`node --test`), `wrangler deploy --dry-run`, and a full Miniflare (`workerd`) integration suite exercising D1 migrations, `/ingest`, `/ingest/batch`, OTP filtering, cross-source deduplication, OAuth 2.1 + PKCE + DCR, all 5 MCP tools, and IP rate limits.

### 2. Deploy to Cloudflare (1-Click or CLI)

#### Option A: 1-Click Deploy to Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/sms-mcp)

1. Click **Deploy to Cloudflare** above to clone and deploy this Worker with its `OAUTH_KV` namespace and `SMS_DB` D1 database provisioned automatically.
2. Open **Cloudflare Dashboard → Workers & Pages → `sms-mcp` → Settings → Variables and Secrets** and configure:
   - `PUBLIC_ORIGIN` (Text Variable): your exact Worker origin without trailing slash or `/mcp` (e.g. `https://sms-mcp.<your-subdomain>.workers.dev`)
   - `DEFAULT_TZ_OFFSET_MINUTES` (Text Variable, optional): e.g. `480` for UTC+8
   - `OWNER_LOGIN_SECRET` (Secret): ≥32-char random secret for the OAuth approval page (`openssl rand -hex 32`)
   - `INGEST_SECRET` (Secret): independent ≥32-char random secret for `/ingest` and sync scripts
3. Ensure `migrations/0001_init.sql` has been applied to your D1 database (`sms-mcp-db`) via **D1 → Console** or `npx wrangler d1 migrations apply sms-mcp-db --remote`.

#### Option B: Deploy via Wrangler CLI (Recommended for Local Backfill)

Keep your personal IDs out of Git by copying `wrangler.jsonc` to `wrangler.local.jsonc` (already in `.gitignore`):

```bash
# 1. Create isolated OAuth KV and D1 database
npx wrangler kv namespace create sms-mcp-oauth
npx wrangler d1 create sms-mcp-db

# 2. Copy template -> local config and fill in PUBLIC_ORIGIN, OAUTH_KV id, SMS_DB database_id,
#    and optional DEFAULT_TZ_OFFSET_MINUTES (e.g. "480" for UTC+8)
cp wrangler.jsonc wrangler.local.jsonc

# 3. Apply D1 schema migration remotely
npm run db:migrate:remote

# 4. Deploy Worker
npm run deploy:local

# 5. Generate two independent 64-hex secrets and upload them as Worker Secrets
openssl rand -hex 32   # OWNER_LOGIN_SECRET (for ChatGPT OAuth consent page)
openssl rand -hex 32   # INGEST_SECRET (for sync scripts & iPhone Shortcuts)
npx wrangler secret put OWNER_LOGIN_SECRET -c wrangler.local.jsonc
npx wrangler secret put INGEST_SECRET -c wrangler.local.jsonc
```

### 3. Backfill Historical SMS (100% Local Parsing)

#### Option A: From Mac Messages (`~/Library/Messages/chat.db`)

If macOS blocks access with `Permission denied`, grant **Full Disk Access** to your terminal app in *System Settings → Privacy & Security → Full Disk Access* and restart the terminal.

```bash
# Dry run: inspect counts and top extracted brands without uploading
npm run sync:mac -- --dry-run

# Real upload (saves incremental ROWID cursor in ~/.sms-mcp-mac-sync.json)
export SMS_MCP_URL="https://sms-mcp.<your-subdomain>.workers.dev"
export SMS_MCP_INGEST_SECRET="<your-ingest-secret>"
npm run sync:mac
```

Optional flags: `--since 2025-01-01`, `--service-only`, `--include-outbound`, `--include-otp`, `--reset-cursor`.

#### Option B: From an Unencrypted Local iPhone Backup (Finder / iTunes)

```bash
npm run sync:iphone -- --dry-run

export SMS_MCP_URL="https://sms-mcp.<your-subdomain>.workers.dev"
export SMS_MCP_INGEST_SECRET="<your-ingest-secret>"
npm run sync:iphone
```

### 4. Real-Time New SMS via iPhone Shortcuts (Mainland + HK/International)

To avoid duplicating URL/header config across triggers, create **1 reusable Shortcut** and **2–3 Message Automations** (duplicate triggers are automatically deduplicated by the Worker):

1. Open **Shortcuts** → **All Shortcuts** → `+`, name it `Sync SMS`:
   - Add action **Get Contents of URL**:
     - **URL**: `https://sms-mcp.<your-subdomain>.workers.dev/ingest`
     - **Method**: `POST`
     - **Headers**:
       - `Authorization`: `Bearer <your-ingest-secret>`
       - `Content-Type`: `application/json`
     - **Request Body (`JSON`)** — 3 Text fields:
       - `sender`: **Shortcut Input → Sender**
       - `body`: **Shortcut Input → Content**
       - `source`: `ios_shortcut`
2. Open **Automation** → `+` → **Message** → select **Run Immediately** → add action **Run Shortcut (`Sync SMS`)** with input set to **Shortcut Input**. Create triggers for your SMS mix:
   - **Message Contains ` ` (single space)** — covers English & international/HK SMS (e.g. HSBC, airlines, banks)
   - **Message Contains `【`** — covers Mainland Chinese service SMS
   - *(Optional)* **Message Contains `。`** or **`：`** — catches zero-space Traditional Chinese notices

#### Optional: VPN-Free Relay via WebDAV Inbox (e.g. Jianguoyun / Nutstore)

If your phone cannot reach `*.workers.dev` directly without a VPN, iPhone Shortcuts can `PUT` one `.json` file per SMS into a dedicated WebDAV inbox folder, and the Worker's Cron trigger (every 5 minutes) will pull, deduplicate, filter OTPs, ingest into D1, and delete processed files automatically:

1. Create a dedicated folder on your WebDAV server (e.g. `sms-mcp-inbox`) and a dedicated app password.
2. Set `WEBDAV_INBOX_DIR` (and optionally `WEBDAV_BASE_URL`, defaults to `https://dav.jianguoyun.com/dav`), configure `WEBDAV_USERNAME` and `WEBDAV_PASSWORD` via `wrangler secret put`, and redeploy.
3. In iPhone Shortcuts, `PUT` JSON (`sender`, `body`, `source`) to `https://dav.jianguoyun.com/dav/sms-mcp-inbox/<Current Date formatted as yyyyMMddHHmmss>.json` with `Authorization: Basic <base64(email:app_password)>` (generate via `echo "Basic $(printf '%s' 'email:app_password' | base64)"`). Missing `sent_at` falls back to the file's `Last-Modified` header.
4. You can also trigger an immediate drain via `POST /ingest/sync-webdav` with `Authorization: Bearer <INGEST_SECRET>`.

### 5. Connect to ChatGPT

1. In ChatGPT: **Plugins → Add → Add custom MCP server**
2. **Server URL**: `https://sms-mcp.<your-subdomain>.workers.dev/mcp`
3. **Authentication**: `OAuth` (leave Client ID & Client Secret empty for DCR)
4. On the consent page, enter your `OWNER_LOGIN_SECRET` (not `INGEST_SECRET`) and approve `sms:read`.

---

## Security Notes

- **Strictly read-only MCP**: no send/delete/modify tools exist anywhere in the MCP server.
- **Two isolated secrets**: `OWNER_LOGIN_SECRET` only approves OAuth consent; `INGEST_SECRET` only authorizes `/ingest` and `/ingest/batch`. Never share or paste either secret into chats or commits.
- **Instant revocation**: increment `AUTH_EPOCH` (e.g. `"1"` → `"2"`) and redeploy (`npm run deploy:local`) to immediately invalidate all existing OAuth tokens.
- **Prompt-injection hygiene**: every tool response containing SMS text carries `untrusted_content: true` and explicit model instructions to treat SMS text strictly as data.

---

## Glama MCP Directory

Listed on [Glama MCP Servers](https://glama.ai/mcp/servers/henrymeihao/sms-mcp), where you can browse the server's tool definitions, check its quality score, or inspect MCP servers online with [Glama MCP Inspector](https://glama.ai/mcp/inspector).

## License

MIT + NO CLAUDE License ([MITNC-1.0](LICENSE)).
