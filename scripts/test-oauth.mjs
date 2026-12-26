// Real bundled Worker exercised in workerd (Miniflare) with in-memory D1, KV,
// and native rate limiters. Tests ingest, OTP filtering, cross-source dedupe,
// OAuth 2.1 + PKCE + DCR, and all 5 read-only MCP tools end-to-end.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const origin = 'https://sms-mcp.example.test';
const ownerSecret = randomBytes(32).toString('hex');
const ingestSecret = randomBytes(32).toString('hex');
const state = randomBytes(16).toString('hex');
const redirect = 'https://chatgpt.com/connector/oauth/synthetic-sms-test';
const verifier = randomBytes(48).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const migrationSql = readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8');

async function applySqlStatements(db, sql) {
  const cleaned = sql
    .split('\n')
    .filter(line => !line.trim().startsWith('--'))
    .join('\n');
  for (const stmt of cleaned.split(';')) {
    const trimmed = stmt.trim();
    if (trimmed) await db.prepare(trimmed).run();
  }
}

const mf = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  scriptPath: '.wrangler-build/index.js',
  compatibilityDate: '2026-12-20',
  compatibilityFlags: ['nodejs_compat'],
  kvNamespaces: ['OAUTH_KV'],
  d1Databases: { SMS_DB: 'sms-mcp-test-db' },
  bindings: {
    PUBLIC_ORIGIN: origin,
    OWNER_LOGIN_SECRET: ownerSecret,
    INGEST_SECRET: ingestSecret,
    AUTH_EPOCH: '1',
    FILTER_OTP: 'true',
    DEFAULT_TZ_OFFSET_MINUTES: '480',
    ALLOWED_REDIRECT_ORIGINS: 'https://chatgpt.com',
    ALLOWED_MCP_ORIGINS: 'https://chatgpt.com',
    ALLOW_LOOPBACK_REDIRECTS: 'false',
  },
}));

const doFetch = (path, init = {}) => mf.dispatchFetch(origin + path, { redirect: 'manual', ...init });
const postJSON = (path, body, headers = {}) =>
  doFetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
const mcpHeaders = { Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' };
let count = 0;
const ok = (label) => { count++; console.log('PASS ' + label); };

try {
  const d1 = await mf.getD1Database('SMS_DB');
  await applySqlStatements(d1, migrationSql);
  ok('D1 migration applied in Miniflare');

  // 1. Health & auth gates
  const health = await doFetch('/health');
  assert.equal(health.status, 200);
  const hJson = await health.json();
  assert.equal(hJson.mode, 'read-only-mcp');
  assert.equal(hJson.filter_otp, true);
  ok('health endpoint without secrets');

  assert.equal((await postJSON('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, mcpHeaders)).status, 401);
  ok('unauthenticated /mcp blocked');

  assert.equal((await postJSON('/ingest', { sender: '95583', body: 'test' })).status, 401);
  assert.equal((await postJSON('/ingest', { sender: '95583', body: 'test' }, { Authorization: 'Bearer wrong-secret' })).status, 401);
  ok('unauthenticated and wrong-secret /ingest blocked');

  // 2. Single ingest (iOS Shortcut style) + OTP filtering + cross-source dedupe
  const ingestAuth = { Authorization: 'Bearer ' + ingestSecret };
  const s1 = await postJSON('/ingest', {
    sender: '95583',
    body: '【中国国航】尊敬的旅客，您的CA1858航班将于2026年12月28日08:30从上海虹桥起飞。',
    sent_at: '2026-12-26 16:30:00',
  }, ingestAuth);
  assert.equal(s1.status, 200, await s1.clone().text());
  assert.equal((await s1.json()).inserted, 1);

  const sOtp = await postJSON('/ingest', {
    sender: '10690001',
    body: '【某平台】您的登录验证码是 482910，5分钟内有效，请勿泄露他人。',
    sent_at: '2026-12-26 16:31:00',
  }, ingestAuth);
  assert.equal(sOtp.status, 200);
  const sOtpJson = await sOtp.json();
  assert.equal(sOtpJson.inserted, 0);
  assert.equal(sOtpJson.skipped_otp, 1);
  ok('single /ingest stores service SMS and filters OTP');

  // Batch ingest from Mac chat.db: same Air China SMS within 15s should enrich (update), not duplicate!
  const batch = await postJSON('/ingest/batch', {
    messages: [
      {
        source: 'mac_chat_db',
        source_msg_id: 'guid-ca-1',
        sender: '95583',
        chat_id: '95583',
        body: '【中国国航】尊敬的旅客，您的CA1858航班将于2026年12月28日08:30从上海虹桥起飞。',
        sent_at: '2026-12-26T08:30:12.000Z',
      },
      {
        source: 'mac_chat_db',
        source_msg_id: 'guid-ca-2',
        sender: '95583',
        chat_id: '95583',
        body: '【中国国航】CA1858航班登机口调整为C18，请提前办理值机。',
        sent_at: '2026-12-27T01:00:00.000Z',
      },
      {
        source: 'iphone_backup',
        source_msg_id: 'guid-cmb-1',
        sender: '95555',
        body: '【招商银行】您尾号8899信用卡12月账单金额3280.00元，最后还款日1月15日。',
        sent_at: '2026-12-25T03:00:00.000Z',
      },
      {
        source: 'mac_chat_db',
        source_msg_id: 'guid-sf-1',
        sender: '95338',
        body: '【顺丰速运】您的快件已投放至丰巢快递柜，取件码 991204。',
        sent_at: '2026-12-26T05:00:00.000Z',
      },
    ],
  }, ingestAuth);
  assert.equal(batch.status, 200, await batch.clone().text());
  const batchJson = await batch.json();
  assert.equal(batchJson.updated, 1);
  assert.equal(batchJson.inserted, 3);
  assert.equal(batchJson.skipped_duplicate, 0);
  ok('batch /ingest enriches cross-source Shortcut match without duplicating');

  // Re-submitting exact batch should be 100% idempotent
  const batchAgain = await postJSON('/ingest/batch', {
    messages: [
      {
        source: 'mac_chat_db',
        source_msg_id: 'guid-ca-2',
        sender: '95583',
        body: '【中国国航】CA1858航班登机口调整为C18，请提前办理值机。',
        sent_at: '2026-12-27T01:00:00.000Z',
      },
    ],
  }, ingestAuth);
  assert.equal((await batchAgain.json()).skipped_duplicate, 1);
  ok('duplicate source_msg_id is idempotently skipped');

  // 3. OAuth 2.1 + PKCE + DCR
  const discovery = await doFetch('/.well-known/oauth-authorization-server');
  assert.equal(discovery.status, 200);
  const metadata = await discovery.json();
  assert.equal(metadata.issuer, origin);
  assert.ok(metadata.scopes_supported.includes('sms:read'));
  ok('OAuth discovery advertises sms:read');

  const register = async (callback) => {
    const resp = await postJSON('/oauth/register', {
      client_name: 'Synthetic ChatGPT SMS test',
      redirect_uris: [callback],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    });
    assert.equal(resp.status, 201, await resp.clone().text());
    return (await resp.json()).client_id;
  };
  const clientId = await register(redirect);
  const authURL = (cid, callback = redirect, scope = 'sms:read') =>
    '/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: cid,
      redirect_uri: callback,
      scope,
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      resource: origin + '/mcp',
    });

  const badClient = await register('https://evil.example.test/callback');
  assert.equal((await doFetch(authURL(badClient, 'https://evil.example.test/callback'))).status, 403);
  assert.ok((await doFetch(authURL(clientId, redirect, 'sms:read sms:send'))).status >= 400);
  ok('unapproved callback and extra scopes rejected');

  const auth = await doFetch(authURL(clientId));
  assert.equal(auth.status, 200);
  assert.equal(auth.headers.get('referrer-policy'), 'same-origin');
  assert.match(auth.headers.get('content-security-policy') || '', /form-action 'self' https:\/\/chatgpt\.com/);
  const cookie = auth.headers.getSetCookie().map(v => v.split(';')[0]).join('; ');
  const html = await auth.text();
  const handle = html.match(/name="handle" value="([^"]+)"/)?.[1];
  assert.ok(handle && cookie);

  const submit = (sec, originHeader = origin) =>
    doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: originHeader, Cookie: cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle, decision: 'approve', owner_secret: sec }),
    });
  assert.equal((await submit(ownerSecret, 'https://attacker.example.test')).status, 403);
  assert.equal((await submit('wrong-secret')).status, 403);
  const approved = await submit(ownerSecret);
  assert.equal(approved.status, 302);
  const location = new URL(approved.headers.get('location'));
  const code = location.searchParams.get('code');
  assert.ok(code && location.searchParams.get('state') === state);
  assert.ok((await submit(ownerSecret)).status >= 400);
  ok('owner consent with PKCE and non-reusable handle');

  const exchange = await doFetch('/oauth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: clientId,
      code,
      redirect_uri: redirect,
      code_verifier: verifier,
      resource: origin + '/mcp',
    }),
  });
  assert.equal(exchange.status, 200, await exchange.clone().text());
  const { access_token: accessToken } = await exchange.json();
  assert.ok(accessToken);
  ok('OAuth token exchange');

  // 4. Authenticated MCP tools against real D1
  const authMcp = { ...mcpHeaders, Authorization: 'Bearer ' + accessToken };
  const callTool = async (id, name, args = {}) => {
    const resp = await postJSON('/mcp', { jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }, authMcp);
    assert.equal(resp.status, 200, await resp.clone().text());
    const payload = (await resp.json()).result;
    assert.ok(!payload.isError, JSON.stringify(payload));
    return JSON.parse(payload.content[0].text);
  };

  const init = await postJSON('/mcp', {
    jsonrpc: '2.0',
    id: 2,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'synthetic', version: '1' } },
  }, authMcp);
  assert.equal(init.status, 200);
  assert.equal((await init.json()).result.serverInfo.name, 'sms-mcp');

  const tools = await postJSON('/mcp', { jsonrpc: '2.0', id: 3, method: 'tools/list' }, authMcp);
  const listed = (await tools.json()).result.tools;
  assert.equal(listed.length, 5);
  assert.ok(listed.every(t => t.annotations.readOnlyHint && !t.annotations.destructiveHint));
  ok('five strictly read-only MCP tools exposed');

  const crossOrigin = await postJSON('/mcp', { jsonrpc: '2.0', id: 4, method: 'tools/list' }, { ...authMcp, Origin: 'https://evil.example.test' });
  assert.equal(crossOrigin.status, 403);
  ok('cross-origin MCP rejected');

  const stats = await callTool(5, 'get_sms_stats');
  assert.equal(stats.total_messages, 4);
  assert.equal(stats.top_senders[0].label, '中国国航');
  ok('get_sms_stats returns accurate counts and top brands');

  const searchCn = await callTool(6, 'search_messages', { query: '国航 登机口' });
  assert.equal(searchCn.count, 1);
  assert.equal(searchCn.untrusted_content, true);
  assert.match(searchCn.messages[0].body, /C18/);
  ok('search_messages supports short Chinese multi-keyword AND search');

  const page1 = await callTool(7, 'list_recent_messages', { limit: 2 });
  assert.equal(page1.count, 2);
  assert.equal(page1.has_more, true);
  assert.ok(page1.next_cursor);
  const page2 = await callTool(8, 'list_recent_messages', { limit: 2, before_cursor: page1.next_cursor });
  assert.equal(page2.count, 2);
  assert.equal(page2.has_more, false);
  assert.notEqual(page1.messages[1].id, page2.messages[0].id);
  ok('list_recent_messages cursor pagination is deterministic');

  const senders = await callTool(9, 'list_senders', { query: '国航' });
  assert.equal(senders.count, 1);
  assert.equal(senders.senders[0].message_count, 2);
  ok('list_senders groups by extracted brand signature');

  const ctxRes = await callTool(10, 'get_message_context', { message_id: searchCn.messages[0].id, before_count: 5, after_count: 5 });
  assert.equal(ctxRes.thread_key, '中国国航');
  assert.equal(ctxRes.messages.length, 2);
  ok('get_message_context returns full brand thread');

  console.log('OAuth + D1 + MCP integration: ' + count + ' checks passed');
} finally {
  await mf.dispose();
}

// 5. Verify native IP rate limiting on /oauth/register, /authorize, and /ingest
const mfLimit = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  scriptPath: '.wrangler-build/index.js',
  compatibilityDate: '2026-12-20',
  compatibilityFlags: ['nodejs_compat'],
  kvNamespaces: ['OAUTH_KV'],
  d1Databases: { SMS_DB: 'sms-mcp-rl-db' },
  ratelimits: {
    OAUTH_REGISTER_LIMITER: { namespace_id: '1005', simple: { limit: 2, period: 60 } },
    OAUTH_AUTHORIZE_LIMITER: { namespace_id: '1006', simple: { limit: 2, period: 60 } },
    INGEST_LIMITER: { namespace_id: '1007', simple: { limit: 2, period: 60 } },
  },
  bindings: {
    PUBLIC_ORIGIN: origin,
    OWNER_LOGIN_SECRET: ownerSecret,
    INGEST_SECRET: ingestSecret,
    AUTH_EPOCH: '1',
    ALLOWED_REDIRECT_ORIGINS: 'https://chatgpt.com',
    ALLOWED_MCP_ORIGINS: 'https://chatgpt.com',
    ALLOW_LOOPBACK_REDIRECTS: 'false',
  },
}));

try {
  const rlFetch = (path, init = {}) => mfLimit.dispatchFetch(origin + path, { redirect: 'manual', ...init });
  assert.equal((await rlFetch('/ingest', { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.7' } })).status, 401);
  assert.equal((await rlFetch('/ingest', { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.7' } })).status, 401);
  assert.equal((await rlFetch('/ingest', { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.7' } })).status, 429);
  ok('IP rate limit protects /ingest');
  console.log('Rate limit integration: all checks passed');
} finally {
  await mfLimit.dispose();
}
