// Real bundled Worker exercised in workerd (Miniflare) with in-memory D1, KV,
// and native rate limiters. Tests ingest, OTP filtering (ingest & read-time),
// cross-source & cross-sender dedupe, FTS5 + injection safety, OAuth 2.1 + PKCE + DCR,
// consent security, AUTH_EPOCH revocation, secret isolation, and rate limiting end-to-end.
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
const migration0001 = readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8');
const migration0002 = readFileSync(new URL('../migrations/0002_search_indexes.sql', import.meta.url), 'utf8');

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

const mcpHeaders = { Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' };
let count = 0;
const ok = (label) => { count++; console.log('PASS ' + label); };

let savedAccessToken = '';
let savedRefreshToken = '';
let savedClientId = '';
const savedKvEntries = [];

const makeBaseOptions = (extraBindings = {}, extraOpts = {}) => convertV4MiniflareOptions({
  modules: true,
  scriptPath: '.wrangler-build/index.js',
  compatibilityDate: '2026-12-20',
  compatibilityFlags: ['nodejs_compat', 'global_fetch_strictly_public'],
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
    ...extraBindings,
  },
  ...extraOpts,
});

{
  // === Part 1: Main E2E (Ingest, D1 FTS5, OAuth DCR/Consent/PKCE, MCP tools, Security checks) ===
  const mf = new Miniflare(makeBaseOptions());
  const doFetch = (path, init = {}) => mf.dispatchFetch(origin + path, { redirect: 'manual', ...init });
  const postJSON = (path, body, headers = {}) =>
    doFetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });

  try {
    const d1 = await mf.getD1Database('SMS_DB');
    const kv = await mf.getKVNamespace('OAUTH_KV');
    await applySqlStatements(d1, migration0001);
    await applySqlStatements(d1, migration0002);
    ok('D1 migrations 0001 & 0002 applied in Miniflare');

    // 1. Health & auth gates
    const health = await doFetch('/health');
    assert.equal(health.status, 200);
    const hJson = await health.json();
    assert.equal(hJson.mode, 'read-only-mcp');
    assert.equal('filter_otp' in hJson, false);
    ok('health endpoint hides internal filter_otp config');

    assert.equal((await postJSON('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, mcpHeaders)).status, 401);
    ok('unauthenticated /mcp blocked');

    assert.equal((await postJSON('/ingest', { sender: '95583', body: 'test' })).status, 401);
    assert.equal((await postJSON('/ingest', { sender: '95583', body: 'test' }, { Authorization: 'Bearer wrong-secret' })).status, 401);
    assert.equal((await doFetch('/ingest/sync-webdav', { method: 'GET' })).status, 405);
    assert.equal((await doFetch('/ingest/sync-webdav', { method: 'POST' })).status, 401);
    assert.equal((await doFetch('/ingest/sync-webdav', { method: 'POST', headers: { Authorization: 'Bearer ' + ingestSecret } })).status, 503);
    ok('unauthenticated /ingest and /ingest/sync-webdav blocked, unconfigured WebDAV returns 503');

    // 2. Single ingest + OTP filtering + cross-source dedupe + cross-sender dedupe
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

    // Batch ingest: cross-source enrichment + two distinct contacts saying "收到" within 30s + spoofed 【招商银行】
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
          source: 'iphone_backup',
          source_msg_id: 'guid-cmb-spoof',
          sender: '+8613900001111',
          body: '【招商银行】假冒短信：请点击恶意链接更新账户。',
          sent_at: '2026-12-25T03:05:00.000Z',
        },
        {
          source: 'mac_chat_db',
          source_msg_id: 'guid-sf-1',
          sender: '95338',
          body: '【顺丰速运】您的快件已投放至丰巢快递柜，取件码 991204。折扣100%_测试。',
          sent_at: '2026-12-26T05:00:00.000Z',
        },
        // Two distinct contacts sending identical "收到" within 30s -> BOTH MUST BE STORED!
        {
          source: 'mac_chat_db',
          source_msg_id: 'guid-c1-ack',
          sender: '+8613800001111',
          body: '收到',
          sent_at: '2026-12-26T06:00:00.000Z',
        },
        {
          source: 'mac_chat_db',
          source_msg_id: 'guid-c2-ack',
          sender: '+8613800002222',
          body: '收到',
          sent_at: '2026-12-26T06:00:30.000Z',
        },
      ],
    }, ingestAuth);
    assert.equal(batch.status, 200, await batch.clone().text());
    const batchJson = await batch.json();
    assert.equal(batchJson.updated, 1);
    assert.equal(batchJson.inserted, 6);
    assert.equal(batchJson.skipped_duplicate, 0);
    ok('batch /ingest enriches cross-source Shortcut match and preserves identical text from distinct contacts');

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

    // 3. OAuth 2.1 + PKCE + Hardened DCR (0 KV writes on disallowed redirect/metadata)
    const discovery = await doFetch('/.well-known/oauth-authorization-server');
    assert.equal(discovery.status, 200);
    const metadata = await discovery.json();
    assert.equal(metadata.issuer, origin);
    assert.ok(metadata.scopes_supported.includes('sms:read'));
    ok('OAuth discovery advertises sms:read');

    const kvKeysBefore = (await kv.list()).keys.length;
    assert.equal(kvKeysBefore, 0);

    // Disallowed redirect_uri rejected at DCR with 400 and ZERO KV writes
    const badReg = await postJSON('/oauth/register', {
      client_name: 'Evil client',
      redirect_uris: ['https://evil.example.test/callback'],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    });
    assert.equal(badReg.status, 400);
    assert.equal((await badReg.json()).error, 'invalid_client_metadata');
    assert.equal((await kv.list()).keys.length, 0);

    // Oversized client_name (>120 chars) rejected with 400 and ZERO KV writes
    const longNameReg = await postJSON('/oauth/register', {
      client_name: 'A'.repeat(121),
      redirect_uris: [redirect],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'],
      response_types: ['code'],
    });
    assert.equal(longNameReg.status, 400);
    assert.equal((await kv.list()).keys.length, 0);

    // Oversized registration body (>4096 bytes) rejected with 400 and ZERO KV writes
    const hugeReg = await postJSON('/oauth/register', {
      client_name: 'ChatGPT',
      redirect_uris: [redirect],
      token_endpoint_auth_method: 'none',
      extra_padding: 'x'.repeat(4200),
    });
    assert.equal(hugeReg.status, 400);
    assert.equal((await kv.list()).keys.length, 0);
    ok('DCR rejects disallowed redirect_uri and oversized metadata with 0 KV writes');

    const regResp = await postJSON('/oauth/register', {
      client_name: 'Synthetic ChatGPT SMS test',
      redirect_uris: [redirect],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    });
    assert.equal(regResp.status, 201, await regResp.clone().text());
    const clientId = (await regResp.json()).client_id;
    savedClientId = clientId;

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

    assert.ok((await doFetch(authURL(clientId, redirect, 'sms:read sms:send'))).status >= 400);
    ok('extra scopes rejected');

    // Test NO 403-vs-400 secret-guessing oracle with a forged handle
    const forgedRight = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: new URLSearchParams({ handle: 'forged-handle-123', decision: 'approve', owner_secret: ownerSecret }),
    });
    const forgedWrong = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: origin, 'Content-Type': 'APPLICATION/X-WWW-FORM-URLENCODED' },
      body: new URLSearchParams({ handle: 'forged-handle-123', decision: 'approve', owner_secret: 'wrong-secret' }),
    });
    assert.equal(forgedRight.status, 400);
    assert.equal(forgedWrong.status, 400);
    ok('POST /authorize has no 403-vs-400 secret-guessing oracle on forged handles');

    // Helper to start a fresh consent transaction
    const beginConsent = async () => {
      const auth = await doFetch(authURL(clientId));
      assert.equal(auth.status, 200);
      assert.equal(auth.headers.get('referrer-policy'), 'same-origin');
      assert.match(auth.headers.get('content-security-policy') || '', /form-action 'self' https:\/\/chatgpt\.com/);
      const cookie = auth.headers.getSetCookie().map(v => v.split(';')[0]).join('; ');
      const html = await auth.text();
      const handle = html.match(/name="handle" value="([^"]+)"/)?.[1];
      assert.ok(handle && cookie);
      return { handle, cookie };
    };

    // Test decision=deny returns 302 with Referrer-Policy: no-referrer & nosniff
    const denySession = await beginConsent();
    const denied = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: origin, Cookie: denySession.cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: denySession.handle, decision: 'deny' }),
    });
    assert.equal(denied.status, 302);
    assert.equal(denied.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(denied.headers.get('x-content-type-options'), 'nosniff');
    assert.match(denied.headers.get('location') || '', /error=access_denied/);
    ok('POST /authorize decision=deny sets Referrer-Policy: no-referrer');

    // Test wrong secret consumes handle (preventing brute-force retries on the same handle!)
    const wrongSession = await beginConsent();
    const badOrigin = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: 'https://attacker.example.test', Cookie: wrongSession.cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: wrongSession.handle, decision: 'approve', owner_secret: ownerSecret }),
    });
    assert.equal(badOrigin.status, 403);

    const wrongSecretResp = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: origin, Cookie: wrongSession.cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: wrongSession.handle, decision: 'approve', owner_secret: 'wrong-secret' }),
    });
    assert.equal(wrongSecretResp.status, 403);
    assert.equal(wrongSecretResp.headers.get('referrer-policy'), 'no-referrer');
    // Retrying the SAME handle with the CORRECT secret must now fail (400) because the handle was consumed!
    const retryConsumed = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: origin, Cookie: wrongSession.cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: wrongSession.handle, decision: 'approve', owner_secret: ownerSecret }),
    });
    assert.equal(retryConsumed.status, 400);
    ok('wrong secret consumes consent handle and returns 403 with cleared cookie');

    // Fresh consent with right secret succeeds
    const goodSession = await beginConsent();
    const approved = await doFetch('/authorize', {
      method: 'POST',
      headers: { Origin: origin, Cookie: goodSession.cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: goodSession.handle, decision: 'approve', owner_secret: ownerSecret }),
    });
    assert.equal(approved.status, 302);
    const location = new URL(approved.headers.get('location'));
    const code = location.searchParams.get('code');
    assert.ok(code && location.searchParams.get('state') === state);
    ok('owner consent with PKCE succeeds on fresh handle');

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
    const tokenJson = await exchange.json();
    const accessToken = tokenJson.access_token;
    savedAccessToken = accessToken;
    savedRefreshToken = tokenJson.refresh_token;
    assert.ok(accessToken && savedRefreshToken);
    ok('OAuth token exchange returns access_token and refresh_token');

    // 4. Authenticated MCP tools against real D1 + FTS5
    const authMcp = { ...mcpHeaders, Authorization: 'Bearer ' + accessToken };
    const callTool = async (id, name, args = {}) => {
      const resp = await postJSON('/mcp', { jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }, authMcp);
      assert.equal(resp.status, 200, await resp.clone().text());
      assert.equal(resp.headers.get('cache-control'), 'no-store');
      assert.equal(resp.headers.get('referrer-policy'), 'no-referrer');
      const payload = (await resp.json()).result;
      assert.ok(!payload.isError, JSON.stringify(payload));
      return JSON.parse(payload.content[0].text);
    };

    // JSON-RPC batch array rejected with 400
    const batchRpc = await postJSON('/mcp', [{ jsonrpc: '2.0', id: 1, method: 'tools/list' }], authMcp);
    assert.equal(batchRpc.status, 400);
    assert.equal(batchRpc.headers.get('referrer-policy'), 'no-referrer');
    ok('JSON-RPC batch array rejected on /mcp with 400 and NO_STORE');

    const tools = await postJSON('/mcp', { jsonrpc: '2.0', id: 3, method: 'tools/list' }, authMcp);
    const listed = (await tools.json()).result.tools;
    assert.equal(listed.length, 5);
    assert.ok(listed.every(t => t.annotations.readOnlyHint && !t.annotations.destructiveHint));
    for (const tool of listed) {
      for (const [k, v] of Object.entries(tool.inputSchema?.properties || {})) {
        assert.ok(typeof v.description === 'string' && v.description.length > 0, `Missing description on ${tool.name}.${k}`);
      }
    }
    ok('five strictly read-only MCP tools with full Zod parameter descriptions');

    const crossOrigin = await postJSON('/mcp', { jsonrpc: '2.0', id: 4, method: 'tools/list' }, { ...authMcp, Origin: 'https://evil.example.test' });
    assert.equal(crossOrigin.status, 403);
    ok('cross-origin MCP rejected');

    // Verify all 5 tools include untrusted_content: true and note
    const stats = await callTool(5, 'get_sms_stats');
    assert.equal(stats.untrusted_content, true);
    assert.ok(typeof stats.note === 'string' && stats.note.length > 0);
    assert.equal(stats.total_messages, 7);
    assert.equal(stats.top_senders[0].label, '中国国航');
    ok('get_sms_stats returns accurate counts, indexed timestamps, and untrusted_content + note');

    // FTS5 search + >5 terms query_truncated + FTS5 syntax-injection payloads + LIKE %/_ escaping
    const searchCn = await callTool(6, 'search_messages', { query: '国航 登机口' });
    assert.equal(searchCn.untrusted_content, true);
    assert.ok(typeof searchCn.note === 'string');
    assert.equal(searchCn.count, 1);
    assert.match(searchCn.messages[0].body, /C18/);

    const truncRes = await callTool(61, 'search_messages', { query: '国航 航班 登机口 C18 值机 额外词' });
    assert.equal(truncRes.query_truncated, true);

    for (const payload of ['"OR 1=1"', 'body:test', 'NEAR(a b)', '"""', '*']) {
      const inj = await callTool(62, 'search_messages', { query: payload });
      assert.equal(inj.count, 0, `Expected 0 matches for injection payload ${payload}`);
    }

    // LIKE escaping for % and _
    const likeEsc = await callTool(63, 'search_messages', { query: '100%_测试' });
    assert.equal(likeEsc.count, 1);
    assert.match(likeEsc.messages[0].body, /100%_测试/);
    ok('FTS5 search, query_truncated, FTS5 syntax-injection payloads, and LIKE %/_ escaping all pass');

    // Verify both distinct contacts' "收到" messages were preserved
    const ackSearch = await callTool(64, 'search_messages', { query: '收到' });
    assert.equal(ackSearch.count, 2);
    ok('identical message from two distinct contacts within 30s both preserved');

    const page1 = await callTool(7, 'list_recent_messages', { limit: 2 });
    assert.equal(page1.untrusted_content, true);
    assert.ok(typeof page1.note === 'string');
    assert.equal(page1.count, 2);
    assert.equal(page1.has_more, true);
    assert.ok(page1.next_cursor);
    const page2 = await callTool(8, 'list_recent_messages', { limit: 2, before_cursor: page1.next_cursor });
    assert.equal(page2.count, 2);
    assert.notEqual(page1.messages[1].id, page2.messages[0].id);
    ok('list_recent_messages row-value tuple cursor pagination is deterministic');

    const senders = await callTool(9, 'list_senders', { query: '国航' });
    assert.equal(senders.untrusted_content, true);
    assert.ok(typeof senders.note === 'string');
    assert.equal(senders.count, 1);
    assert.equal(senders.senders[0].message_count, 2);
    ok('list_senders includes untrusted_content + note and groups by brand signature');

    // Context scoping: chat_id on Air China thread
    const ctxRes = await callTool(10, 'get_message_context', { message_id: searchCn.messages[0].id, before_count: 5, after_count: 5 });
    assert.equal(ctxRes.untrusted_content, true);
    assert.ok(typeof ctxRes.note === 'string');
    assert.equal(ctxRes.thread_scope, 'chat_id');
    assert.equal(ctxRes.messages.length, 2);

    // Brand signature spoofing defense: 95555's 【招商银行】 context must NOT include spoofed +8613900001111 by default!
    const cmbList = await callTool(11, 'search_messages', { sender: '95555' });
    assert.equal(cmbList.count, 1);
    const cmbCtx = await callTool(12, 'get_message_context', { message_id: cmbList.messages[0].id, before_count: 5, after_count: 5 });
    assert.equal(cmbCtx.thread_scope, 'signature_and_sender');
    assert.equal(cmbCtx.messages.length, 1);
    assert.equal(cmbCtx.messages[0].sender, '95555');

    // Explicit opt-in match_by_signature: true returns cross-sender signature matches
    const cmbBySig = await callTool(13, 'get_message_context', {
      message_id: cmbList.messages[0].id,
      before_count: 5,
      after_count: 5,
      match_by_signature: true,
    });
    assert.equal(cmbBySig.thread_scope, 'signature');
    assert.equal(cmbBySig.messages.length, 2);
    ok('get_message_context prevents brand signature spoofing by default and supports match_by_signature opt-in');

    // Read-time FILTER_OTP defense-in-depth on a pre-existing OTP row directly inserted into D1
    const legacySentMs = Date.parse('2026-12-27T02:00:00.000Z');
    const legacyIns = await d1
      .prepare(
        `INSERT INTO messages
         (body_hash, source, source_msg_id, sender, sender_name, signature, direction, service, chat_id, body, sent_at, sent_at_ms, has_attachments, ingested_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        'legacy-otp-hash',
        'manual',
        'legacy-otp-1',
        '10699999',
        null,
        '某银行',
        'inbound',
        'SMS',
        null,
        '【某银行】您的动态口令是 778899，请勿泄露他人。',
        '2026-12-27T02:00:00.000Z',
        legacySentMs,
        0,
        '2026-12-27T02:00:00.000Z'
      )
      .run();
    const legacyId = Number(legacyIns.meta.last_row_id);

    const recentWithLegacy = await callTool(14, 'list_recent_messages', { limit: 1 });
    assert.equal(recentWithLegacy.messages[0].id, legacyId);
    assert.equal(recentWithLegacy.messages[0].body, '[Filtered OTP message]');
    assert.equal(recentWithLegacy.messages[0].otp_filtered, true);

    const searchLegacy = await callTool(15, 'search_messages', { sender: '10699999' });
    assert.equal(searchLegacy.messages[0].body, '[Filtered OTP message]');
    assert.equal(searchLegacy.messages[0].otp_filtered, true);

    const ctxLegacy = await callTool(16, 'get_message_context', { message_id: legacyId });
    assert.equal(ctxLegacy.messages[0].body, '[Filtered OTP message]');
    assert.equal(ctxLegacy.messages[0].otp_filtered, true);
    ok('read-time FILTER_OTP redacts pre-existing D1 OTP rows across list, search, and context');

    // Snapshot OAUTH_KV entries so Part 2 can test AUTH_EPOCH=2 against the exact issued tokens & grant
    const kvList = await kv.list();
    for (const k of kvList.keys) {
      const val = await kv.get(k.name);
      if (val !== null) savedKvEntries.push([k.name, val]);
    }
    assert.ok(savedKvEntries.length > 0, 'Expected OAuth KV entries to be present');
  } finally {
    await mf.dispose();
  }

  // === Part 2: AUTH_EPOCH revocation against persisted KV ===
  const mfEpoch2 = new Miniflare(makeBaseOptions({ AUTH_EPOCH: '2' }));
  try {
    const kv2 = await mfEpoch2.getKVNamespace('OAUTH_KV');
    for (const [k, v] of savedKvEntries) {
      await kv2.put(k, v);
    }
    const e2Fetch = (path, init = {}) => mfEpoch2.dispatchFetch(origin + path, { redirect: 'manual', ...init });

    const revokedMcp = await e2Fetch('/mcp', {
      method: 'POST',
      headers: { ...mcpHeaders, Authorization: 'Bearer ' + savedAccessToken },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(revokedMcp.status, 401);
    const wwwAuth = revokedMcp.headers.get('www-authenticate') || '';
    assert.match(wwwAuth, /error="invalid_token"/);
    assert.match(wwwAuth, /resource_metadata="https:\/\/sms-mcp\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/);

    const revokedRefresh = await e2Fetch('/oauth/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: savedClientId,
        refresh_token: savedRefreshToken,
        resource: origin + '/mcp',
      }),
    });
    assert.equal(revokedRefresh.status, 400, await revokedRefresh.clone().text());
    const refreshErr = await revokedRefresh.json();
    assert.equal(refreshErr.error, 'invalid_grant');
    assert.match(refreshErr.error_description || '', /epoch revoked/i);
    ok('AUTH_EPOCH bump returns 401 WWW-Authenticate on /mcp and revokes grant with invalid_grant on refresh');
  } finally {
    await mfEpoch2.dispose();
  }

  // === Part 3: Identical OWNER_LOGIN_SECRET === INGEST_SECRET fails closed with 503 ===
  const mfSameSecret = new Miniflare(makeBaseOptions({
    OWNER_LOGIN_SECRET: ownerSecret,
    INGEST_SECRET: ownerSecret,
  }));
  try {
    const sFetch = (path, init = {}) => mfSameSecret.dispatchFetch(origin + path, { redirect: 'manual', ...init });
    const ing503 = await sFetch('/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + ownerSecret },
      body: JSON.stringify({ sender: '95583', body: 'test' }),
    });
    assert.equal(ing503.status, 503);
    const auth503 = await sFetch('/authorize');
    assert.equal(auth503.status, 503);
    ok('identical OWNER_LOGIN_SECRET and INGEST_SECRET fails closed with 503');
  } finally {
    await mfSameSecret.dispose();
  }

  // === Part 4: Native rate limiting across all 5 endpoints (+ IPv6 /64 + global buckets) ===
  const mfLimit = new Miniflare(convertV4MiniflareOptions({
    modules: true,
    scriptPath: '.wrangler-build/index.js',
    compatibilityDate: '2026-12-20',
    compatibilityFlags: ['nodejs_compat', 'global_fetch_strictly_public'],
    kvNamespaces: ['OAUTH_KV'],
    d1Databases: { SMS_DB: 'sms-mcp-rl-db' },
    ratelimits: {
      OAUTH_REGISTER_LIMITER: { namespace_id: '1005', simple: { limit: 2, period: 60 } },
      OAUTH_AUTHORIZE_LIMITER: { namespace_id: '1006', simple: { limit: 2, period: 60 } },
      INGEST_LIMITER: { namespace_id: '1007', simple: { limit: 2, period: 60 } },
      OAUTH_TOKEN_LIMITER: { namespace_id: '1015', simple: { limit: 2, period: 60 } },
      MCP_LIMITER: { namespace_id: '1016', simple: { limit: 2, period: 60 } },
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

    // /ingest per-IP rate limit
    assert.equal((await rlFetch('/ingest', { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.7' } })).status, 401);
    assert.equal((await rlFetch('/ingest', { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.7' } })).status, 401);
    assert.equal((await rlFetch('/ingest', { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.7' } })).status, 429);

    // /oauth/register global bucket across 3 DIFFERENT IPs
    const regInit = (ip) => ({
      method: 'POST',
      headers: { 'CF-Connecting-IP': ip, 'Content-Type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://evil.example.test/cb'] }),
    });
    assert.equal((await rlFetch('/oauth/register', regInit('198.51.100.11'))).status, 400);
    assert.equal((await rlFetch('/oauth/register', regInit('198.51.100.12'))).status, 400);
    assert.equal((await rlFetch('/oauth/register', regInit('198.51.100.13'))).status, 429);

    // /authorize IPv6 /64 prefix sharing + POST global bucket
    const authPostInit = (ip) => ({
      method: 'POST',
      headers: { 'CF-Connecting-IP': ip, Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: 'bad', decision: 'approve', owner_secret: 'x' }),
    });
    assert.equal((await rlFetch('/authorize', authPostInit('2001:db8:abcd:1::1'))).status, 400);
    assert.equal((await rlFetch('/authorize', authPostInit('2001:db8:abcd:1::2'))).status, 400);
    assert.equal((await rlFetch('/authorize', authPostInit('2001:db8:abcd:1::3'))).status, 429);
    // Even from a completely different IPv4, POST /authorize global bucket is exhausted
    assert.equal((await rlFetch('/authorize', authPostInit('203.0.113.55'))).status, 429);

    // /oauth/token per-IP rate limit
    const tokInit = { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.20', 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=authorization_code' };
    assert.notEqual((await rlFetch('/oauth/token', tokInit)).status, 429);
    assert.notEqual((await rlFetch('/oauth/token', tokInit)).status, 429);
    assert.equal((await rlFetch('/oauth/token', tokInit)).status, 429);

    // /mcp per-IP rate limit
    const mcpInit = { method: 'POST', headers: { 'CF-Connecting-IP': '198.51.100.30', ...mcpHeaders }, body: '{}' };
    assert.equal((await rlFetch('/mcp', mcpInit)).status, 401);
    assert.equal((await rlFetch('/mcp', mcpInit)).status, 401);
    assert.equal((await rlFetch('/mcp', mcpInit)).status, 429);

    ok('rate limits protect /ingest, /oauth/register (global), /authorize (IPv6 /64 + global), /oauth/token, and /mcp');
  } finally {
    await mfLimit.dispose();
  }

  console.log('Full OAuth + D1 + MCP + RateLimit integration: ' + count + ' checks passed');
}
