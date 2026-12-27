import { OAuthProvider, OAuthError } from '@cloudflare/workers-oauth-provider';
import { timingSafeEqual } from 'node:crypto';
import { handleMcp } from './mcp.js';
import { sanitizeUntrustedText, getTzOffsetMinutes, normalizeRateLimitIp } from './normalize.js';
import { ingestMessages, SmsError } from './store.js';
import { drainWebdavInbox, isWebdavConfigured } from './webdav.js';

const SCOPE = 'sms:read';
const OWNER = 'sms-owner';
const VERSION = '0.1.0';
const DEFAULT_ALLOWED_ORIGINS = 'https://chatgpt.com,https://chat.openai.com';
const NO_STORE = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };

function configuredOrigin(env) {
  try {
    const u = new URL(env.PUBLIC_ORIGIN);
    if (u.protocol !== 'https:' || u.origin !== env.PUBLIC_ORIGIN || u.username || u.password) return null;
    return u.origin;
  } catch {
    return null;
  }
}

function parseOriginList(raw, fallback) {
  const value = raw ?? fallback;
  return String(value)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
}

function redirectAllowed(uri, env) {
  try {
    const url = new URL(uri);
    const allowed = parseOriginList(env.ALLOWED_REDIRECT_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
    if (url.username || url.password || url.hash) return false;
    if (url.protocol === 'https:' && allowed.includes(url.origin)) return true;
    return (
      env.ALLOW_LOOPBACK_REDIRECTS === 'true' &&
      url.protocol === 'http:' &&
      ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) &&
      Boolean(url.port)
    );
  } catch {
    return false;
  }
}

function apiOriginAllowed(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return true; // server-to-server MCP traffic
  const origins = parseOriginList(env.ALLOWED_MCP_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  return origin === configuredOrigin(env) || origins.includes(origin);
}

function authorized(ctx, env) {
  return (
    ctx.props?.owner === OWNER &&
    ctx.props?.epoch === (env.AUTH_EPOCH || '1') &&
    ctx.auth?.userId === OWNER &&
    Array.isArray(ctx.auth?.scope) &&
    ctx.auth.scope.includes(SCOPE)
  );
}

function isValidSecret(secret) {
  return typeof secret === 'string' && secret.length >= 32 && secret.length <= 256;
}

function secretsAreIdentical(env) {
  return (
    typeof env.OWNER_LOGIN_SECRET === 'string' &&
    typeof env.INGEST_SECRET === 'string' &&
    env.OWNER_LOGIN_SECRET.length > 0 &&
    env.OWNER_LOGIN_SECRET === env.INGEST_SECRET
  );
}

async function secretMatches(candidate, secret) {
  if (typeof candidate !== 'string' || candidate.length > 256 || !isValidSecret(secret)) {
    return false;
  }
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(candidate)),
    crypto.subtle.digest('SHA-256', enc.encode(secret)),
  ]);
  return timingSafeEqual(new Uint8Array(a), new Uint8Array(b));
}

function extractIngestToken(request) {
  const auth = request.headers.get('Authorization') || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const alt = request.headers.get('X-Ingest-Secret') || '';
  return alt.trim();
}

async function readBoundedText(request, maxBytes) {
  const length = Number(request.headers.get('content-length') || '0');
  if (length > maxBytes) return { error: 'Request too large', status: 413 };
  const reader = request.body?.getReader();
  if (!reader) return { error: 'Request body required', status: 400 };
  let total = 0;
  const chunks = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { error: 'Request too large', status: 413 };
      }
      chunks.push(value);
    }
  } catch {
    return { error: 'Bad request body', status: 400 };
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(bytes) };
}

function htmlEscape(value) {
  return String(value ?? '').replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
}

function formActionPolicy(redirectUri, env) {
  const sources = new Set(["'self'"]);
  for (const raw of parseOriginList(env.ALLOWED_REDIRECT_ORIGINS, DEFAULT_ALLOWED_ORIGINS)) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'https:') sources.add(u.origin);
    } catch {}
  }
  try {
    sources.add(new URL(redirectUri).origin);
  } catch {}
  return [...sources].join(' ');
}

function page(text, headers = new Headers(), status = 200, formAction = "'self'") {
  headers.set('Content-Type', 'text/html; charset=utf-8');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'same-origin');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action " + formAction + "; base-uri 'none'; frame-ancestors 'none'"
  );
  return new Response(
    '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SMS MCP · 授权</title><style>body{font:16px system-ui,sans-serif;background:#f6f8fa;color:#182230;max-width:540px;margin:10vh auto;padding:24px}main{background:white;padding:26px;border-radius:16px;border:1px solid #dde1e7}h1{font-size:24px;margin-top:0}label{display:block;margin:18px 0}input[type=password]{display:block;width:100%;box-sizing:border-box;padding:12px;margin:8px 0;border:1px solid #a0a8b3;border-radius:6px}button{padding:10px 18px;border:0;border-radius:7px;cursor:pointer;margin-right:8px;background:#12664f;color:white}button.secondary{background:#e6e8ec;color:#222}code{overflow-wrap:anywhere}small{color:#555}.warn{background:#fff8e6;border:1px solid #e6c26e;padding:10px 12px;border-radius:8px;color:#5c4400}</style><main>' +
      text +
      '</main></html>',
    { headers, status }
  );
}

function authError(message = '请求无效或已过期。请返回客户端重新发起连接。', status = 400, headers = new Headers()) {
  const resp = page('<h1>未授权</h1><p>' + htmlEscape(message) + '</p>', headers, status);
  if (status >= 400) resp.headers.set('Referrer-Policy', 'no-referrer');
  return resp;
}

async function consent(request, env) {
  const oauth = env.OAUTH_PROVIDER;
  if (!isValidSecret(env.OWNER_LOGIN_SECRET)) {
    return authError('尚未设置有效的所有者登录密钥（需 32-256 字符）。', 503);
  }
  if (secretsAreIdentical(env)) {
    return authError('安全配置错误：OWNER_LOGIN_SECRET 与 INGEST_SECRET 必须相互独立。', 503);
  }
  if (request.method === 'GET') {
    const authorization = await oauth.parseAuthRequest(request);
    if (!redirectAllowed(authorization.redirectUri, env)) return authError('此客户端回调地址未在允许列表内。', 403);
    if (authorization.codeChallengeMethod !== 'S256' || !authorization.codeChallenge) return authError('客户端必须支持 PKCE S256。', 400);
    if (authorization.scope.some(x => x !== SCOPE && x !== 'offline_access')) return authError('不支持请求中的额外权限。', 400);
    const details = await oauth.describeConsent(authorization);
    const pending = await oauth.beginConsent(authorization);
    const safeClientName =
      sanitizeUntrustedText(details.clientName, { multiline: false }).trim().slice(0, 120) || 'Unknown client';
    const loopbackWarning = details.redirectIsLoopback
      ? '<p class="warn"><strong>安全提醒：回调地址指向本机回环地址（loopback）。</strong>本机任意进程均可监听该端口，请仅在确认正在运行受信任的本地客户端时批准。</p>'
      : '';
    return page(
      '<h1>授权个人短信只读访问</h1><p>客户端：<strong>' +
        htmlEscape(safeClientName) +
        '</strong></p><p>回调地址：<code>' +
        htmlEscape(authorization.redirectUri) +
        '</code></p>' +
        loopbackWarning +
        (details.clientDomain
          ? '<p>客户端域名：' + htmlEscape(details.clientDomain) + '</p>'
          : '<p><small>客户端名称由对方声明，不是身份认证。</small></p>') +
        '<p>权限：<strong>sms:read</strong>（仅只读搜索与查阅已同步的个人短信，不能发送、修改或删除短信）。</p>' +
        '<p>仅在你刚刚主动发起连接时批准。请使用你自己设置的 <code>OWNER_LOGIN_SECRET</code>，<strong>不是写入密钥</strong>。</p>' +
        '<form method="post" action="/authorize"><input type="hidden" name="handle" value="' +
        htmlEscape(pending.handle) +
        '"><label>所有者密钥<input name="owner_secret" type="password" maxlength="256" autocomplete="current-password"></label><button name="decision" value="approve">批准只读访问</button><button class="secondary" name="decision" value="deny">拒绝</button></form>',
      pending.headers,
      200,
      formActionPolicy(authorization.redirectUri, env)
    );
  }
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { ...NO_STORE, Allow: 'GET, POST' } });
  if (request.headers.get('Origin') !== configuredOrigin(env)) return authError('跨站请求已拒绝。', 403);
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  if (!ct.startsWith('application/x-www-form-urlencoded')) return authError('无效表单。');
  const read = await readBoundedText(request, 8192);
  if (read.error) return authError(read.status === 413 ? '表单过大。' : undefined, read.status);
  const form = new URLSearchParams(read.text);
  const handle = form.get('handle');
  if (!handle || handle.length > 2048) return authError();
  if (form.get('decision') === 'deny') {
    const denied = await oauth.denyConsent(request, handle);
    if (!redirectAllowed(denied.request.redirectUri, env)) {
      return authError('此客户端回调地址未在允许列表内。', 403, denied.headers);
    }
    denied.headers.set('Cache-Control', 'no-store');
    denied.headers.set('Referrer-Policy', 'no-referrer');
    denied.headers.set('X-Content-Type-Options', 'nosniff');
    return new Response(null, { status: 302, headers: denied.headers });
  }
  if (form.get('decision') !== 'approve') {
    return authError('无效授权操作。', 400);
  }
  // Consume the single-use consent handle BEFORE checking owner_secret to prevent
  // 403-vs-400 secret-guessing oracles and brute-forcing against a single handle.
  const approved = await oauth.approveConsent(request, handle, { scope: [SCOPE] });
  if (!(await secretMatches(form.get('owner_secret'), env.OWNER_LOGIN_SECRET))) {
    return authError('所有者密钥错误。请返回客户端重新发起授权。', 403, approved.headers);
  }
  if (!redirectAllowed(approved.request.redirectUri, env) || approved.request.codeChallengeMethod !== 'S256') {
    return authError('此客户端无法授权。', 403, approved.headers);
  }
  const { redirectTo } = await oauth.completeAuthorization({
    request: approved.request,
    userId: OWNER,
    metadata: {},
    scope: [SCOPE],
    props: { owner: OWNER, epoch: env.AUTH_EPOCH || '1' },
  });
  approved.headers.set('Location', redirectTo);
  approved.headers.set('Cache-Control', 'no-store');
  approved.headers.set('Referrer-Policy', 'no-referrer');
  approved.headers.set('X-Content-Type-Options', 'nosniff');
  return new Response(null, { status: 302, headers: approved.headers });
}

async function handleIngest(request, env, isBatch) {
  if (request.method !== 'POST') {
    return new Response(null, { status: 405, headers: { ...NO_STORE, Allow: 'POST' } });
  }
  if (!isValidSecret(env.INGEST_SECRET)) {
    return Response.json({ error: 'ingest_not_configured' }, { status: 503, headers: NO_STORE });
  }
  if (secretsAreIdentical(env)) {
    return Response.json({ error: 'secrets_must_be_distinct' }, { status: 503, headers: NO_STORE });
  }
  const token = extractIngestToken(request);
  if (!(await secretMatches(token, env.INGEST_SECRET))) {
    return Response.json({ error: 'unauthorized' }, { status: 401, headers: NO_STORE });
  }

  const maxBytes = isBatch ? 1048576 : 65536;
  const read = await readBoundedText(request, maxBytes);
  if (read.error) {
    return Response.json({ error: read.error }, { status: read.status, headers: NO_STORE });
  }

  let payload;
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  try {
    if (ct.startsWith('application/x-www-form-urlencoded')) {
      payload = Object.fromEntries(new URLSearchParams(read.text).entries());
    } else {
      payload = JSON.parse(read.text);
    }
  } catch {
    return Response.json({ error: 'invalid_json' }, { status: 400, headers: NO_STORE });
  }

  const items = isBatch ? (Array.isArray(payload) ? payload : payload?.messages) : [payload];
  if (!Array.isArray(items) || items.length === 0) {
    return Response.json({ error: 'messages_required' }, { status: 400, headers: NO_STORE });
  }
  if (isBatch && items.length > 200) {
    return Response.json({ error: 'batch_too_large', max_items: 200 }, { status: 413, headers: NO_STORE });
  }

  const filterOtp = env.FILTER_OTP !== 'false';
  const defaultTzOffsetMinutes = getTzOffsetMinutes(env);
  try {
    const result = await ingestMessages(env.SMS_DB, items, {
      filterOtp,
      defaultSource: isBatch ? 'mac_chat_db' : 'ios_shortcut',
      defaultTzOffsetMinutes,
    });
    return Response.json({ ok: true, filter_otp: filterOtp, ...result }, { status: 200, headers: NO_STORE });
  } catch (e) {
    return Response.json(
      { error: e instanceof SmsError ? e.message : 'ingest_failed' },
      { status: e instanceof SmsError ? 503 : 500, headers: NO_STORE }
    );
  }
}

async function handleWebdavSync(request, env) {
  if (request.method !== 'POST') {
    return new Response(null, { status: 405, headers: { ...NO_STORE, Allow: 'POST' } });
  }
  if (!isValidSecret(env.INGEST_SECRET)) {
    return Response.json({ error: 'ingest_not_configured' }, { status: 503, headers: NO_STORE });
  }
  if (secretsAreIdentical(env)) {
    return Response.json({ error: 'secrets_must_be_distinct' }, { status: 503, headers: NO_STORE });
  }
  const token = extractIngestToken(request);
  if (!(await secretMatches(token, env.INGEST_SECRET))) {
    return Response.json({ error: 'unauthorized' }, { status: 401, headers: NO_STORE });
  }
  if (!isWebdavConfigured(env)) {
    return Response.json({ error: 'webdav_not_configured' }, { status: 503, headers: NO_STORE });
  }
  const result = await drainWebdavInbox(env);
  const status = result.error ? 502 : 200;
  return Response.json({ ok: !result.error, ...result }, { status, headers: NO_STORE });
}

const publicHandler = {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === '/health' && request.method === 'GET') {
      return Response.json(
        { status: 'ok', version: VERSION, mode: 'read-only-mcp' },
        { headers: NO_STORE }
      );
    }
    if (path === '/ingest') return handleIngest(request, env, false);
    if (path === '/ingest/batch') return handleIngest(request, env, true);
    if (path === '/ingest/sync-webdav') return handleWebdavSync(request, env);
    if (path === '/authorize') {
      try {
        return await consent(request, env);
      } catch {
        return authError();
      }
    }
    if (path === '/' && request.method === 'GET') {
      return new Response('Private SMS MCP. Connect through an OAuth-capable MCP client at /mcp.', { headers: NO_STORE });
    }
    return new Response('Not found', { status: 404, headers: NO_STORE });
  },
};

const apiHandler = {
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname !== '/mcp') return new Response('Not found', { status: 404, headers: NO_STORE });
    if (ctx.props?.epoch !== (env.AUTH_EPOCH || '1')) {
      const origin = configuredOrigin(env) || new URL(request.url).origin;
      return new Response('Unauthorized', {
        status: 401,
        headers: {
          ...NO_STORE,
          'WWW-Authenticate': `Bearer realm="OAuth", error="invalid_token", resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
        },
      });
    }
    if (!authorized(ctx, env)) return new Response('Forbidden', { status: 403, headers: NO_STORE });
    if (!apiOriginAllowed(request, env)) return new Response('Forbidden origin', { status: 403, headers: NO_STORE });
    try {
      return await handleMcp(request, env);
    } catch {
      return new Response('MCP request failed safely', { status: 500, headers: NO_STORE });
    }
  },
};

async function checkRateLimit(request, env, pathname) {
  if (request.method === 'OPTIONS') return null;
  const ip = normalizeRateLimitIp(request.headers.get('CF-Connecting-IP'));
  if (pathname === '/oauth/register' && env.OAUTH_REGISTER_LIMITER) {
    const perIp = await env.OAUTH_REGISTER_LIMITER.limit({ key: 'sms:register:' + ip });
    if (!perIp.success) {
      return Response.json(
        { error: 'too_many_requests', error_description: 'Too many client registration requests. Retry after 60 seconds.' },
        { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
      );
    }
    if (request.method === 'POST') {
      const globalBucket = await env.OAUTH_REGISTER_LIMITER.limit({ key: 'sms:register:global' });
      if (!globalBucket.success) {
        return Response.json(
          { error: 'too_many_requests', error_description: 'Too many client registration requests. Retry after 60 seconds.' },
          { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
        );
      }
    }
  }
  if (pathname === '/authorize' && env.OAUTH_AUTHORIZE_LIMITER) {
    const perIp = await env.OAUTH_AUTHORIZE_LIMITER.limit({ key: 'sms:authorize:' + ip });
    if (!perIp.success) {
      return page('<h1>请求过于频繁</h1><p>授权请求次数过多，请 60 秒后重试。</p>', new Headers({ 'Retry-After': '60' }), 429);
    }
    if (request.method === 'POST') {
      const globalBucket = await env.OAUTH_AUTHORIZE_LIMITER.limit({ key: 'sms:authorize-post:global' });
      if (!globalBucket.success) {
        return page('<h1>请求过于频繁</h1><p>授权请求次数过多，请 60 秒后重试。</p>', new Headers({ 'Retry-After': '60' }), 429);
      }
    }
  }
  if (pathname === '/oauth/token' && env.OAUTH_TOKEN_LIMITER) {
    const { success } = await env.OAUTH_TOKEN_LIMITER.limit({ key: 'sms:token:' + ip });
    if (!success) {
      return Response.json(
        { error: 'too_many_requests', error_description: 'Too many token requests. Retry after 60 seconds.' },
        { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
      );
    }
  }
  if (pathname === '/mcp' && env.MCP_LIMITER) {
    const { success } = await env.MCP_LIMITER.limit({ key: 'sms:mcp:' + ip });
    if (!success) {
      return Response.json(
        { error: 'too_many_requests', error_description: 'Too many MCP requests. Retry after 60 seconds.' },
        { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
      );
    }
  }
  if ((pathname === '/ingest' || pathname === '/ingest/batch' || pathname === '/ingest/sync-webdav') && env.INGEST_LIMITER) {
    const { success } = await env.INGEST_LIMITER.limit({ key: 'sms:ingest:' + ip });
    if (!success) {
      return Response.json(
        { error: 'too_many_requests', error_description: 'Too many ingest requests. Retry after 60 seconds.' },
        { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
      );
    }
  }
  return null;
}

export default {
  async fetch(request, env, ctx) {
    const origin = configuredOrigin(env);
    const reqUrl = new URL(request.url);
    if (!origin || reqUrl.origin !== origin || !env.OAUTH_KV) {
      return new Response('Service not configured for this origin', { status: 503, headers: NO_STORE });
    }
    const limited = await checkRateLimit(request, env, reqUrl.pathname);
    if (limited) return limited;
    const provider = new OAuthProvider({
      apiRoute: '/mcp',
      apiHandler,
      defaultHandler: publicHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: [SCOPE],
      requiredScopes: [SCOPE],
      resourceMetadata: { resource: origin + '/mcp', authorization_servers: [origin] },
      accessTokenTTL: 3600,
      refreshTokenTTL: 2592000,
      clientRegistrationTTL: 7776000,
      clientIdMetadataDocumentEnabled: false,
      onError: () => {},
      clientRegistrationCallback: async ({ clientMetadata, request: regRequest }) => {
        let rawText;
        try {
          rawText = await regRequest.text();
        } catch {
          return { code: 'invalid_client_metadata', status: 400, description: 'Redirect URI or client metadata not allowed' };
        }
        if (new TextEncoder().encode(rawText).byteLength > 4096) {
          return { code: 'invalid_client_metadata', status: 400, description: 'Redirect URI or client metadata not allowed' };
        }
        const redirectUris = clientMetadata?.redirect_uris;
        if (!Array.isArray(redirectUris) || redirectUris.length < 1 || redirectUris.length > 5) {
          return { code: 'invalid_client_metadata', status: 400, description: 'Redirect URI or client metadata not allowed' };
        }
        for (const uri of redirectUris) {
          if (typeof uri !== 'string' || !redirectAllowed(uri, env)) {
            return { code: 'invalid_client_metadata', status: 400, description: 'Redirect URI or client metadata not allowed' };
          }
        }
        if (clientMetadata?.client_name !== undefined) {
          if (typeof clientMetadata.client_name !== 'string' || clientMetadata.client_name.length > 120) {
            return { code: 'invalid_client_metadata', status: 400, description: 'Redirect URI or client metadata not allowed' };
          }
        }
      },
      tokenExchangeCallback: async (options) => {
        const expectedEpoch = options.env?.AUTH_EPOCH || '1';
        if (options.props?.owner !== OWNER || options.props?.epoch !== expectedEpoch) {
          throw new OAuthError('invalid_grant', { description: 'Authorization epoch revoked' });
        }
      },
    });
    return provider.fetch(request, env, ctx);
  },
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(drainWebdavInbox(env));
  },
};
