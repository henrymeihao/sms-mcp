import { OAuthProvider } from '@cloudflare/workers-oauth-provider';
import { timingSafeEqual } from 'node:crypto';
import { handleMcp } from './mcp.js';
import { ingestMessages, SmsError } from './store.js';

const SCOPE = 'sms:read';
const OWNER = 'sms-owner';
const VERSION = '0.1.0';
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

function redirectAllowed(uri, env) {
  try {
    const url = new URL(uri);
    const allowed = (env.ALLOWED_REDIRECT_ORIGINS || 'https://chatgpt.com,https://chat.openai.com')
      .split(',')
      .map(s => s.trim());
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
  const origins = (env.ALLOWED_MCP_ORIGINS || 'https://chatgpt.com,https://chat.openai.com')
    .split(',')
    .map(s => s.trim());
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

async function secretMatches(candidate, secret) {
  if (
    typeof candidate !== 'string' ||
    candidate.length > 256 ||
    typeof secret !== 'string' ||
    secret.length < 32 ||
    secret.length > 256
  ) {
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
  for (const raw of (env.ALLOWED_REDIRECT_ORIGINS || 'https://chatgpt.com,https://chat.openai.com').split(',')) {
    try {
      const u = new URL(raw.trim());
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
    '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SMS MCP · 授权</title><style>body{font:16px system-ui,sans-serif;background:#f6f8fa;color:#182230;max-width:540px;margin:10vh auto;padding:24px}main{background:white;padding:26px;border-radius:16px;border:1px solid #dde1e7}h1{font-size:24px;margin-top:0}label{display:block;margin:18px 0}input[type=password]{display:block;width:100%;box-sizing:border-box;padding:12px;margin:8px 0;border:1px solid #a0a8b3;border-radius:6px}button{padding:10px 18px;border:0;border-radius:7px;cursor:pointer;margin-right:8px;background:#12664f;color:white}button.secondary{background:#e6e8ec;color:#222}code{overflow-wrap:anywhere}small{color:#555}</style><main>' +
      text +
      '</main></html>',
    { headers, status }
  );
}

function authError(message = '请求无效或已过期。请返回客户端重新发起连接。', status = 400) {
  return page('<h1>未授权</h1><p>' + htmlEscape(message) + '</p>', new Headers(), status);
}

async function consent(request, env) {
  const oauth = env.OAUTH_PROVIDER;
  if (!env.OWNER_LOGIN_SECRET || env.OWNER_LOGIN_SECRET.length < 32) {
    return authError('尚未设置所有者登录密钥。', 503);
  }
  if (request.method === 'GET') {
    const authorization = await oauth.parseAuthRequest(request);
    if (!redirectAllowed(authorization.redirectUri, env)) return authError('此客户端回调地址未在允许列表内。', 403);
    if (authorization.codeChallengeMethod !== 'S256' || !authorization.codeChallenge) return authError('客户端必须支持 PKCE S256。', 400);
    if (authorization.scope.some(x => x !== SCOPE && x !== 'offline_access')) return authError('不支持请求中的额外权限。', 400);
    const details = await oauth.describeConsent(authorization);
    const pending = await oauth.beginConsent(authorization);
    return page(
      '<h1>授权个人短信只读访问</h1><p>客户端：<strong>' +
        htmlEscape(details.clientName) +
        '</strong></p><p>回调地址：<code>' +
        htmlEscape(authorization.redirectUri) +
        '</code></p>' +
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
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'GET, POST' } });
  if (request.headers.get('Origin') !== configuredOrigin(env)) return authError('跨站请求已拒绝。', 403);
  if (!request.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded')) return authError('无效表单。');
  const read = await readBoundedText(request, 8192);
  if (read.error) return authError(read.status === 413 ? '表单过大。' : undefined, read.status);
  const form = new URLSearchParams(read.text);
  const handle = form.get('handle');
  if (!handle || handle.length > 2048) return authError();
  if (form.get('decision') === 'deny') {
    const denied = await oauth.denyConsent(request, handle);
    return new Response(null, { status: 302, headers: denied.headers });
  }
  if (form.get('decision') !== 'approve' || !(await secretMatches(form.get('owner_secret'), env.OWNER_LOGIN_SECRET))) {
    return authError('所有者密钥错误。请返回客户端重新发起授权。', 403);
  }
  const approved = await oauth.approveConsent(request, handle, { scope: [SCOPE] });
  if (!redirectAllowed(approved.request.redirectUri, env) || approved.request.codeChallengeMethod !== 'S256') {
    return authError('此客户端无法授权。', 403);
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
  return new Response(null, { status: 302, headers: approved.headers });
}

async function handleIngest(request, env, isBatch) {
  if (request.method !== 'POST') {
    return new Response(null, { status: 405, headers: { ...NO_STORE, Allow: 'POST' } });
  }
  if (!env.INGEST_SECRET || env.INGEST_SECRET.length < 32) {
    return Response.json({ error: 'ingest_not_configured' }, { status: 503, headers: NO_STORE });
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
  const defaultTzOffsetMinutes = Number(env.DEFAULT_TZ_OFFSET_MINUTES ?? '0') || 0;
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

const publicHandler = {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === '/health' && request.method === 'GET') {
      return Response.json(
        { status: 'ok', version: VERSION, mode: 'read-only-mcp', filter_otp: env.FILTER_OTP !== 'false' },
        { headers: NO_STORE }
      );
    }
    if (path === '/ingest') return handleIngest(request, env, false);
    if (path === '/ingest/batch') return handleIngest(request, env, true);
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
  const ip = request.headers.get('CF-Connecting-IP')?.trim() || 'unknown';
  if (pathname === '/oauth/register' && env.OAUTH_REGISTER_LIMITER) {
    const { success } = await env.OAUTH_REGISTER_LIMITER.limit({ key: 'sms:register:' + ip });
    if (!success) {
      return Response.json(
        { error: 'too_many_requests', error_description: 'Too many client registration requests. Retry after 60 seconds.' },
        { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
      );
    }
  }
  if (pathname === '/authorize' && env.OAUTH_AUTHORIZE_LIMITER) {
    const { success } = await env.OAUTH_AUTHORIZE_LIMITER.limit({ key: 'sms:authorize:' + ip });
    if (!success) {
      return page('<h1>请求过于频繁</h1><p>授权请求次数过多，请 60 秒后重试。</p>', new Headers({ 'Retry-After': '60' }), 429);
    }
  }
  if ((pathname === '/ingest' || pathname === '/ingest/batch') && env.INGEST_LIMITER) {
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
    });
    return provider.fetch(request, env, ctx);
  },
};
