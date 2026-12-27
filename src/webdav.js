// WebDAV inbox queue poller for mainland China VPN-free iPhone Shortcut sync
// (e.g. Jianguoyun / Nutstore WebDAV). Reads individual JSON files from a
// dedicated inbox directory, ingests them via ingestMessages(), and deletes
// processed files to keep the queue small and avoid retaining sensitive SMS.

import { getTzOffsetMinutes } from './normalize.js';
import { ingestMessages } from './store.js';

const DEFAULT_WEBDAV_BASE_URL = 'https://dav.jianguoyun.com/dav';
const DEFAULT_MAX_FILES_PER_RUN = 20; // 1 PROPFIND + 20 * (GET + DELETE) = 41 subrequests (<= 50 CF free limit)
const MAX_ALLOWED_FILES_PER_RUN = 24;
const MAX_PROPFIND_BYTES = 2 * 1024 * 1024;
const MAX_FILE_BYTES = 65536;
const MAX_ITEMS_PER_FILE = 200;
const REQUEST_TIMEOUT_MS = 15000;
const POISON_DELETE_GRACE_MS = 60_000;
const MIN_VALID_MS = 946684800000; // 2000-01-01
const MAX_VALID_MS = 4102444800000; // 2100-01-01

const PROPFIND_BODY =
  '<?xml version="1.0" encoding="utf-8"?>' +
  '<d:propfind xmlns:d="DAV:">' +
  '<d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/></d:prop>' +
  '</d:propfind>';

export function isWebdavConfigured(env) {
  return Boolean(
    typeof env?.WEBDAV_INBOX_DIR === 'string' && env.WEBDAV_INBOX_DIR.trim() &&
    typeof env?.WEBDAV_USERNAME === 'string' && env.WEBDAV_USERNAME.trim() &&
    typeof env?.WEBDAV_PASSWORD === 'string' && env.WEBDAV_PASSWORD.length > 0
  );
}

export function resolveInboxConfig(env) {
  const rawBase = typeof env?.WEBDAV_BASE_URL === 'string' && env.WEBDAV_BASE_URL.trim()
    ? env.WEBDAV_BASE_URL.trim()
    : DEFAULT_WEBDAV_BASE_URL;

  let baseUrl;
  try {
    baseUrl = new URL(rawBase);
  } catch {
    throw new Error('Invalid WEBDAV_BASE_URL.');
  }
  if (
    baseUrl.protocol !== 'https:' ||
    baseUrl.username ||
    baseUrl.password ||
    baseUrl.search ||
    baseUrl.hash
  ) {
    throw new Error('WEBDAV_BASE_URL must be an HTTPS URL without credentials, query, or fragment.');
  }

  const rawDir = String(env?.WEBDAV_INBOX_DIR ?? '').trim().replace(/^\/+|\/+$/g, '');
  if (!rawDir || rawDir.length > 512) {
    throw new Error('Invalid WEBDAV_INBOX_DIR.');
  }
  const parts = rawDir.split('/');
  if (
    parts.some(
      seg =>
        !seg ||
        seg === '.' ||
        seg === '..' ||
        seg.startsWith('.') ||
        /[\\%?#\x00-\x1f\x7f-\x9f]/.test(seg)
    )
  ) {
    throw new Error('WEBDAV_INBOX_DIR contains unsafe path segments.');
  }

  const cleanBase = baseUrl.toString().replace(/\/+$/, '');
  const inboxUrl = cleanBase + '/' + parts.map(encodeURIComponent).join('/') + '/';
  const inboxParsed = new URL(inboxUrl);
  return {
    inboxUrl,
    origin: inboxParsed.origin,
    basePath: decodeURIComponent(inboxParsed.pathname),
  };
}

function buildBasicAuth(env) {
  const bytes = new TextEncoder().encode(`${env.WEBDAV_USERNAME}:${env.WEBDAV_PASSWORD}`);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return `Basic ${btoa(binary)}`;
}

async function readBoundedResponseText(response, maxBytes) {
  const declared = Number(response.headers.get('content-length') || '0');
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel();
    return { error: 'too_large' };
  }
  const reader = response.body?.getReader();
  if (!reader) return { text: '' };
  let total = 0;
  const chunks = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { error: 'too_large' };
      }
      chunks.push(value);
    }
  } catch {
    return { error: 'read_failed' };
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(merged) };
}

function decodeXmlEntities(text) {
  return String(text ?? '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (_, entity) => {
      switch (entity) {
        case 'amp': return '&';
        case 'lt': return '<';
        case 'gt': return '>';
        case 'quot': return '"';
        case 'apos': return "'";
        default: {
          const code = entity.startsWith('#x')
            ? parseInt(entity.slice(2), 16)
            : parseInt(entity.slice(1), 10);
          return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
            ? String.fromCodePoint(code)
            : '';
        }
      }
    });
}

function extractFirstTagInner(xml, localName) {
  const re = new RegExp(
    `<(?:[A-Za-z_][\\w.-]*:)?${localName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/(?:[A-Za-z_][\\w.-]*:)?${localName}>`,
    'i'
  );
  const m = xml.match(re);
  return m ? m[1] : null;
}

function extractFirstTagText(xml, localName) {
  const inner = extractFirstTagInner(xml, localName);
  return inner === null ? null : decodeXmlEntities(inner).trim();
}

function extractTagBlocks(xml, localName) {
  const re = new RegExp(
    `<(?:[A-Za-z_][\\w.-]*:)?${localName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/(?:[A-Za-z_][\\w.-]*:)?${localName}>`,
    'gi'
  );
  const blocks = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    blocks.push(m[1]);
  }
  return blocks;
}

function parseHttpDateMs(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const ms = Date.parse(raw.trim());
  if (!Number.isFinite(ms) || ms < MIN_VALID_MS || ms > MAX_VALID_MS) return null;
  return ms;
}

function isSafeFilename(name) {
  if (!name || name.length > 255) return false;
  if (name.startsWith('.') || name === '..') return false;
  if (name.includes('/') || name.includes('\\') || /[\x00-\x1f\x7f-\x9f]/.test(name)) return false;
  return /\.json$/i.test(name);
}

export function parseWebdavInboxXml(xml, inboxConfig) {
  if (typeof xml !== 'string' || !xml.trim()) {
    throw new Error('WebDAV returned empty directory XML.');
  }
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
    throw new Error('WebDAV returned unsafe XML.');
  }
  if (!/<(?:[A-Za-z_][\w.-]*:)?multistatus(?:\s|>)/i.test(xml)) {
    throw new Error('WebDAV returned unexpected directory response.');
  }

  const responses = extractTagBlocks(xml, 'response');
  const entries = [];
  const seen = new Set();

  for (const block of responses) {
    const rawHref = extractFirstTagText(block, 'href');
    if (!rawHref) continue;

    let name;
    try {
      const hrefUrl = new URL(rawHref, inboxConfig.inboxUrl);
      if (hrefUrl.origin !== inboxConfig.origin) continue;
      const decodedPath = decodeURIComponent(hrefUrl.pathname);
      if (!decodedPath.startsWith(inboxConfig.basePath)) continue;
      const rel = decodedPath.slice(inboxConfig.basePath.length).replace(/\/+$/, '');
      if (!rel || rel.includes('/')) continue; // skip self directory and nested paths
      if (!isSafeFilename(rel)) continue;
      name = rel;
    } catch {
      continue;
    }

    if (seen.has(name)) continue;

    const propstats = extractTagBlocks(block, 'propstat');
    const okPropstat = propstats.find(ps => {
      const status = extractFirstTagText(ps, 'status') || '';
      return /\s200\s/.test(status);
    });
    if (!okPropstat) continue;

    const prop = extractFirstTagInner(okPropstat, 'prop') ?? okPropstat;
    const resourceType = extractFirstTagInner(prop, 'resourcetype') || '';
    if (/<(?:[A-Za-z_][\w.-]*:)?collection(?:\s|\/|>)/i.test(resourceType)) continue;

    const sizeRaw = extractFirstTagText(prop, 'getcontentlength');
    const sizeNum = sizeRaw !== null && sizeRaw !== '' ? Number(sizeRaw) : null;
    const bytes = Number.isFinite(sizeNum) && sizeNum >= 0 ? Math.trunc(sizeNum) : null;
    const lastModified = extractFirstTagText(prop, 'getlastmodified');
    const lastModifiedMs = parseHttpDateMs(lastModified);
    const etag = extractFirstTagText(prop, 'getetag');

    seen.add(name);
    entries.push({
      name,
      url: inboxConfig.inboxUrl + encodeURIComponent(name),
      bytes,
      lastModified,
      lastModifiedMs,
      etag,
    });
  }

  entries.sort((a, b) => {
    const aMs = a.lastModifiedMs ?? Number.MAX_SAFE_INTEGER;
    const bMs = b.lastModifiedMs ?? Number.MAX_SAFE_INTEGER;
    if (aMs !== bMs) return aMs - bMs;
    return a.name.localeCompare(b.name);
  });

  return entries;
}

function getMaxFilesPerRun(env, override) {
  const raw = Number(override ?? env?.WEBDAV_MAX_FILES_PER_RUN ?? DEFAULT_MAX_FILES_PER_RUN);
  if (!Number.isFinite(raw)) return DEFAULT_MAX_FILES_PER_RUN;
  return Math.max(1, Math.min(MAX_ALLOWED_FILES_PER_RUN, Math.trunc(raw)));
}

function shouldDeletePoisonFile(lastModifiedMs, nowMs) {
  if (lastModifiedMs === null) return true;
  return nowMs - lastModifiedMs >= POISON_DELETE_GRACE_MS;
}

async function webdavRequest(url, init, authHeader, fetcher) {
  return fetcher(url, {
    ...init,
    redirect: 'manual',
    cache: 'no-store',
    headers: {
      ...(init.headers || {}),
      Authorization: authHeader,
    },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
}

async function deleteWebdavFile(url, authHeader, fetcher) {
  try {
    const resp = await webdavRequest(url, { method: 'DELETE' }, authHeader, fetcher);
    await resp.body?.cancel();
    return resp.ok || resp.status === 404;
  } catch {
    return false;
  }
}

export async function drainWebdavInbox(env, options = {}) {
  const summary = {
    configured: false,
    scanned: 0,
    processed: 0,
    inserted: 0,
    updated: 0,
    skipped_duplicate: 0,
    skipped_otp: 0,
    rejected: 0,
    deleted: 0,
    deferred: 0,
    failed: 0,
    remaining: 0,
  };

  if (!isWebdavConfigured(env)) {
    return summary;
  }
  summary.configured = true;

  let inboxConfig;
  try {
    inboxConfig = resolveInboxConfig(env);
  } catch (err) {
    return { ...summary, error: err instanceof Error ? err.message : 'invalid_webdav_config' };
  }

  const fetcher = options.fetcher || fetch;
  const nowMs = Number.isFinite(options.nowMs) ? Math.trunc(options.nowMs) : Date.now();
  const maxFiles = getMaxFilesPerRun(env, options.maxFiles);
  const authHeader = buildBasicAuth(env);
  const filterOtp = env.FILTER_OTP !== 'false';
  const defaultTzOffsetMinutes = getTzOffsetMinutes(env);

  let propfindResp;
  try {
    propfindResp = await webdavRequest(
      inboxConfig.inboxUrl,
      {
        method: 'PROPFIND',
        headers: {
          Depth: '1',
          'Content-Type': 'application/xml; charset=utf-8',
        },
        body: PROPFIND_BODY,
      },
      authHeader,
      fetcher
    );
  } catch {
    return { ...summary, error: 'webdav_network_error' };
  }

  if (propfindResp.status === 404) {
    await propfindResp.body?.cancel();
    return { ...summary, error: 'inbox_not_found', status: 404 };
  }
  if (!propfindResp.ok && propfindResp.status !== 207) {
    await propfindResp.body?.cancel();
    return { ...summary, error: 'webdav_propfind_failed', status: propfindResp.status };
  }

  const propfindRead = await readBoundedResponseText(propfindResp, MAX_PROPFIND_BYTES);
  if (propfindRead.error) {
    return { ...summary, error: 'webdav_propfind_' + propfindRead.error };
  }

  let entries;
  try {
    entries = parseWebdavInboxXml(propfindRead.text, inboxConfig);
  } catch {
    return { ...summary, error: 'webdav_invalid_xml' };
  }

  summary.scanned = entries.length;
  const batch = entries.slice(0, maxFiles);
  summary.remaining = Math.max(0, entries.length - batch.length);

  for (const entry of batch) {
    // Reject oversized files without downloading them
    if (entry.bytes !== null && entry.bytes > MAX_FILE_BYTES) {
      summary.rejected++;
      if (shouldDeletePoisonFile(entry.lastModifiedMs, nowMs)) {
        if (await deleteWebdavFile(entry.url, authHeader, fetcher)) {
          summary.deleted++;
        } else {
          summary.failed++;
        }
      } else {
        summary.deferred++;
      }
      continue;
    }

    let getResp;
    try {
      getResp = await webdavRequest(entry.url, { method: 'GET' }, authHeader, fetcher);
    } catch {
      summary.failed++;
      break;
    }

    if (getResp.status === 404) {
      await getResp.body?.cancel();
      continue;
    }
    if (!getResp.ok) {
      await getResp.body?.cancel();
      summary.failed++;
      if (getResp.status === 401 || getResp.status === 403 || getResp.status === 429 || getResp.status >= 500) {
        summary.error = 'webdav_get_failed';
        summary.status = getResp.status;
        break;
      }
      continue;
    }

    const headerLastModMs = parseHttpDateMs(getResp.headers.get('last-modified'));
    const fallbackSentAtMs = headerLastModMs ?? entry.lastModifiedMs ?? nowMs;

    const read = await readBoundedResponseText(getResp, MAX_FILE_BYTES);
    if (read.error) {
      if (read.error === 'too_large') {
        summary.rejected++;
        if (shouldDeletePoisonFile(headerLastModMs ?? entry.lastModifiedMs, nowMs)) {
          if (await deleteWebdavFile(entry.url, authHeader, fetcher)) {
            summary.deleted++;
          } else {
            summary.failed++;
          }
        } else {
          summary.deferred++;
        }
      } else {
        summary.failed++;
      }
      continue;
    }

    let payload;
    try {
      payload = JSON.parse(read.text);
    } catch {
      if (shouldDeletePoisonFile(headerLastModMs ?? entry.lastModifiedMs, nowMs)) {
        summary.rejected++;
        if (await deleteWebdavFile(entry.url, authHeader, fetcher)) {
          summary.deleted++;
        } else {
          summary.failed++;
        }
      } else {
        summary.deferred++;
      }
      continue;
    }

    const rawItems = Array.isArray(payload)
      ? payload
      : Array.isArray(payload?.messages)
        ? payload.messages
        : payload && typeof payload === 'object'
          ? [payload]
          : [];

    if (rawItems.length === 0 || rawItems.length > MAX_ITEMS_PER_FILE) {
      summary.rejected++;
      if (shouldDeletePoisonFile(headerLastModMs ?? entry.lastModifiedMs, nowMs)) {
        if (await deleteWebdavFile(entry.url, authHeader, fetcher)) {
          summary.deleted++;
        } else {
          summary.failed++;
        }
      } else {
        summary.deferred++;
      }
      continue;
    }

    // Use WebDAV file Last-Modified as sent_at fallback so 5-min Cron delay doesn't skew timestamps.
    const items = rawItems.map(item => {
      if (!item || typeof item !== 'object') return item;
      const hasSentAt =
        (typeof item.sent_at === 'number' && Number.isFinite(item.sent_at)) ||
        (typeof item.sent_at === 'string' && item.sent_at.trim().length > 0);
      if (hasSentAt) return item;
      return { ...item, sent_at: fallbackSentAtMs };
    });

    let ingestResult;
    try {
      ingestResult = await ingestMessages(env.SMS_DB, items, {
        filterOtp,
        defaultSource: 'ios_shortcut',
        defaultTzOffsetMinutes,
        nowMs,
      });
    } catch {
      // Transient D1 error: keep file on WebDAV so next Cron run retries safely.
      summary.failed++;
      summary.error = 'ingest_failed';
      break;
    }

    summary.processed++;
    summary.inserted += ingestResult.inserted;
    summary.updated += ingestResult.updated;
    summary.skipped_duplicate += ingestResult.skipped_duplicate;
    summary.skipped_otp += ingestResult.skipped_otp;
    summary.rejected += ingestResult.rejected;

    if (await deleteWebdavFile(entry.url, authHeader, fetcher)) {
      summary.deleted++;
    } else {
      summary.failed++;
    }
  }

  return summary;
}
