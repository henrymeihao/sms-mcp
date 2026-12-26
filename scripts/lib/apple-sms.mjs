// Shared read-only Apple Messages SQLite reader (macOS chat.db & iPhone backup sms.db).
// Uses Node 24 built-in node:sqlite (zero native npm dependencies).
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, closeSync, copyFileSync, existsSync, mkdtempSync, openSync, readSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dateBoundaryToMs, extractSignature, isOtpMessage, normalizeBody, normalizeSender } from '../../src/normalize.js';

const APPLE_EPOCH_MS = Date.UTC(2001, 0, 1, 0, 0, 0, 0);
const NSSTRING_MARKER = Buffer.from('NSString', 'ascii');
const NSSTRING_START_MARKER = Buffer.from([0x01, 0x2b]);
const SQLITE_HEADER = Buffer.from('SQLite format 3\0', 'ascii');
const MAX_ATTRIBUTED_BYTES = 65536;
const DEFAULT_MAX_BATCH_BYTES = 750_000;
const UPLOAD_TIMEOUT_MS = 30_000;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Verify a SQLite database starts with the 16-byte SQLite header without reading the full file.
 */
export function assertSqliteHeader(dbPath, errorMessage) {
  if (!existsSync(dbPath)) {
    throw new Error(`Database file not found: ${dbPath}`);
  }
  const buf = Buffer.alloc(16);
  const fd = openSync(dbPath, 'r');
  let bytesRead = 0;
  try {
    bytesRead = readSync(fd, buf, 0, 16, 0);
  } finally {
    closeSync(fd);
  }
  if (bytesRead < 16 || !buf.equals(SQLITE_HEADER)) {
    throw new Error(
      errorMessage ||
        `File does not appear to be an unencrypted SQLite database (invalid 16-byte header): ${dbPath}`
    );
  }
}

/**
 * Strictly validate --since CLI date argument (YYYY-MM-DD or ISO-8601 with timezone).
 * Throws on malformed or impossible calendar dates instead of silently disabling the filter.
 */
export function parseSinceArg(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value !== 'string') {
    throw new Error(`Invalid --since value: expected YYYY-MM-DD or ISO-8601 timestamp.`);
  }
  const raw = value.trim();
  const ms = dateBoundaryToMs(raw, 'start', 0);
  if (ms === null) {
    throw new Error(`Invalid --since date "${raw}". Use YYYY-MM-DD or ISO-8601 with timezone (e.g. 2025-01-01).`);
  }
  return new Date(ms).toISOString();
}

/**
 * Decode Apple's streamtyped NSAttributedString binary blob (macOS 13+ / iOS 16+).
 */
export function decodeAttributedBody(blob) {
  if (!blob) return '';
  const buf = Buffer.isBuffer(blob) ? blob : Buffer.from(blob);
  const idx = buf.indexOf(NSSTRING_MARKER);
  if (idx === -1) return '';

  const searchStart = idx + NSSTRING_MARKER.length;
  // Prefer the exact [0x01, 0x2b] preamble marker after NSString; fall back to 0x2b.
  let pos = -1;
  const pairPos = buf.indexOf(NSSTRING_START_MARKER, searchStart);
  if (pairPos !== -1 && pairPos - idx <= 40) {
    pos = pairPos + 2;
  } else {
    const plusPos = buf.indexOf(0x2b, searchStart);
    if (plusPos === -1 || plusPos - idx > 40) return '';
    pos = plusPos + 1;
  }
  if (pos >= buf.length) return '';

  const lenByte = buf[pos];
  let byteLen = 0;
  let dataStart = 0;

  if (lenByte < 0x80) {
    byteLen = lenByte;
    dataStart = pos + 1;
  } else if (lenByte === 0x81) {
    if (pos + 3 > buf.length) return '';
    byteLen = buf.readUInt16LE(pos + 1);
    dataStart = pos + 3;
  } else if (lenByte === 0x82) {
    if (pos + 5 > buf.length) return '';
    byteLen = buf.readUInt32LE(pos + 1);
    dataStart = pos + 5;
  } else if (lenByte === 0x83) {
    if (pos + 9 > buf.length) return '';
    const bigLen = buf.readBigUInt64LE(pos + 1);
    if (bigLen > BigInt(MAX_ATTRIBUTED_BYTES)) return '';
    byteLen = Number(bigLen);
    dataStart = pos + 9;
  } else {
    return '';
  }

  if (byteLen <= 0 || byteLen > MAX_ATTRIBUTED_BYTES || dataStart + byteLen > buf.length) return '';
  const decoded = buf.subarray(dataStart, dataStart + byteLen).toString('utf8');
  if (!decoded) return '';

  // Reject heavily corrupted UTF-8 decodes containing high replacement-character ratio.
  let replacementCount = 0;
  for (let i = 0; i < decoded.length; i++) {
    if (decoded.charCodeAt(i) === 0xfffd) replacementCount++;
  }
  if (replacementCount > 0 && (replacementCount / decoded.length > 0.1 || replacementCount >= 3)) {
    return '';
  }
  return decoded;
}

export function appleDateToIso(rawDate) {
  if (rawDate === null || rawDate === undefined || rawDate === '') return null;
  let offsetMs;
  if (typeof rawDate === 'bigint' || (typeof rawDate === 'string' && /^-?\d+$/.test(rawDate.trim()))) {
    const bi = typeof rawDate === 'bigint' ? rawDate : BigInt(rawDate.trim());
    if (bi === 0n) return null;
    const abs = bi < 0n ? -bi : bi;
    if (abs > 100_000_000_000_000n) {
      offsetMs = Number(bi / 1_000_000n); // nanoseconds (macOS 10.13+ / iOS 11+)
    } else if (abs > 100_000_000_000n) {
      offsetMs = Number(bi / 1_000n); // microseconds
    } else {
      offsetMs = Number(bi * 1_000n); // seconds (legacy iOS)
    }
  } else {
    const n = Number(rawDate);
    if (!Number.isFinite(n) || n === 0) return null;
    if (Math.abs(n) > 1e14) {
      offsetMs = Math.trunc(n / 1e6);
    } else if (Math.abs(n) > 1e11) {
      offsetMs = Math.trunc(n / 1e3);
    } else {
      offsetMs = Math.trunc(n * 1000);
    }
  }
  const ms = APPLE_EPOCH_MS + offsetMs;
  if (!Number.isFinite(ms) || ms < 946684800000 || ms > 4102444800000) return null;
  return { sent_at: new Date(ms).toISOString(), sent_at_ms: ms };
}

function mapService(raw) {
  if (!raw) return 'SMS';
  const s = String(raw).toLowerCase();
  if (s.includes('imessage')) return 'iMessage';
  if (s.includes('rcs')) return 'RCS';
  if (s.includes('sms')) return 'SMS';
  return 'unknown';
}

function isServiceSender(sender, signature) {
  if (signature) return true;
  // Short commercial service codes (e.g. 95583, 10086, 1069xxxx)
  const digits = String(sender || '').replace(/^\+86/, '');
  if (/^(?:95\d{3,4}|100\d{2}|106\d{5,15}|123\d{2,5})$/.test(digits)) return true;
  return false;
}

/**
 * Copy SQLite DB (+ WAL if present, never -shm) into a private 0o700 temp directory so we never
 * lock or touch Apple's live Messages database, with guaranteed signal/exit cleanup.
 */
export function openReadOnlySnapshot(dbPath) {
  if (!existsSync(dbPath)) {
    throw new Error(`Database file not found: ${dbPath}`);
  }
  const tempDir = mkdtempSync(join(tmpdir(), 'sms-mcp-db-'));
  let db = null;
  let cleaned = false;

  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    process.off('exit', onExit);
    process.off('SIGINT', onSigInt);
    process.off('SIGTERM', onSigTerm);
    if (db) {
      try { db.close(); } catch {}
      db = null;
    }
    try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
  };

  const onExit = () => cleanup();
  const onSigInt = () => { cleanup(); process.exit(130); };
  const onSigTerm = () => { cleanup(); process.exit(143); };

  process.on('exit', onExit);
  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);

  try {
    chmodSync(tempDir, 0o700);
    const targetDb = join(tempDir, 'messages.db');
    copyFileSync(dbPath, targetDb);
    try { chmodSync(targetDb, 0o600); } catch {}

    // Copy -wal if present (do NOT copy -shm; SQLite rebuilds shared memory safely on the isolated copy).
    const walPath = dbPath + '-wal';
    if (existsSync(walPath)) {
      try {
        copyFileSync(walPath, targetDb + '-wal');
        try { chmodSync(targetDb + '-wal', 0o600); } catch {}
      } catch {
        // Ignore if WAL disappeared between checks.
      }
    }

    // Open isolated temp copy so SQLite can cleanly recover WAL, then lock down to query_only.
    db = new DatabaseSync(targetDb);
    db.exec('PRAGMA query_only = ON;');
    return { db, tempDir, cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}

export function readAppleMessages(dbPath, options = {}) {
  const {
    source = 'mac_chat_db',
    sinceRowId = 0,
    sinceIso = null,
    includeOutbound = false,
    includeOtp = false,
    serviceOnly = false,
    limit = 0,
  } = options;

  let sinceMs = null;
  if (sinceIso !== null && sinceIso !== undefined && sinceIso !== '') {
    const normalizedSince = parseSinceArg(sinceIso);
    sinceMs = Date.parse(normalizedSince);
  }

  const { db, cleanup } = openReadOnlySnapshot(dbPath);
  try {
    const cols = new Set(db.prepare('PRAGMA table_info(message)').all().map(c => c.name));
    const hasAttributed = cols.has('attributedBody');
    const hasAssocType = cols.has('associated_message_type');
    const hasAttach = cols.has('cache_has_attachments');
    const hasGuid = cols.has('guid');
    const hasService = cols.has('service');

    const chatCols = new Set(db.prepare('PRAGMA table_info(chat)').all().map(c => c.name));
    const hasChatDisplayName = chatCols.has('display_name');
    const hasChatIdentifier = chatCols.has('chat_identifier');

    const sql = `
      SELECT
        m.ROWID AS rowid,
        ${hasGuid ? 'm.guid' : 'NULL'} AS guid,
        m.text AS text,
        ${hasAttributed ? 'm.attributedBody' : 'NULL'} AS attributedBody,
        CAST(m.date AS TEXT) AS date,
        m.is_from_me AS is_from_me,
        ${hasService ? 'm.service' : "'SMS'"} AS service,
        ${hasAttach ? 'm.cache_has_attachments' : '0'} AS has_attachments,
        ${hasAssocType ? 'm.associated_message_type' : '0'} AS assoc_type,
        h.id AS handle_id,
        ${hasChatIdentifier ? 'c.chat_identifier' : 'NULL'} AS chat_identifier,
        ${hasChatDisplayName ? 'c.display_name' : 'NULL'} AS chat_display_name
      FROM message m
      LEFT JOIN handle h ON m.handle_id = h.ROWID
      LEFT JOIN chat_message_join cmj ON cmj.message_id = m.ROWID
      LEFT JOIN chat c ON c.ROWID = cmj.chat_id
      WHERE m.ROWID > ?
      ORDER BY m.ROWID ASC
    `;

    const stmt = db.prepare(sql);
    const messages = [];
    const seenRowIds = new Set();
    let maxRowId = sinceRowId;
    const stats = {
      scanned: 0,
      kept: 0,
      skipped_empty: 0,
      skipped_reaction: 0,
      skipped_outbound: 0,
      skipped_before_since: 0,
      skipped_otp: 0,
      skipped_non_service: 0,
      decoded_attributed: 0,
    };

    for (const row of stmt.iterate(sinceRowId)) {
      const rowid = Number(row.rowid);
      if (rowid > maxRowId) maxRowId = rowid;
      if (seenRowIds.has(rowid)) continue; // guard multi-chat join duplicates
      seenRowIds.add(rowid);
      stats.scanned++;

      if (Number(row.assoc_type || 0) !== 0) {
        stats.skipped_reaction++;
        continue;
      }
      const isFromMe = Number(row.is_from_me || 0) === 1;
      if (isFromMe && !includeOutbound) {
        stats.skipped_outbound++;
        continue;
      }

      let body = normalizeBody(row.text || '');
      if (!body && row.attributedBody) {
        body = normalizeBody(decodeAttributedBody(row.attributedBody));
        if (body) stats.decoded_attributed++;
      }
      if (!body) {
        stats.skipped_empty++;
        continue;
      }

      const ts = appleDateToIso(row.date);
      if (!ts) {
        stats.skipped_empty++;
        continue;
      }
      if (sinceMs !== null && ts.sent_at_ms < sinceMs) {
        stats.skipped_before_since++;
        continue;
      }
      if (!includeOtp && isOtpMessage(body)) {
        stats.skipped_otp++;
        continue;
      }

      const signature = extractSignature(body);
      const sender = normalizeSender(row.handle_id || row.chat_identifier || '') || signature || 'unknown';
      if (serviceOnly && !isServiceSender(sender, signature)) {
        stats.skipped_non_service++;
        continue;
      }

      messages.push({
        source,
        source_msg_id: row.guid ? String(row.guid) : `${source}:rowid:${rowid}`,
        sender,
        sender_name: row.chat_display_name ? String(row.chat_display_name).trim() || null : null,
        signature,
        direction: isFromMe ? 'outbound' : 'inbound',
        service: mapService(row.service),
        chat_id: row.chat_identifier ? String(row.chat_identifier) : null,
        body,
        sent_at: ts.sent_at,
        has_attachments: Boolean(row.has_attachments),
      });
      stats.kept++;
      if (limit > 0 && messages.length >= limit) break;
    }

    return { messages, stats, maxRowId };
  } finally {
    cleanup();
  }
}

function validateUploadEndpoint(endpoint) {
  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new Error(`Invalid endpoint URL: ${endpoint}`);
  }
  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error(
      `Refusing insecure endpoint "${endpoint}": HTTPS is required (http is only allowed for localhost, 127.0.0.1, or [::1]).`
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error('Endpoint URL must not embed credentials.');
  }
  return endpoint.replace(/\/+$/, '') + '/ingest/batch';
}

function chunkMessages(messages, batchSize, maxBytes) {
  const chunks = [];
  const wrapperBytes = Buffer.byteLength('{"messages":[]}', 'utf8');
  let current = [];
  let currentBytes = wrapperBytes;

  for (const msg of messages) {
    const itemBytes = Buffer.byteLength(JSON.stringify(msg), 'utf8');
    const commaBytes = current.length > 0 ? 1 : 0;
    if (current.length > 0 && (current.length >= batchSize || currentBytes + commaBytes + itemBytes > maxBytes)) {
      chunks.push(current);
      current = [msg];
      currentBytes = wrapperBytes + itemBytes;
    } else {
      current.push(msg);
      currentBytes += commaBytes + itemBytes;
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

function parseRetryAfterMs(headerVal, attempt) {
  const fallback = Math.min(1000 * 2 ** attempt, 15_000);
  if (!headerVal) return fallback;
  const trimmed = String(headerVal).trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return Math.min(Math.max(Math.round(Number(trimmed) * 1000), 100), 60_000);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.min(Math.max(dateMs - Date.now(), 100), 60_000);
  }
  return fallback;
}

const defaultSleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

export async function uploadBatches(
  messages,
  {
    endpoint,
    secret,
    batchSize = 100,
    maxBytes = DEFAULT_MAX_BATCH_BYTES,
    maxRetries = 3,
    fetchImpl = fetch,
    sleep = defaultSleep,
    quiet = false,
  }
) {
  const url = validateUploadEndpoint(endpoint);
  const chunks = chunkMessages(messages, Math.min(Math.max(Number(batchSize) || 100, 1), 200), maxBytes);
  const totals = {
    batches: 0,
    received: 0,
    inserted: 0,
    updated: 0,
    skipped_duplicate: 0,
    skipped_otp: 0,
    rejected: 0,
  };

  let uploadedCount = 0;
  for (let idx = 0; idx < chunks.length; idx++) {
    const chunk = chunks[idx];
    const body = JSON.stringify({ messages: chunk });
    let resp;
    for (let attempt = 0; ; attempt++) {
      resp = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${secret}`,
        },
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
      });
      if ((resp.status === 429 || resp.status === 503) && attempt < maxRetries) {
        const delayMs = parseRetryAfterMs(resp.headers?.get?.('retry-after'), attempt);
        try { await resp.text(); } catch {}
        await sleep(delayMs);
        continue;
      }
      break;
    }

    if (!resp.ok) {
      const text = await resp.text();
      throw new Error(`Batch upload failed (${resp.status}) at batch ${idx + 1}/${chunks.length}: ${text.slice(0, 300)}`);
    }
    const data = await resp.json();
    totals.batches++;
    totals.received += Number(data.received || 0);
    totals.inserted += Number(data.inserted || 0);
    totals.updated += Number(data.updated || 0);
    totals.skipped_duplicate += Number(data.skipped_duplicate || 0);
    totals.skipped_otp += Number(data.skipped_otp || 0);
    totals.rejected += Number(data.rejected || 0);
    uploadedCount += chunk.length;
    if (!quiet) {
      process.stdout.write(
        `\rUploaded ${uploadedCount}/${messages.length} (inserted=${totals.inserted}, updated=${totals.updated}, dup=${totals.skipped_duplicate}, otp=${totals.skipped_otp})`
      );
    }
  }
  if (messages.length > 0 && !quiet) process.stdout.write('\n');
  return totals;
}

export function maskSenderForLog(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'unknown';
  // Mask personal phone numbers (7-16 digits, optional leading +) while leaving short 5-6 digit service codes intact.
  if (/^\+?\d{7,16}$/.test(s)) {
    if (s.startsWith('+') && s.length >= 10) {
      return `${s.slice(0, 6)}****${s.slice(-4)}`;
    }
    if (s.length >= 8) {
      return `${s.slice(0, 3)}****${s.slice(-4)}`;
    }
    return `${s.slice(0, 2)}***${s.slice(-2)}`;
  }
  // Mask email addresses (e.g. Apple ID iMessage handles)
  const at = s.indexOf('@');
  if (at > 0) {
    return `${s[0]}***${s.slice(at)}`;
  }
  return s;
}

export function summarizeTopSignatures(messages, topN = 12) {
  const counts = new Map();
  for (const m of messages) {
    const label = m.signature || maskSenderForLog(m.sender);
    counts.set(label, (counts.get(label) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, topN)
    .map(([label, count]) => ({ label, count }));
}
