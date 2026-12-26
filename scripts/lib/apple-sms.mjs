// Shared read-only Apple Messages SQLite reader (macOS chat.db & iPhone backup sms.db).
// Uses Node 24 built-in node:sqlite (zero native npm dependencies).
import { DatabaseSync } from 'node:sqlite';
import { copyFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { extractSignature, isOtpMessage, normalizeBody, normalizeSender } from '../../src/normalize.js';

const APPLE_EPOCH_MS = Date.UTC(2001, 0, 1, 0, 0, 0, 0);
const NSSTRING_MARKER = Buffer.from('NSString', 'ascii');

/**
 * Decode Apple's streamtyped NSAttributedString binary blob (macOS 13+ / iOS 16+).
 */
export function decodeAttributedBody(blob) {
  if (!blob) return '';
  const buf = Buffer.isBuffer(blob) ? blob : Buffer.from(blob);
  const idx = buf.indexOf(NSSTRING_MARKER);
  if (idx === -1) return '';

  // Find '+' (0x2b) following NSString preamble (typically \x01\x94\x84\x01+).
  let pos = buf.indexOf(0x2b, idx + NSSTRING_MARKER.length);
  if (pos === -1 || pos - idx > 40) return '';
  pos += 1;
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
    byteLen = Number(buf.readBigUInt64LE(pos + 1));
    dataStart = pos + 9;
  } else {
    return '';
  }

  if (byteLen <= 0 || dataStart + byteLen > buf.length) return '';
  return buf.subarray(dataStart, dataStart + byteLen).toString('utf8');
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
 * Copy SQLite DB (+ WAL/SHM if present) into a private temp directory so we never
 * lock or touch Apple's live Messages database.
 */
export function openReadOnlySnapshot(dbPath) {
  if (!existsSync(dbPath)) {
    throw new Error(`Database file not found: ${dbPath}`);
  }
  const tempDir = mkdtempSync(join(tmpdir(), 'sms-mcp-db-'));
  const targetDb = join(tempDir, 'messages.db');
  copyFileSync(dbPath, targetDb);
  for (const suffix of ['-wal', '-shm']) {
    if (existsSync(dbPath + suffix)) {
      try {
        copyFileSync(dbPath + suffix, targetDb + suffix);
      } catch {
        // Ignore if WAL/SHM disappeared between checks.
      }
    }
  }
  const db = new DatabaseSync(targetDb, { readOnly: true });
  return {
    db,
    cleanup() {
      try { db.close(); } catch {}
      try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
    },
  };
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

  const sinceMs = sinceIso ? Date.parse(sinceIso) : null;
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

    const rows = db.prepare(sql).all(sinceRowId);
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

    for (const row of rows) {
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
      if (sinceMs && Number.isFinite(sinceMs) && ts.sent_at_ms < sinceMs) {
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

export async function uploadBatches(messages, { endpoint, secret, batchSize = 100 }) {
  const url = endpoint.replace(/\/+$/, '') + '/ingest/batch';
  const totals = {
    batches: 0,
    received: 0,
    inserted: 0,
    updated: 0,
    skipped_duplicate: 0,
    skipped_otp: 0,
    rejected: 0,
  };

  for (let i = 0; i < messages.length; i += batchSize) {
    const chunk = messages.slice(i, i + batchSize);
    const resp = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({ messages: chunk }),
    });
    if (!resp.ok) {
      const text = await resp.text();
      throw new Error(`Batch upload failed (${resp.status}) at offset ${i}: ${text.slice(0, 300)}`);
    }
    const data = await resp.json();
    totals.batches++;
    totals.received += Number(data.received || 0);
    totals.inserted += Number(data.inserted || 0);
    totals.updated += Number(data.updated || 0);
    totals.skipped_duplicate += Number(data.skipped_duplicate || 0);
    totals.skipped_otp += Number(data.skipped_otp || 0);
    totals.rejected += Number(data.rejected || 0);
    process.stdout.write(
      `\rUploaded ${Math.min(i + chunk.length, messages.length)}/${messages.length} (inserted=${totals.inserted}, updated=${totals.updated}, dup=${totals.skipped_duplicate}, otp=${totals.skipped_otp})`
    );
  }
  if (messages.length > 0) process.stdout.write('\n');
  return totals;
}

export function summarizeTopSignatures(messages, topN = 12) {
  const counts = new Map();
  for (const m of messages) {
    const label = m.signature || m.sender;
    counts.set(label, (counts.get(label) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, topN)
    .map(([label, count]) => ({ label, count }));
}
