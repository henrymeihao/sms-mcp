import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  assertSqliteHeader,
  parseSinceArg,
  decodeAttributedBody,
  appleDateToIso,
  openReadOnlySnapshot,
  readAppleMessages,
  uploadBatches,
  maskSenderForLog,
  summarizeTopSignatures,
} from '../scripts/lib/apple-sms.mjs';

test('decodeAttributedBody decodes short, multi-byte (>128B), prefers [0x01, 0x2b], and rejects oversized/corrupt blobs', () => {
  const makeBlob = (text) => {
    const payload = Buffer.from(text, 'utf8');
    const prefix = Buffer.concat([Buffer.from('streamtyped\x81\xe8\x03NSAttributedString\x00NSString\x01\x94\x84\x01+', 'latin1')]);
    const lenBuf = payload.length < 0x80
      ? Buffer.from([payload.length])
      : Buffer.from([0x81, payload.length & 0xff, (payload.length >> 8) & 0xff]);
    return Buffer.concat([prefix, lenBuf, payload, Buffer.from('\x86\x84\x02iI', 'latin1')]);
  };

  const shortText = '【中国国航】CA1858 航班登机口变更为 C12';
  assert.equal(decodeAttributedBody(makeBlob(shortText)), shortText);

  const longText = '【中国国航】尊敬的旅客您好，您购买的2026年12月28日CA1858航班（上海虹桥T2-北京首都T3）现已开放线上值机，请您提前至少45分钟抵达机场办理乘机手续，祝您旅途愉快！';
  assert.ok(Buffer.byteLength(longText, 'utf8') > 128);
  assert.equal(decodeAttributedBody(makeBlob(longText)), longText);
  assert.equal(decodeAttributedBody(Buffer.from('not-a-valid-blob')), '');

  // Corrupted binary payload producing many U+FFFD replacement chars is rejected
  const corruptPayload = Buffer.from([0xff, 0xfe, 0xff, 0xfe, 0xff, 0xfe, 0x80, 0x81]);
  const corruptBlob = Buffer.concat([
    Buffer.from('NSString\x01\x94\x84\x01+', 'latin1'),
    Buffer.from([corruptPayload.length]),
    corruptPayload,
  ]);
  assert.equal(decodeAttributedBody(corruptBlob), '');

  // Length exceeding 65536 is rejected
  const hugeHeader = Buffer.concat([
    Buffer.from('NSString\x01+', 'latin1'),
    Buffer.from([0x82, 0x01, 0x00, 0x01, 0x00]), // 65537 bytes
    Buffer.alloc(100, 0x41),
  ]);
  assert.equal(decodeAttributedBody(hugeHeader), '');
});

test('appleDateToIso handles nanoseconds and legacy seconds', () => {
  const seconds = (Date.parse('2026-12-26T08:00:00.000Z') - Date.UTC(2001, 0, 1)) / 1000;
  assert.equal(appleDateToIso(seconds * 1e9).sent_at, '2026-12-26T08:00:00.000Z');
  assert.equal(appleDateToIso(seconds).sent_at, '2026-12-26T08:00:00.000Z');
});

test('parseSinceArg strictly validates dates and rejects invalid ones', () => {
  assert.equal(parseSinceArg(null), null);
  assert.equal(parseSinceArg('2025-01-01'), '2025-01-01T00:00:00.000Z');
  assert.equal(parseSinceArg('2025-06-15T08:30:00+08:00'), '2025-06-15T00:30:00.000Z');
  assert.throws(() => parseSinceArg('2026-02-31'), /Invalid --since/);
  assert.throws(() => parseSinceArg('not-a-date'), /Invalid --since/);
  assert.throws(() => parseSinceArg('12/26/2026'), /Invalid --since/);
});

test('openReadOnlySnapshot handles WAL databases, sets 0o700 tempDir, enforces query_only, and cleans up', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sms-mcp-wal-test-'));
  const dbPath = join(dir, 'chat.db');
  try {
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);');
    db.prepare('INSERT INTO t (val) VALUES (?)').run('wal-row');
    // Keep WAL file present while snapshotting
    const snap = openReadOnlySnapshot(dbPath);
    const mode = statSync(snap.tempDir).mode & 0o777;
    assert.equal(mode, 0o700);
    assert.equal(existsSync(join(snap.tempDir, 'messages.db-shm')), false);
    const row = snap.db.prepare('SELECT val FROM t').get();
    assert.equal(row.val, 'wal-row');
    // query_only prevents writes even to the temp snapshot
    assert.throws(() => snap.db.prepare('INSERT INTO t (val) VALUES (?)').run('blocked'));
    const snapDir = snap.tempDir;
    snap.cleanup();
    assert.equal(existsSync(snapDir), false);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('readAppleMessages parses synthetic Apple chat.db and rejects invalid sinceIso', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sms-mcp-test-'));
  const dbPath = join(dir, 'chat.db');
  try {
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
      CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT);
      CREATE TABLE message (
        ROWID INTEGER PRIMARY KEY,
        guid TEXT,
        text TEXT,
        attributedBody BLOB,
        date INTEGER,
        is_from_me INTEGER,
        service TEXT,
        cache_has_attachments INTEGER,
        associated_message_type INTEGER,
        handle_id INTEGER
      );
      CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
    `);

    db.prepare('INSERT INTO handle (ROWID, id) VALUES (?, ?)').run(1, '95583');
    db.prepare('INSERT INTO handle (ROWID, id) VALUES (?, ?)').run(2, '95555');
    db.prepare('INSERT INTO chat (ROWID, chat_identifier, display_name) VALUES (?, ?, ?)').run(1, '95583', '');
    db.prepare('INSERT INTO chat (ROWID, chat_identifier, display_name) VALUES (?, ?, ?)').run(2, '95555', '');

    const appleNs = (iso) => BigInt(Date.parse(iso) - Date.UTC(2001, 0, 1)) * 1_000_000n;
    const blobText = '【中国国航】您的航班CA1858已值机成功，座位12A';
    const blobBytes = Buffer.from(blobText, 'utf8');
    const attributedBlob = Buffer.concat([
      Buffer.from('NSString\x01\x94\x84\x01+', 'latin1'),
      Buffer.from([blobBytes.length]),
      blobBytes,
    ]);

    const ins = db.prepare(
      'INSERT INTO message (ROWID, guid, text, attributedBody, date, is_from_me, service, cache_has_attachments, associated_message_type, handle_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );
    ins.run(1, 'guid-1', null, attributedBlob, appleNs('2026-12-26T08:00:00Z'), 0, 'SMS', 0, 0, 1);
    ins.run(2, 'guid-2', '【招商银行】您的登录验证码为 654321，5分钟内有效。', null, appleNs('2026-12-26T08:05:00Z'), 0, 'SMS', 0, 0, 2);
    ins.run(3, 'guid-3', 'Liked a message', null, appleNs('2026-12-26T08:06:00Z'), 0, 'iMessage', 0, 2000, 1);
    ins.run(4, 'guid-4', '收到谢谢', null, appleNs('2026-12-26T08:07:00Z'), 1, 'SMS', 0, 0, 1);

    db.prepare('INSERT INTO chat_message_join (chat_id, message_id) VALUES (1, 1), (2, 2), (1, 3), (1, 4)').run();
    db.close();

    const res = readAppleMessages(dbPath, { source: 'mac_chat_db' });
    assert.equal(res.messages.length, 1);
    assert.equal(res.messages[0].signature, '中国国航');
    assert.equal(res.messages[0].body, blobText);
    assert.equal(res.stats.decoded_attributed, 1);
    assert.equal(res.stats.skipped_otp, 1);
    assert.equal(res.stats.skipped_reaction, 1);
    assert.equal(res.stats.skipped_outbound, 1);

    assert.throws(() => readAppleMessages(dbPath, { sinceIso: '2026-02-31' }), /Invalid --since/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('uploadBatches enforces HTTPS, chunks by UTF-8 byte length, uses redirect:error, and retries 429', async () => {
  const sampleMsgs = [
    { sender: '95583', body: '中'.repeat(200) },
    { sender: '95583', body: '航'.repeat(200) },
    { sender: '95583', body: '班'.repeat(200) },
  ];

  // Rejects non-HTTPS non-loopback endpoint
  await assert.rejects(
    () => uploadBatches(sampleMsgs, { endpoint: 'http://sms-mcp.example.com', secret: 's'.repeat(32), quiet: true }),
    /HTTPS is required/
  );

  // Allows http://127.0.0.1 and chunks by maxBytes, passes redirect:'error', retries 429 honoring Retry-After
  const calls = [];
  const sleeps = [];
  let attemptCount = 0;
  const mockFetch = async (url, init) => {
    calls.push({ url, init, bytes: Buffer.byteLength(init.body, 'utf8') });
    attemptCount++;
    if (attemptCount === 1) {
      return new Response('rate limited', { status: 429, headers: { 'Retry-After': '2' } });
    }
    const parsed = JSON.parse(init.body);
    return Response.json({ received: parsed.messages.length, inserted: parsed.messages.length });
  };

  const totals = await uploadBatches(sampleMsgs, {
    endpoint: 'http://127.0.0.1:8787',
    secret: 's'.repeat(32),
    batchSize: 100,
    maxBytes: 900, // forces splitting 3 Chinese messages (~650 bytes each) into 3 batches
    fetchImpl: mockFetch,
    sleep: async (ms) => { sleeps.push(ms); },
    quiet: true,
  });

  assert.equal(totals.batches, 3);
  assert.equal(totals.inserted, 3);
  assert.equal(calls.length, 4); // 1 failed 429 + 3 succeeded
  assert.deepEqual(sleeps, [2000]);
  assert.ok(calls.every(c => c.init.redirect === 'error'));
  assert.ok(calls.every(c => c.init.signal instanceof AbortSignal));
  assert.ok(calls.every(c => c.bytes <= 900));
});

test('maskSenderForLog and summarizeTopSignatures mask personal phone numbers while preserving brand signatures and short codes', () => {
  assert.equal(maskSenderForLog('+8613800138000'), '+86138****8000');
  assert.equal(maskSenderForLog('13800138000'), '138****8000');
  assert.equal(maskSenderForLog('95583'), '95583');
  assert.equal(maskSenderForLog('alice@example.com'), 'a***@example.com');

  const summary = summarizeTopSignatures([
    { signature: '中国国航', sender: '95583' },
    { signature: null, sender: '+8613800138000' },
    { signature: null, sender: '+8613800138000' },
    { signature: null, sender: '95583' },
  ]);
  assert.deepEqual(summary, [
    { label: '+86138****8000', count: 2 },
    { label: '中国国航', count: 1 },
    { label: '95583', count: 1 },
  ]);
});

test('assertSqliteHeader and import-iphone-backup.mjs --db reject encrypted non-SQLite files via 16-byte header check', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sms-mcp-enc-test-'));
  const fakeEncrypted = join(dir, 'encrypted.db');
  try {
    writeFileSync(fakeEncrypted, Buffer.from('ENCRYPTED_BINARY_NOT_SQLITE_HEADER_DATA'));
    assert.throws(() => assertSqliteHeader(fakeEncrypted), /SQLite/);

    let failed = false;
    try {
      execFileSync(process.execPath, ['scripts/import-iphone-backup.mjs', '--db', fakeEncrypted, '--dry-run'], {
        cwd: new URL('..', import.meta.url),
        stdio: 'pipe',
      });
    } catch (err) {
      failed = true;
      assert.notEqual(err.status, 0);
      assert.match(String(err.stderr), /ENCRYPTED/);
    }
    assert.equal(failed, true);

    // Invalid --since also exits non-zero in sync-mac-messages.mjs
    let sinceFailed = false;
    try {
      execFileSync(process.execPath, ['scripts/sync-mac-messages.mjs', '--since', '2026-02-31', '--dry-run'], {
        cwd: new URL('..', import.meta.url),
        stdio: 'pipe',
      });
    } catch (err) {
      sinceFailed = true;
      assert.notEqual(err.status, 0);
      assert.match(String(err.stderr), /Invalid --since/);
    }
    assert.equal(sinceFailed, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
