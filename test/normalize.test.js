import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  normalizeBody,
  normalizeSender,
  extractSignature,
  isOtpMessage,
  parseSentAt,
  dateBoundaryToMs,
} from '../src/normalize.js';
import { decodeAttributedBody, appleDateToIso, readAppleMessages } from '../scripts/lib/apple-sms.mjs';

test('extractSignature handles leading/trailing Chinese signatures and rejects generic ones', () => {
  assert.equal(extractSignature('【中国国航】您的航班CA1234将于明日08:30起飞'), '中国国航');
  assert.equal(extractSignature('您尾号1234的银行卡支出人民币256.00元。【招商银行】'), '招商银行');
  assert.equal(extractSignature('[Air China] Flight CA1234 check-in is now open.'), 'Air China');
  assert.equal(extractSignature('【验证码】123456'), null);
  assert.equal(extractSignature('【10086】话费提醒'), null);
  assert.equal(extractSignature('晚上一起吃饭吗'), null);
});

test('isOtpMessage filters one-time codes while preserving flights, bills, and parcel pickup codes', () => {
  // Should filter (OTP)
  assert.equal(isOtpMessage('【某App】您的登录验证码为 482910，5分钟内有效，切勿泄露他人。'), true);
  assert.equal(isOtpMessage('您的动态密码是 901234，请勿告知他人【招商银行】'), true);
  assert.equal(isOtpMessage('Your verification code is 739104. Do not share it with anyone.'), true);
  assert.equal(isOtpMessage('Apple Account security code: 112233. Expires in 10 minutes.'), true);
  assert.equal(isOtpMessage('滙豐：您的一次性密碼為 839201，請勿向他人透露。'), true);
  assert.equal(isOtpMessage('【香港銀行】您的保安編碼為 556677，5分鐘內有效，切勿洩露。'), true);

  // Should keep (valuable non-OTP service messages)
  assert.equal(isOtpMessage('HSBC: Your credit card ending 1234 was charged HKD 250.00 at MTR.'), false);
  assert.equal(isOtpMessage('【中国国航】尊敬的旅客，您预订的CA1858航班（上海虹桥-北京首都）已出票，电子客票号999-1234567890。'), false);
  assert.equal(isOtpMessage('【顺丰速运】您的快件已存入丰巢快递柜，取件码 884210，请凭码及时领取。'), false);
  assert.equal(isOtpMessage('【招商银行】您账户1234于12月26日消费人民币128.50元，可用余额9871.50元。'), false);
  assert.equal(isOtpMessage('【铁路12306】您已成功购买G12次列车04车12A号，检票口B12，开车时间09:00。'), false);
  assert.equal(isOtpMessage('【安全提醒】近期诈骗高发，请提高警惕，切勿向陌生人泄露银行卡密码和验证码。'), false);
});

test('normalizeSender and parseSentAt handle phone formatting and iOS Shortcut timestamps', () => {
  assert.equal(normalizeSender(' +86 138-0013-8000 '), '+8613800138000');
  assert.equal(normalizeSender('95583'), '95583');
  assert.equal(normalizeBody('  hello\r\nworld\u0000\uFFFC  '), 'hello\nworld');

  const localTs = parseSentAt('2026-12-26 16:30:00', 0, 480);
  assert.equal(localTs.sent_at, '2026-12-26T08:30:00.000Z');

  const isoTs = parseSentAt('2026-12-26T16:30:00+08:00', 0, 0);
  assert.equal(isoTs.sent_at, '2026-12-26T08:30:00.000Z');

  assert.equal(dateBoundaryToMs('2026-12-26', 'start', 480), Date.parse('2026-12-25T16:00:00.000Z'));
  assert.equal(dateBoundaryToMs('2026-12-26', 'end', 480), Date.parse('2026-12-26T15:59:59.999Z'));
});

test('decodeAttributedBody decodes short and multi-byte (>128B) Apple streamtyped blobs', () => {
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
});

test('appleDateToIso handles nanoseconds and legacy seconds', () => {
  // 2026-12-26T08:00:00.000Z = 820051200 seconds after 2001-01-01T00:00:00Z
  const seconds = (Date.parse('2026-12-26T08:00:00.000Z') - Date.UTC(2001, 0, 1)) / 1000;
  assert.equal(appleDateToIso(seconds * 1e9).sent_at, '2026-12-26T08:00:00.000Z');
  assert.equal(appleDateToIso(seconds).sent_at, '2026-12-26T08:00:00.000Z');
});

test('readAppleMessages parses synthetic Apple chat.db including attributedBody, OTP filter, and reaction skip', () => {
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
    // 1. Modern macOS row with NULL text and attributedBody
    ins.run(1, 'guid-1', null, attributedBlob, appleNs('2026-12-26T08:00:00Z'), 0, 'SMS', 0, 0, 1);
    // 2. OTP row (should be filtered by default)
    ins.run(2, 'guid-2', '【招商银行】您的登录验证码为 654321，5分钟内有效。', null, appleNs('2026-12-26T08:05:00Z'), 0, 'SMS', 0, 0, 2);
    // 3. Tapback reaction row (should be skipped)
    ins.run(3, 'guid-3', 'Liked a message', null, appleNs('2026-12-26T08:06:00Z'), 0, 'iMessage', 0, 2000, 1);
    // 4. Outbound row (skipped unless --include-outbound)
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
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
