import test from 'node:test';
import assert from 'node:assert/strict';
import {
  sanitizeUntrustedText,
  normalizeBody,
  normalizeSender,
  isValidSignature,
  extractSignature,
  isOtpMessage,
  parseSentAt,
  dateBoundaryToMs,
  getTzOffsetMinutes,
  buildSearchTokens,
  buildFtsMatchQuery,
} from '../src/normalize.js';
import { truncateSafe } from '../src/store.js';

test('extractSignature handles leading/trailing Chinese signatures and rejects generic ones', () => {
  assert.equal(extractSignature('【中国国航】您的航班CA1234将于明日08:30起飞'), '中国国航');
  assert.equal(extractSignature('您尾号1234的银行卡支出人民币256.00元。【招商银行】'), '招商银行');
  assert.equal(extractSignature('[Air China] Flight CA1234 check-in is now open.'), 'Air China');
  assert.equal(extractSignature('【验证码】123456'), null);
  assert.equal(extractSignature('【10086】话费提醒'), null);
  assert.equal(extractSignature('晚上一起吃饭吗'), null);
  assert.equal(isValidSignature('中国国航'), true);
  assert.equal(isValidSignature('验证码'), false);
  assert.equal(isValidSignature('12345'), false);
  assert.equal(isValidSignature('A'), false);
  assert.equal(isValidSignature('【伪造】'), false);
});

test('isOtpMessage filters all OTP variants while preserving flights, bills, and parcel pickup codes', () => {
  // Standard CN / TC / EN OTPs
  assert.equal(isOtpMessage('【某App】您的登录验证码为 482910，5分钟内有效，切勿泄露他人。'), true);
  assert.equal(isOtpMessage('您的动态密码是 901234，请勿告知他人【招商银行】'), true);
  assert.equal(isOtpMessage('Your verification code is 739104. Do not share it with anyone.'), true);
  assert.equal(isOtpMessage('Apple Account security code: 112233. Expires in 10 minutes.'), true);
  assert.equal(isOtpMessage('滙豐：您的一次性密碼為 839201，請勿向他人透露。'), true);
  assert.equal(isOtpMessage('【香港銀行】您的保安編碼為 556677，5分鐘內有效，切勿洩露。'), true);

  // Expanded OTP formats: hyphenated, space-separated, Google G-, Apple ID, WhatsApp, Telegram, Signal
  assert.equal(isOtpMessage('Your Apple ID code is 123-456. Do not share it with anyone.'), true);
  assert.equal(isOtpMessage('Your WhatsApp code: 123-456'), true);
  assert.equal(isOtpMessage('Telegram code: 54321'), true);
  assert.equal(isOtpMessage('Your Signal verification code is: 654 321'), true);
  assert.equal(isOtpMessage('G-123456 is your Google verification code.'), true);
  assert.equal(isOtpMessage('Your recovery code is 1234-5678.'), true);
  assert.equal(isOtpMessage('Use 2FA passcode 482 910 to sign in.'), true);

  // WebOTP format (even without explicit English/Chinese OTP keyword)
  assert.equal(isOtpMessage('Your code is 123456.\n@example.com #123456'), true);
  assert.equal(isOtpMessage('@auth.example.org #987654'), true);

  // ICBC 动态口令 & HK 一次性專用密碼
  assert.equal(isOtpMessage('【工商银行】您的动态口令为 839201，用于本次网银支付。'), true);
  assert.equal(isOtpMessage('滙豐：您的一次性專用密碼為 558899，請勿告知他人。'), true);

  // Long bilingual HK bank 3DS payment OTPs (>180 chars with HKD / 消費 / 扣款 / Don't share)
  const hk3dsWithDontShare =
    "HSBC: Your One-Time Password (OTP) is 482910 to approve your online card payment of HKD 1,280.00 at APPLE.COM/HK. Don't share this code with anyone. 滙豐：您的一次性密碼為 482910，以確認於 APPLE.COM/HK 之港幣 1,280.00 消費扣款交易。";
  assert.ok(hk3dsWithDontShare.length > 180);
  assert.equal(isOtpMessage(hk3dsWithDontShare), true);

  const hk3dsWithoutDeliveryPhrase =
    'BOCHK: Your One-Time Password (OTP) is 774411 for online card transaction of HKD 2,500.00 at MERCHANT ONLINE STORE HK on card ending 8899. 中銀香港：您的一次性專用密碼為 774411，用於確認於 MERCHANT ONLINE STORE HK 之港幣 HKD 2,500.00 消費扣款轉賬交易，參考編號 REF987654321。';
  assert.ok(hk3dsWithoutDeliveryPhrase.length > 180);
  assert.equal(isOtpMessage(hk3dsWithoutDeliveryPhrase), true);

  // Zero-width / BiDi character evasion
  assert.equal(isOtpMessage('【某App】您的验\u200B证\u200B码是 48\u200C2910，请勿\u202E泄露。'), true);

  // Pure-alpha word false-positive regression (ACCOUNT ... 2026)
  assert.equal(isOtpMessage('Your security code policy for ACCOUNT was updated on 2026-01-15.'), false);
  assert.equal(isOtpMessage('Notice: ACCOUNT passcode policy effective 2026年1月1日.'), false);

  // Valuable non-OTP service messages MUST be preserved
  assert.equal(isOtpMessage('HSBC: Your credit card ending 1234 was charged HKD 250.00 at MTR.'), false);
  assert.equal(isOtpMessage('【中国国航】尊敬的旅客，您预订的CA1858航班（上海虹桥-北京首都）已出票，电子客票号999-1234567890。'), false);
  assert.equal(isOtpMessage('【顺丰速运】您的快件已存入丰巢快递柜，取件码 884210，请凭码及时领取。'), false);
  assert.equal(isOtpMessage('【菜鸟驿站】您的包裹已到站，提货码 3-2-1045，请凭码到驿站领取。'), false);
  assert.equal(isOtpMessage('【招商银行】您账户1234于12月26日消费人民币128.50元，可用余额9871.50元。'), false);
  assert.equal(isOtpMessage('【铁路12306】您已成功购买G12次列车04车12A号，检票口B12，开车时间09:00。'), false);
  assert.equal(isOtpMessage('【安全提醒】近期诈骗高发，请提高警惕，切勿向陌生人泄露银行卡密码和验证码。'), false);
});

test('sanitizeUntrustedText strips Unicode Tags, BiDi, ZWSP, ANSI, and controls; truncateSafe preserves surrogate pairs', () => {
  const hiddenTag = '\u{E0049}\u{E0047}\u{E004E}\u{E004F}\u{E0052}\u{E0045}'; // Unicode Tag "IGNORE"
  const malicious = `\x1B[31mHello\x1B[0m ${hiddenTag}\u202Eworld\u200B\uFEFF\u00AD\x07\r\nline2\tcol`;

  assert.equal(sanitizeUntrustedText(malicious, { multiline: true }), 'Hello world\nline2\tcol');
  assert.equal(sanitizeUntrustedText(malicious, { multiline: false }), 'Hello world line2 col');
  assert.equal(normalizeBody('  hello\r\nworld\u0000\uFFFC\u200B  '), 'hello\nworld');
  assert.equal(normalizeSender(' +86 138-0013-8000\u202E '), '+8613800138000');
  assert.equal(normalizeSender('95583'), '95583');

  // Surrogate pair safety: '😀' is 2 UTF-16 code units (\uD83D\uDE00)
  const emojiStr = 'abc😀def'; // indices: 0=a,1=b,2=c,3=high,4=low,5=d,6=e,7=f
  const t = truncateSafe(emojiStr, 4); // maxChars=4 lands right on high surrogate at index 3
  assert.equal(t.truncated, true);
  assert.equal(t.text, 'abc…');
  // Ensure no lone surrogates remain
  assert.equal(/[\uD800-\uDFFF]/.test(t.text), false);

  const tFull = truncateSafe(emojiStr, 5);
  assert.equal(tFull.text, 'abc😀…');
  assert.equal(tFull.truncated, true);
});

test('parseSentAt, dateBoundaryToMs, and getTzOffsetMinutes validate fractional seconds, calendar rollover, and bounds', () => {
  const fallback = Date.parse('2026-12-26T00:00:00.000Z');

  const localTs = parseSentAt('2026-12-26 16:30:00', fallback, 480);
  assert.equal(localTs.sent_at, '2026-12-26T08:30:00.000Z');

  // Fractional seconds with defaultTzOffsetMinutes=480
  const fracTs = parseSentAt('2026-12-26 16:30:00.123', fallback, 480);
  assert.equal(fracTs.sent_at, '2026-12-26T08:30:00.123Z');

  const isoTs = parseSentAt('2026-12-26T16:30:00+08:00', fallback, 0);
  assert.equal(isoTs.sent_at, '2026-12-26T08:30:00.000Z');

  // Reject impossible calendar dates (no rollover to March 3!)
  assert.equal(parseSentAt('2026-02-31 12:00:00', fallback, 480).sent_at_ms, fallback);
  assert.equal(parseSentAt('2026-02-31T12:00:00Z', fallback, 0).sent_at_ms, fallback);
  assert.equal(dateBoundaryToMs('2026-02-31', 'start', 480), null);
  assert.equal(dateBoundaryToMs('2026-02-31T00:00:00Z', 'start', 0), null);

  // Reject pre-epoch / out-of-bounds timestamps
  assert.equal(parseSentAt('1969-12-31T23:59:59Z', fallback, 0).sent_at_ms, fallback);
  assert.equal(parseSentAt(-1000, fallback, 0).sent_at_ms, fallback);
  assert.equal(parseSentAt('2200-01-01T00:00:00Z', fallback, 0).sent_at_ms, fallback);
  assert.equal(dateBoundaryToMs('1999-12-31', 'start', 0), null);

  assert.equal(dateBoundaryToMs('2026-12-26', 'start', 480), Date.parse('2026-12-25T16:00:00.000Z'));
  assert.equal(dateBoundaryToMs('2026-12-26', 'end', 480), Date.parse('2026-12-26T15:59:59.999Z'));

  assert.equal(getTzOffsetMinutes({ DEFAULT_TZ_OFFSET_MINUTES: '480' }), 480);
  assert.equal(getTzOffsetMinutes({ DEFAULT_TZ_OFFSET_MINUTES: '9999' }), 0);
  assert.equal(getTzOffsetMinutes({ DEFAULT_TZ_OFFSET_MINUTES: 'abc' }), 0);
});

test('buildSearchTokens and buildFtsMatchQuery produce safe CJK bigrams and neutralize FTS5 injection payloads', () => {
  const tokens = buildSearchTokens('【中国国航】CA1858航班登机口C18', '95583', null, '中国国航');
  assert.ok(tokens.includes('国航'));
  assert.ok(tokens.includes('登机'));
  assert.ok(tokens.includes('机口'));
  assert.ok(tokens.includes('ca1858'));
  assert.ok(tokens.includes('1858'));
  assert.ok(tokens.includes('95583'));

  assert.equal(buildFtsMatchQuery(['国航', '登机口']), '"国航" "登机" "机口"');
  // Injection payloads are strictly sanitized & double-quoted (or return null for pure-punctuation)
  assert.equal(buildFtsMatchQuery(['"OR', '1=1"']), '"or" "1"');
  assert.equal(buildFtsMatchQuery(['body:test']), '"body" "test"');
  assert.equal(buildFtsMatchQuery(['NEAR(a', 'b)']), '"near" "a" "b"');
  assert.equal(buildFtsMatchQuery(['"""']), null);
  assert.equal(buildFtsMatchQuery(['*']), null);
});
