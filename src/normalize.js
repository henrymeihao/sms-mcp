// Pure normalization, untrusted text sanitization, Chinese SMS signature extraction,
// OTP filtering, and CJK/ASCII search tokenization.
// Shared between the Cloudflare Worker and local Mac/iPhone sync scripts.

const GENERIC_SIGNATURES = new Set([
  '验证码', '驗證碼', '通知', '提醒', '提示', '温馨提示', '溫馨提示', '重要通知', '系统通知', '系統通知', '短信通知', '短訊通知',
  '广告', '廣告', '退订', '退訂', '回复', '回覆', '紧急', '緊急', '重要', '公告'
]);

// Invisible / dangerous control characters used in prompt injection or OTP filter evasion:
// - ANSI CSI & OSC escape sequences
// - Unicode Tags (U+E0000..U+E007F)
// - BiDi control characters (U+202A..U+202E, U+2066..U+2069, U+200E, U+200F, U+061C)
// - Zero-width / soft-hyphen / invisible joiners (U+200B..U+200D, U+2060..U+2064, U+FEFF, U+00AD, U+034F)
// - C0/C1 control characters (preserving \n, \r, \t for multiline handling)
const ANSI_ESCAPE_RE = /\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))/g;
const INVISIBLE_AND_CONTROL_RE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\u2060-\u2064\uFEFF\u00AD\u034F\uFFFC\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/gu;

// WebOTP standard format: @origin #code (e.g. "@example.com #123456")
const WEB_OTP_FORMAT = /(?:^|\n)@[a-z0-9.-]+\s+#[A-Za-z0-9-]{4,12}\b/i;

// Strong OTP keywords (Simplified + Traditional Chinese + English).
// Intentionally excludes 取件码 / 取件碼 / 提货码 / 核销码 / 订单号 / 登机口 / 驿站.
const OTP_TERM_CN = /(验证码|驗證碼|校验码|校驗碼|动态码|動態碼|动态密码|動態密碼|动态口令|動態口令|数字口令|數字口令|保安编码|保安編碼|登录码|登入碼|登陆码|确认码|確認碼|安全码|安全碼|认证码|認證碼|核实码|核實碼|短信口令|短訊口令|交易码|交易碼|交易密码|交易密碼|一次性.{0,4}(?:密码|密碼|编码|編碼|验证码|驗證碼)|一次有效(?:密码|密碼)|專用密碼|专用密码|验证编号|驗證編號|认证编号|認證編號|登录验证|登入驗證|随机码|隨機碼|授权码|授權碼)/;
const OTP_TERM_EN = /\b(verification\s+code|security\s+code|confirmation\s+code|apple\s+(?:id|account)\s+code|whatsapp\s+code|telegram\s+code|signal\s+(?:verification\s+)?code|one[-\s]?time\s+(?:password|passcode|code)|passcode|login\s+code|sign[-\s]?in\s+code|auth(?:entication)?\s+code|otp|two[-\s]?factor|2[-\s]?step|2fa|mfa|reset\s+code|recovery\s+code|activation\s+code|access\s+code|verification\s+pin|to\s+verify\s+your|to\s+approve\s+your)\b/i;

// Unambiguous OTP terms where presence + code token ALWAYS indicates an OTP (including long bilingual 3DS bank OTPs).
const STRONG_EXPLICIT_OTP_TERM = /(验证码|驗證碼|校验码|校驗碼|动态码|動態碼|动态密码|動態密碼|动态口令|動態口令|数字口令|數字口令|保安编码|保安編碼|短信口令|短訊口令|交易密码|交易密碼|一次性.{0,4}(?:密码|密碼|编码|編碼|验证码|驗證碼)|一次有效(?:密码|密碼)|專用密碼|专用密码|验证编号|驗證編號|认证编号|認證編號|登录验证|登入驗證)|\b(verification\s+code|security\s+code|apple\s+(?:id|account)\s+code|whatsapp\s+code|telegram\s+code|signal\s+(?:verification\s+)?code|one[-\s]?time\s+(?:password|passcode|code)|passcode|login\s+code|sign[-\s]?in\s+code|auth(?:entication)?\s+code|otp|two[-\s]?factor|2[-\s]?step|2fa|mfa|verification\s+pin)\b/i;

// Code token: Google G-123456, 3+3 hyphen/space, 4+4 hyphen, 4-8 digits (excluding YYYY-MM / YYYY/MM / YYYY年 dates),
// or 6-8 char uppercase alphanumeric code containing at least one digit within the token itself.
const OTP_CODE_TOKEN = /(?:^|[^\dA-Za-z])(G-\d{6}|(?<!\d[-])\d{3}[-\s]\d{3}(?![-\s]\d)|(?<!\d-)\d{4}-\d{4}(?!-\d)|(?!\d{4}(?:[-/]\d{1,2}|年))\d{4,8}|(?=[A-Z0-9]{0,7}\d)[A-Z0-9]{6,8})(?:$|[^\dA-Za-z])/;

const OTP_DELIVERY_PHRASE = /(切勿泄露|切勿洩露|请勿泄露|請勿洩露|切勿告知|请勿告知|請勿告知|请勿转发|請勿轉發|不要告诉|不要告訴|切勿向他人透露|請勿向他人透露|切勿向任何人透露|請勿向任何人透露|分钟内有效|分鐘內有效|秒内有效|秒內有效|do\s+not\s+share|don['’]t\s+share|never\s+share|expires?\s+in\s+\d+\s*(?:min|sec))/i;

// High-value non-OTP messages that should not be falsely discarded even if they mention a generic code word.
const NON_OTP_TRANSACTION_HINT = /(航班|值机|登機|登机口|机票|機票|车次|車次|检票口|檢票口|候车室|取件码|取件碼|提货码|提貨碼|驿站|驛站|快递柜|快遞櫃|已签收|已簽收|已派送|账单|賬單|月結單|还款|還款|余额|餘額|消费人民币|消費|港幣|HKD|收入人民币|支出人民币|入账|入賬|扣款|過數|轉賬|发票|發票|电子客票|行程单|酒店预订|酒店預訂|入住)/;

const MIN_VALID_MS = 946684800000; // 2000-01-01T00:00:00.000Z
const MAX_VALID_MS = 4102444800000; // 2100-01-01T00:00:00.000Z

export function sanitizeUntrustedText(raw, { multiline = true } = {}) {
  if (typeof raw !== 'string') return '';
  let text = raw
    .replace(ANSI_ESCAPE_RE, '')
    .replace(INVISIBLE_AND_CONTROL_RE, '');
  if (multiline) {
    text = text.replace(/\r\n?/g, '\n');
  } else {
    text = text.replace(/[\r\n\t]+/g, ' ');
  }
  return text;
}

export function normalizeBody(raw) {
  if (typeof raw !== 'string') return '';
  return sanitizeUntrustedText(raw, { multiline: true }).trim();
}

export function normalizeSender(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = sanitizeUntrustedText(raw, { multiline: false }).trim();
  if (!trimmed) return '';
  // Normalize phone-like handles (strip spaces, hyphens, parentheses).
  if (/^\+?[\d\s\-()]{5,24}$/.test(trimmed)) {
    return trimmed.replace(/[\s\-()]/g, '').slice(0, 64);
  }
  return trimmed.slice(0, 120);
}

export function isValidSignature(candidate) {
  if (typeof candidate !== 'string') return false;
  if (!candidate || candidate.length < 2 || candidate.length > 24) return false;
  if (/^\d+$/.test(candidate)) return false;
  if (/[【】\[\]\r\n]/.test(candidate)) return false;
  if (GENERIC_SIGNATURES.has(candidate)) return false;
  return true;
}

export function extractSignature(body) {
  if (typeof body !== 'string' || !body) return null;
  const trimmed = normalizeBody(body);
  // Prefer leading 【签名】 or trailing 【签名】 (standard Chinese SMS carrier format).
  const leading = trimmed.match(/^【([^【】\n]{2,24})】/);
  if (leading) {
    const candidate = sanitizeUntrustedText(leading[1], { multiline: false }).trim();
    if (isValidSignature(candidate)) return candidate;
  }
  const trailing = trimmed.match(/【([^【】\n]{2,24})】\s*$/);
  if (trailing) {
    const candidate = sanitizeUntrustedText(trailing[1], { multiline: false }).trim();
    if (isValidSignature(candidate)) return candidate;
  }
  // Fallback: leading [Brand] (e.g. [Air China] or [招商银行]).
  const bracket = trimmed.match(/^\[([^\[\]\n]{2,24})\]/);
  if (bracket) {
    const candidate = sanitizeUntrustedText(bracket[1], { multiline: false }).trim();
    if (isValidSignature(candidate)) return candidate;
  }
  return null;
}

export function isOtpMessage(body) {
  const text = normalizeBody(body);
  if (!text) return false;
  if (WEB_OTP_FORMAT.test(text)) return true;

  const hasOtpTerm = OTP_TERM_CN.test(text) || OTP_TERM_EN.test(text);
  if (!hasOtpTerm) return false;

  // Remove leading/trailing 【signature】 before checking for code digits so numeric brands don't trigger.
  const withoutSig = text.replace(/^【[^【】\n]{2,24}】/, '').replace(/【[^【】\n]{2,24}】\s*$/, '');
  const hasCodeToken = OTP_CODE_TOKEN.test(withoutSig);
  const hasDeliveryPhrase = OTP_DELIVERY_PHRASE.test(withoutSig);
  const hasStrongOtpTerm = STRONG_EXPLICIT_OTP_TERM.test(withoutSig);

  // Strong explicit OTP term + code token is always an OTP (including long bilingual 3DS bank OTPs).
  if (hasStrongOtpTerm && hasCodeToken) {
    return true;
  }

  // If a long message clearly carries travel/parcel/billing info and doesn't look like an OTP, keep it.
  if (text.length > 180 && NON_OTP_TRANSACTION_HINT.test(text) && !hasDeliveryPhrase) {
    return false;
  }

  return hasCodeToken || hasDeliveryPhrase;
}

function isValidCalendarDate(year, month, day, hour = 0, minute = 0, second = 0, ms = 0) {
  if (
    !Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day) ||
    !Number.isInteger(hour) || !Number.isInteger(minute) || !Number.isInteger(second) || !Number.isInteger(ms)
  ) {
    return false;
  }
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 || ms < 0 || ms > 999) {
    return false;
  }
  const dt = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

function hasInvalidIsoDatePrefix(raw) {
  const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})(?:$|[T\s])/);
  if (!m) return false;
  return !isValidCalendarDate(Number(m[1]), Number(m[2]), Number(m[3]));
}

export function getTzOffsetMinutes(env) {
  const n = Number(env?.DEFAULT_TZ_OFFSET_MINUTES ?? '0');
  if (!Number.isFinite(n) || n < -720 || n > 840) return 0;
  return Math.trunc(n);
}

export function parseSentAt(value, fallbackMs = Date.now(), defaultTzOffsetMinutes = 0) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    // Distinguish seconds vs milliseconds.
    const ms = value > 1e12 ? Math.trunc(value) : Math.trunc(value * 1000);
    if (ms >= MIN_VALID_MS && ms <= MAX_VALID_MS) {
      return { sent_at: new Date(ms).toISOString(), sent_at_ms: ms };
    }
  }
  if (typeof value === 'string') {
    const raw = value.trim();
    if (raw) {
      // Pure numeric string (epoch seconds or ms).
      if (/^\d{10,13}$/.test(raw)) {
        return parseSentAt(Number(raw), fallbackMs, defaultTzOffsetMinutes);
      }
      // ISO-8601 with explicit timezone (Z or ±HH:MM / ±HHMM).
      if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw)) {
        if (!hasInvalidIsoDatePrefix(raw)) {
          const ms = Date.parse(raw);
          if (Number.isFinite(ms) && ms >= MIN_VALID_MS && ms <= MAX_VALID_MS) {
            return { sent_at: new Date(ms).toISOString(), sent_at_ms: ms };
          }
        }
      } else {
        // Common local timestamp formats from iOS Shortcuts: "2026-12-26 16:30:00", "2026-12-26 16:30:00.123", "2026/12/26 16:30"
        const m = raw.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?)?$/);
        if (m) {
          const y = Number(m[1]);
          const mo = Number(m[2]);
          const d = Number(m[3]);
          const h = Number(m[4] ?? '0');
          const mi = Number(m[5] ?? '0');
          const s = Number(m[6] ?? '0');
          const frac = m[7] ? Number(m[7].padEnd(3, '0')) : 0;
          if (isValidCalendarDate(y, mo, d, h, mi, s, frac)) {
            const utcMs = Date.UTC(y, mo - 1, d, h, mi, s, frac) - defaultTzOffsetMinutes * 60_000;
            if (Number.isFinite(utcMs) && utcMs >= MIN_VALID_MS && utcMs <= MAX_VALID_MS) {
              return { sent_at: new Date(utcMs).toISOString(), sent_at_ms: utcMs };
            }
          }
        } else if (!hasInvalidIsoDatePrefix(raw)) {
          // Generic Date.parse fallback (only if not an invalid calendar date).
          const parsed = Date.parse(raw);
          if (Number.isFinite(parsed) && parsed >= MIN_VALID_MS && parsed <= MAX_VALID_MS) {
            return { sent_at: new Date(parsed).toISOString(), sent_at_ms: parsed };
          }
        }
      }
    }
  }
  const candidateFallback = Math.trunc(fallbackMs);
  const safeMs =
    Number.isFinite(candidateFallback) && candidateFallback >= MIN_VALID_MS && candidateFallback <= MAX_VALID_MS
      ? candidateFallback
      : Date.now();
  return { sent_at: new Date(safeMs).toISOString(), sent_at_ms: safeMs };
}

export function dateBoundaryToMs(dateStr, boundary, defaultTzOffsetMinutes = 0) {
  if (typeof dateStr !== 'string') return null;
  const raw = dateStr.trim();
  if (!raw) return null;
  // Full ISO timestamp with timezone.
  if (raw.includes('T') && /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw)) {
    if (hasInvalidIsoDatePrefix(raw)) return null;
    const ms = Date.parse(raw);
    if (!Number.isFinite(ms) || ms < MIN_VALID_MS || ms > MAX_VALID_MS) return null;
    return ms;
  }
  const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (!isValidCalendarDate(y, mo, d)) return null;
  const offsetMs = defaultTzOffsetMinutes * 60_000;
  const ms =
    boundary === 'start'
      ? Date.UTC(y, mo - 1, d, 0, 0, 0, 0) - offsetMs
      : Date.UTC(y, mo - 1, d, 23, 59, 59, 999) - offsetMs;
  if (!Number.isFinite(ms) || ms < MIN_VALID_MS || ms > MAX_VALID_MS) return null;
  return ms;
}

export function buildSearchTokens(body, sender = '', senderName = '', signature = '') {
  const combined = sanitizeUntrustedText(
    [body, sender, senderName, signature].filter(Boolean).join(' '),
    { multiline: false }
  );
  if (!combined) return '';
  const tokens = new Set();

  // ASCII alphanumeric words + split alpha/digit sub-parts (e.g. CA1858 -> ca1858, ca, 1858)
  for (const match of combined.matchAll(/[A-Za-z0-9]+/g)) {
    const word = match[0].toLowerCase();
    tokens.add(word);
    const parts = word.match(/[a-z]+|\d+/g);
    if (parts && parts.length > 1) {
      for (const p of parts) tokens.add(p);
    }
  }

  // CJK (Han) runs -> bigrams + unigrams for compact, exact short-Chinese FTS5 search
  for (const match of combined.matchAll(/\p{Script=Han}+/gu)) {
    const run = match[0];
    for (let i = 0; i < run.length; i++) {
      tokens.add(run[i]);
      if (i + 1 < run.length) {
        tokens.add(run.slice(i, i + 2));
      }
    }
  }

  return [...tokens].join(' ');
}

export function buildFtsMatchQuery(terms) {
  if (!Array.isArray(terms) || terms.length === 0) return null;
  const quoted = new Set();
  for (const rawTerm of terms) {
    const term = sanitizeUntrustedText(String(rawTerm ?? ''), { multiline: false }).trim();
    if (!term) continue;
    let extractedAny = false;

    for (const match of term.matchAll(/[A-Za-z0-9]+/g)) {
      quoted.add(`"${match[0].toLowerCase()}"`);
      extractedAny = true;
    }

    for (const match of term.matchAll(/\p{Script=Han}+/gu)) {
      const run = match[0];
      extractedAny = true;
      if (run.length === 1) {
        quoted.add(`"${run}"`);
      } else {
        for (let i = 0; i < run.length - 1; i++) {
          quoted.add(`"${run.slice(i, i + 2)}"`);
        }
      }
    }

    // If a term contains only punctuation/wildcards (e.g. '"""' or '*'), skip FTS for safety and let LIKE handle it.
    if (!extractedAny) return null;
  }
  return quoted.size > 0 ? [...quoted].join(' ') : null;
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export function escapeLike(value) {
  return String(value).replace(/[\\%_]/g, c => '\\' + c);
}

export function normalizeRateLimitIp(raw) {
  const ip = String(raw || '').trim().split('%')[0];
  if (!ip) return 'unknown';
  if (!ip.includes(':')) return ip;
  // IPv4-mapped IPv6 (e.g. ::ffff:198.51.100.7)
  const v4Mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (v4Mapped) return v4Mapped[1];
  // Normalize IPv6 to its /64 prefix to prevent per-host address rotation bypasses.
  const parts = ip.toLowerCase().split('::');
  if (parts.length > 2) return ip.toLowerCase();
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return ip.toLowerCase();
  const full = [...left, ...Array(missing).fill('0'), ...right];
  if (full.length !== 8) return ip.toLowerCase();
  const prefix = full.slice(0, 4).map(seg => {
    const n = parseInt(seg, 16);
    return Number.isNaN(n) ? '0' : n.toString(16);
  });
  return prefix.join(':') + '::/64';
}
