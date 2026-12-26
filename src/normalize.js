// Pure normalization, Chinese SMS signature extraction, and OTP filtering.
// Shared between the Cloudflare Worker and local Mac/iPhone sync scripts.

const GENERIC_SIGNATURES = new Set([
  '验证码', '驗證碼', '通知', '提醒', '提示', '温馨提示', '溫馨提示', '重要通知', '系统通知', '系統通知', '短信通知', '短訊通知',
  '广告', '廣告', '退订', '退訂', '回复', '回覆', '紧急', '緊急', '重要', '公告'
]);

// Strong OTP keywords (Simplified + Traditional Chinese + English).
// Intentionally excludes 取件码 / 取件碼 / 提货码 / 核销码 / 订单号 / 登机口.
const OTP_TERM_CN = /(验证码|驗證碼|校验码|校驗碼|动态码|動態碼|动态密码|動態密碼|保安编码|保安編碼|登录码|登入碼|登陆码|确认码|確認碼|安全码|安全碼|认证码|認證碼|核实码|核實碼|短信口令|短訊口令|一次性密码|一次性密碼|一次性验证码|一次性驗證碼|随机码|隨機碼|授权码|授權碼)/;
const OTP_TERM_EN = /\b(verification\s+code|security\s+code|one[-\s]?time\s+(?:password|passcode|code)|passcode|login\s+code|sign[-\s]?in\s+code|auth(?:entication)?\s+code|otp|2fa\s+code|mfa\s+code)\b/i;

// Code token (4-8 digits or mixed uppercase/digit 6-char code) or clear OTP delivery wording.
const OTP_CODE_TOKEN = /(?:^|[^\dA-Za-z])(\d{4,8}|(?=[A-Z0-9]{6,8}(?:$|[^\dA-Za-z]))(?=.*\d)[A-Z0-9]{6,8})(?:$|[^\dA-Za-z])/;
const OTP_DELIVERY_PHRASE = /(切勿泄露|切勿洩露|请勿泄露|請勿洩露|切勿告知|请勿告知|請勿告知|请勿转发|請勿轉發|不要告诉|不要告訴|切勿向他人透露|請勿向他人透露|分钟内有效|分鐘內有效|秒内有效|秒內有效|do\s+not\s+share|never\s+share|expires?\s+in\s+\d+\s*(?:min|sec))/i;

// High-value non-OTP messages that should not be falsely discarded even if they mention a tip.
const NON_OTP_TRANSACTION_HINT = /(航班|值机|登機|登机口|机票|機票|车次|車次|检票口|檢票口|候车室|取件码|取件碼|提货码|提貨碼|快递柜|快遞櫃|已签收|已簽收|已派送|账单|賬單|月結單|还款|還款|余额|餘額|消费人民币|消費|港幣|HKD|收入人民币|支出人民币|入账|入賬|扣款|過數|轉賬|发票|發票|电子客票|行程单|酒店预订|酒店預訂|入住)/;

export function normalizeBody(raw) {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/\u0000/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/\uFFFC/g, '')
    .trim();
}

export function normalizeSender(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.replace(/\u0000/g, '').trim();
  if (!trimmed) return '';
  // Normalize phone-like handles (strip spaces, hyphens, parentheses, non-breaking spaces).
  if (/^\+?[\d\s\-()]{5,24}$/.test(trimmed)) {
    return trimmed.replace(/[\s\-()]/g, '').slice(0, 64);
  }
  return trimmed.slice(0, 120);
}

export function extractSignature(body) {
  if (typeof body !== 'string' || !body) return null;
  const trimmed = body.trim();
  // Prefer leading 【签名】 or trailing 【签名】 (standard Chinese SMS carrier format).
  const leading = trimmed.match(/^【([^【】\n]{2,24})】/);
  if (leading) {
    const candidate = leading[1].trim();
    if (isValidSignature(candidate)) return candidate;
  }
  const trailing = trimmed.match(/【([^【】\n]{2,24})】\s*$/);
  if (trailing) {
    const candidate = trailing[1].trim();
    if (isValidSignature(candidate)) return candidate;
  }
  // Fallback: leading [Brand] (e.g. [Air China] or [招商银行]).
  const bracket = trimmed.match(/^\[([^\[\]\n]{2,24})\]/);
  if (bracket) {
    const candidate = bracket[1].trim();
    if (isValidSignature(candidate)) return candidate;
  }
  return null;
}

function isValidSignature(candidate) {
  if (!candidate || candidate.length < 2 || candidate.length > 24) return false;
  if (/^\d+$/.test(candidate)) return false;
  if (GENERIC_SIGNATURES.has(candidate)) return false;
  return true;
}

export function isOtpMessage(body) {
  const text = normalizeBody(body);
  if (!text) return false;
  const hasOtpTerm = OTP_TERM_CN.test(text) || OTP_TERM_EN.test(text);
  if (!hasOtpTerm) return false;
  // If a long message clearly carries travel/parcel/billing info and doesn't look like a short OTP, keep it.
  if (text.length > 180 && NON_OTP_TRANSACTION_HINT.test(text) && !OTP_DELIVERY_PHRASE.test(text)) {
    return false;
  }
  // Remove leading/trailing 【signature】 before checking for code digits so numeric brands don't trigger.
  const withoutSig = text.replace(/^【[^【】\n]{2,24}】/, '').replace(/【[^【】\n]{2,24}】\s*$/, '');
  return OTP_CODE_TOKEN.test(withoutSig) || OTP_DELIVERY_PHRASE.test(withoutSig);
}

export function parseSentAt(value, fallbackMs = Date.now(), defaultTzOffsetMinutes = 0) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    // Distinguish seconds vs milliseconds.
    const ms = value > 1e12 ? Math.trunc(value) : Math.trunc(value * 1000);
    if (ms >= 946684800000 && ms <= 4102444800000) {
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
        const ms = Date.parse(raw);
        if (Number.isFinite(ms)) return { sent_at: new Date(ms).toISOString(), sent_at_ms: ms };
      }
      // Common local timestamp formats from iOS Shortcuts: "2026-12-26 16:30:00" or "2026/12/26 16:30"
      const m = raw.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
      if (m) {
        const [, y, mo, d, h = '0', mi = '0', s = '0'] = m;
        const utcMs = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s)) - defaultTzOffsetMinutes * 60_000;
        if (Number.isFinite(utcMs)) return { sent_at: new Date(utcMs).toISOString(), sent_at_ms: utcMs };
      }
      // Generic Date.parse fallback.
      const parsed = Date.parse(raw);
      if (Number.isFinite(parsed)) {
        return { sent_at: new Date(parsed).toISOString(), sent_at_ms: parsed };
      }
    }
  }
  const safeMs = Math.trunc(fallbackMs);
  return { sent_at: new Date(safeMs).toISOString(), sent_at_ms: safeMs };
}

export function dateBoundaryToMs(dateStr, boundary, defaultTzOffsetMinutes = 0) {
  if (typeof dateStr !== 'string') return null;
  const raw = dateStr.trim();
  if (!raw) return null;
  // Full ISO timestamp with timezone.
  if (raw.includes('T') && /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw)) {
    const ms = Date.parse(raw);
    return Number.isFinite(ms) ? ms : null;
  }
  const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const [, y, mo, d] = m;
  const offsetMs = defaultTzOffsetMinutes * 60_000;
  if (boundary === 'start') {
    return Date.UTC(Number(y), Number(mo) - 1, Number(d), 0, 0, 0, 0) - offsetMs;
  }
  return Date.UTC(Number(y), Number(mo) - 1, Number(d), 23, 59, 59, 999) - offsetMs;
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export function escapeLike(value) {
  return String(value).replace(/[\\%_]/g, c => '\\' + c);
}
