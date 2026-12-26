-- Initial schema for sms-mcp (Cloudflare D1 / SQLite)
-- Designed for single-owner read-only MCP consumption, low write amplification,
-- and cross-source deduplication (iOS Shortcuts + Mac chat.db + iPhone backup).

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  body_hash TEXT NOT NULL,
  source TEXT NOT NULL,                      -- ios_shortcut | mac_chat_db | iphone_backup | manual
  source_msg_id TEXT,                        -- Apple GUID / stable external identifier when available
  sender TEXT NOT NULL,                      -- Normalized phone / service code / handle
  sender_name TEXT,                          -- Contact name or brand label if known
  signature TEXT,                            -- Extracted Chinese SMS signature e.g. 中国国航 from 【中国国航】
  direction TEXT NOT NULL DEFAULT 'inbound', -- inbound | outbound
  service TEXT NOT NULL DEFAULT 'SMS',       -- SMS | iMessage | RCS | unknown
  chat_id TEXT,                              -- Optional thread / conversation identifier
  body TEXT NOT NULL,                        -- Normalized plain text body
  sent_at TEXT NOT NULL,                     -- ISO-8601 UTC timestamp
  sent_at_ms INTEGER NOT NULL,               -- Epoch milliseconds for fast indexed sorting & range queries
  has_attachments INTEGER NOT NULL DEFAULT 0,
  ingested_at TEXT NOT NULL                  -- ISO-8601 UTC timestamp
);

-- Exact provenance uniqueness when source_msg_id is provided (e.g. Apple GUID).
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_source_msg_unique
  ON messages(source_msg_id)
  WHERE source_msg_id IS NOT NULL;

-- Fast cross-source deduplication window lookup (e.g. iOS Shortcut + Mac chat.db).
CREATE INDEX IF NOT EXISTS idx_messages_body_hash_time
  ON messages(body_hash, sent_at_ms);

-- Primary reverse-chronological listing and cursor pagination.
CREATE INDEX IF NOT EXISTS idx_messages_sent_at
  ON messages(sent_at_ms DESC, id DESC);

-- Sender and brand-signature scoped queries.
CREATE INDEX IF NOT EXISTS idx_messages_sender_sent
  ON messages(sender, sent_at_ms DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_messages_signature_sent
  ON messages(signature, sent_at_ms DESC, id DESC)
  WHERE signature IS NOT NULL;
