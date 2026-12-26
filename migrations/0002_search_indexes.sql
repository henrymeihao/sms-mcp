-- Migration 0002: Additional query indexes and FTS5 search index for sms-mcp

CREATE INDEX IF NOT EXISTS idx_messages_source
  ON messages(source);

CREATE INDEX IF NOT EXISTS idx_messages_direction_sent
  ON messages(direction, sent_at_ms DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_messages_chat_sent
  ON messages(chat_id, sent_at_ms DESC, id DESC)
  WHERE chat_id IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts
  USING fts5(msg_id UNINDEXED, tokens, tokenize='ascii');
