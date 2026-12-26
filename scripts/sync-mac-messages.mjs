#!/usr/bin/env node
// Sync historical & incremental SMS/iMessage from macOS ~/Library/Messages/chat.db
// to your self-hosted sms-mcp Cloudflare Worker.
//
// Usage:
//   SMS_MCP_URL=https://sms-mcp.<subdomain>.workers.dev \
//   SMS_MCP_INGEST_SECRET=<secret> \
//   node scripts/sync-mac-messages.mjs [--dry-run] [--since 2025-01-01] [--service-only] [--include-outbound] [--include-otp] [--reset-cursor] [--db /path/to/chat.db]

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseSinceArg, readAppleMessages, summarizeTopSignatures, uploadBatches } from './lib/apple-sms.mjs';

function parseArgs(argv) {
  const args = {
    db: join(homedir(), 'Library', 'Messages', 'chat.db'),
    stateFile: join(homedir(), '.sms-mcp-mac-sync.json'),
    url: process.env.SMS_MCP_URL || '',
    secret: process.env.SMS_MCP_INGEST_SECRET || '',
    dryRun: false,
    since: null,
    includeOutbound: false,
    includeOtp: false,
    serviceOnly: false,
    resetCursor: false,
    limit: 0,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dry-run') args.dryRun = true;
    else if (a === '--include-outbound') args.includeOutbound = true;
    else if (a === '--include-otp') args.includeOtp = true;
    else if (a === '--service-only') args.serviceOnly = true;
    else if (a === '--reset-cursor') args.resetCursor = true;
    else if (a === '--db' && argv[i + 1]) args.db = argv[++i];
    else if (a === '--state-file' && argv[i + 1]) args.stateFile = argv[++i];
    else if (a === '--url' && argv[i + 1]) args.url = argv[++i];
    else if (a === '--since' && argv[i + 1]) args.since = argv[++i];
    else if (a === '--limit' && argv[i + 1]) args.limit = Number(argv[++i]) || 0;
    else if (a === '--help' || a === '-h') {
      console.log(`Usage: node scripts/sync-mac-messages.mjs [options]

Options:
  --dry-run             Parse locally and print stats without uploading
  --since YYYY-MM-DD    Only include messages on/after this date (UTC or ISO-8601 with TZ)
  --service-only        Only include commercial/service SMS (【signature】 or 95xxx/106xxx/100xx/123xx)
  --include-outbound    Also include messages sent by you (default: inbound only)
  --include-otp         Disable local OTP filtering (default: OTP messages skipped locally)
  --reset-cursor        Ignore saved incremental ROWID cursor and scan from the beginning
  --db <path>           Path to chat.db (default: ~/Library/Messages/chat.db)
  --url <https://...>   Worker base URL (or env SMS_MCP_URL)
  --limit <n>           Max messages to read (for quick smoke tests)

Environment:
  SMS_MCP_URL           Your Worker base URL (e.g. https://sms-mcp.<subdomain>.workers.dev)
  SMS_MCP_INGEST_SECRET Your Worker INGEST_SECRET
`);
      process.exit(0);
    }
  }
  return args;
}

function loadCursor(stateFile) {
  if (!existsSync(stateFile)) return 0;
  try {
    const data = JSON.parse(readFileSync(stateFile, 'utf8'));
    return Number(data.lastRowId) || 0;
  } catch {
    return 0;
  }
}

function saveCursor(stateFile, lastRowId) {
  writeFileSync(
    stateFile,
    JSON.stringify({ lastRowId, updatedAt: new Date().toISOString() }, null, 2) + '\n',
    { mode: 0o600 }
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const sinceIso = parseSinceArg(args.since);
  const sinceRowId = args.resetCursor ? 0 : loadCursor(args.stateFile);

  let result;
  try {
    result = readAppleMessages(args.db, {
      source: 'mac_chat_db',
      sinceRowId,
      sinceIso,
      includeOutbound: args.includeOutbound,
      includeOtp: args.includeOtp,
      serviceOnly: args.serviceOnly,
      limit: args.limit,
    });
  } catch (err) {
    if (String(err.message || err).includes('EPERM') || String(err.message || err).includes('permission')) {
      console.error('Permission denied reading ~/Library/Messages/chat.db.');
      console.error('Grant Full Disk Access to your terminal app in System Settings -> Privacy & Security -> Full Disk Access, then re-run.');
      process.exit(1);
    }
    throw err;
  }

  console.log('Local Mac chat.db scan summary:', {
    db: args.db,
    sinceRowId,
    maxRowId: result.maxRowId,
    ...result.stats,
  });
  console.log('Top extracted senders/signatures:', summarizeTopSignatures(result.messages));

  if (args.dryRun) {
    console.log('\n--dry-run enabled: nothing uploaded and cursor unchanged.');
    return;
  }

  if (!args.url || !args.secret) {
    console.error('Missing SMS_MCP_URL or SMS_MCP_INGEST_SECRET. Set them in env or pass --dry-run.');
    process.exit(1);
  }

  if (result.messages.length === 0) {
    console.log('No new messages to upload.');
    if (result.maxRowId > sinceRowId) saveCursor(args.stateFile, result.maxRowId);
    return;
  }

  const upload = await uploadBatches(result.messages, {
    endpoint: args.url,
    secret: args.secret,
  });
  console.log('Upload complete:', upload);
  if (args.limit === 0 && result.maxRowId > sinceRowId) {
    saveCursor(args.stateFile, result.maxRowId);
    console.log(`Saved incremental cursor (lastRowId=${result.maxRowId}) to ${args.stateFile}`);
  }
}

main().catch(err => {
  console.error(err.message || err);
  process.exit(1);
});
