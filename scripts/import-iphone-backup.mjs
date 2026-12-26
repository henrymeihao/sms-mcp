#!/usr/bin/env node
// Import historical SMS/iMessage from an unencrypted local iPhone backup (Finder / iTunes)
// or a directly exported iPhone sms.db file into your sms-mcp Cloudflare Worker.
//
// Usage:
//   SMS_MCP_URL=https://sms-mcp.<subdomain>.workers.dev \
//   SMS_MCP_INGEST_SECRET=<secret> \
//   node scripts/import-iphone-backup.mjs [--dry-run] [--backup <dir>] [--db <path-to-sms.db>] [--since 2025-01-01] [--service-only] [--include-outbound] [--include-otp]

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { readAppleMessages, summarizeTopSignatures, uploadBatches } from './lib/apple-sms.mjs';

const IOS_SMS_DB_HASH = '3d0d7e5fb2ce288813306e4d4636395e047a3d28';
const SQLITE_HEADER = Buffer.from('SQLite format 3\0', 'ascii');

function parseArgs(argv) {
  const args = {
    backupDir: '',
    db: '',
    url: process.env.SMS_MCP_URL || '',
    secret: process.env.SMS_MCP_INGEST_SECRET || '',
    dryRun: false,
    since: null,
    includeOutbound: false,
    includeOtp: false,
    serviceOnly: false,
    limit: 0,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dry-run') args.dryRun = true;
    else if (a === '--include-outbound') args.includeOutbound = true;
    else if (a === '--include-otp') args.includeOtp = true;
    else if (a === '--service-only') args.serviceOnly = true;
    else if (a === '--backup' && argv[i + 1]) args.backupDir = argv[++i];
    else if (a === '--db' && argv[i + 1]) args.db = argv[++i];
    else if (a === '--url' && argv[i + 1]) args.url = argv[++i];
    else if (a === '--since' && argv[i + 1]) args.since = argv[++i];
    else if (a === '--limit' && argv[i + 1]) args.limit = Number(argv[++i]) || 0;
    else if (a === '--help' || a === '-h') {
      console.log(`Usage: node scripts/import-iphone-backup.mjs [options]

Options:
  --dry-run             Parse locally and print stats without uploading
  --backup <dir>        Specific iPhone backup directory (default: newest under ~/Library/Application Support/MobileSync/Backup)
  --db <path>           Direct path to an exported iPhone sms.db SQLite file
  --since YYYY-MM-DD    Only include messages on/after this date (UTC)
  --service-only        Only include commercial/service SMS (【signature】 or 95xxx/106xxx/100xx/123xx)
  --include-outbound    Also include messages sent by you (default: inbound only)
  --include-otp         Disable local OTP filtering (default: OTP messages skipped locally)
  --url <https://...>   Worker base URL (or env SMS_MCP_URL)
  --limit <n>           Max messages to read

Environment:
  SMS_MCP_URL           Your Worker base URL (e.g. https://sms-mcp.<subdomain>.workers.dev)
  SMS_MCP_INGEST_SECRET Your Worker INGEST_SECRET
`);
      process.exit(0);
    }
  }
  return args;
}

function locateSmsDb(args) {
  if (args.db) return args.db;

  let backupDir = args.backupDir;
  if (!backupDir) {
    const root = join(homedir(), 'Library', 'Application Support', 'MobileSync', 'Backup');
    if (!existsSync(root)) {
      throw new Error(
        `No iPhone backup folder found at ${root}. Create an unencrypted local backup in Finder first, or pass --db <path-to-sms.db>.`
      );
    }
    const candidates = readdirSync(root)
      .map(name => join(root, name))
      .filter(p => {
        try { return statSync(p).isDirectory(); } catch { return false; }
      })
      .sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
    if (candidates.length === 0) {
      throw new Error(`No iPhone backups found inside ${root}. Create an unencrypted backup in Finder first.`);
    }
    backupDir = candidates[0];
    console.log(`Auto-selected newest iPhone backup: ${backupDir}`);
  }

  const modernPath = join(backupDir, '3d', IOS_SMS_DB_HASH);
  const legacyPath = join(backupDir, IOS_SMS_DB_HASH);
  const dbPath = existsSync(modernPath) ? modernPath : existsSync(legacyPath) ? legacyPath : '';
  if (!dbPath) {
    throw new Error(`SMS database (${IOS_SMS_DB_HASH}) not found inside backup directory: ${backupDir}`);
  }

  // Detect encrypted iPhone backup cleanly before SQLite throws a cryptic error.
  const head = readFileSync(dbPath).subarray(0, 16);
  if (!head.equals(SQLITE_HEADER)) {
    throw new Error(
      'This iPhone backup appears to be ENCRYPTED (file does not start with SQLite header). ' +
      'Make a temporary unencrypted local backup in Finder, or export sms.db with a local tool and pass --db <path>.'
    );
  }
  return dbPath;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const dbPath = locateSmsDb(args);

  const result = readAppleMessages(dbPath, {
    source: 'iphone_backup',
    sinceRowId: 0,
    sinceIso: args.since ? `${args.since}T00:00:00Z` : null,
    includeOutbound: args.includeOutbound,
    includeOtp: args.includeOtp,
    serviceOnly: args.serviceOnly,
    limit: args.limit,
  });

  console.log('Local iPhone backup scan summary:', {
    db: dbPath,
    ...result.stats,
  });
  console.log('Top extracted senders/signatures:', summarizeTopSignatures(result.messages));

  if (args.dryRun) {
    console.log('\n--dry-run enabled: nothing uploaded.');
    return;
  }

  if (!args.url || !args.secret) {
    console.error('Missing SMS_MCP_URL or SMS_MCP_INGEST_SECRET. Set them in env or pass --dry-run.');
    process.exit(1);
  }

  if (result.messages.length === 0) {
    console.log('No messages matched filters to upload.');
    return;
  }

  const upload = await uploadBatches(result.messages, {
    endpoint: args.url,
    secret: args.secret,
  });
  console.log('Upload complete:', upload);
}

main().catch(err => {
  console.error(err.message || err);
  process.exit(1);
});
