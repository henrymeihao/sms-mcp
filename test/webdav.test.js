import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import {
  isWebdavConfigured,
  resolveInboxConfig,
  parseWebdavInboxXml,
  drainWebdavInbox,
} from '../src/webdav.js';

const migration0001 = readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8');
const migration0002 = readFileSync(new URL('../migrations/0002_search_indexes.sql', import.meta.url), 'utf8');

function createMockD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(migration0001);
  sqlite.exec(migration0002);

  function makeStatement(sql, bound = []) {
    return {
      bind(...params) {
        return makeStatement(sql, params);
      },
      async all() {
        const stmt = sqlite.prepare(sql);
        return { results: stmt.all(...bound) };
      },
      async first() {
        const stmt = sqlite.prepare(sql);
        const row = stmt.get(...bound);
        return row === undefined ? null : row;
      },
      async run() {
        const stmt = sqlite.prepare(sql);
        const info = stmt.run(...bound);
        return { success: true, meta: { changes: Number(info.changes ?? 0) } };
      },
      _execSync() {
        const stmt = sqlite.prepare(sql);
        if (/^\s*SELECT\b/i.test(sql)) {
          return { results: stmt.all(...bound) };
        }
        const info = stmt.run(...bound);
        return { success: true, meta: { changes: Number(info.changes ?? 0) } };
      },
    };
  }

  return {
    sqlite,
    prepare(sql) {
      return makeStatement(sql);
    },
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const results = statements.map(st => st._execSync());
        sqlite.exec('COMMIT');
        return results;
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
    },
  };
}

test('isWebdavConfigured and resolveInboxConfig validate base URL and inbox directory safely', () => {
  assert.equal(isWebdavConfigured({}), false);
  assert.equal(isWebdavConfigured({ WEBDAV_INBOX_DIR: 'sms-mcp-inbox', WEBDAV_USERNAME: 'u' }), false);
  assert.equal(
    isWebdavConfigured({ WEBDAV_INBOX_DIR: 'sms-mcp-inbox', WEBDAV_USERNAME: 'u@example.com', WEBDAV_PASSWORD: 'p' }),
    true
  );

  const cfg = resolveInboxConfig({ WEBDAV_INBOX_DIR: '/sms-mcp-inbox/' });
  assert.equal(cfg.inboxUrl, 'https://dav.jianguoyun.com/dav/sms-mcp-inbox/');
  assert.equal(cfg.origin, 'https://dav.jianguoyun.com');
  assert.equal(cfg.basePath, '/dav/sms-mcp-inbox/');

  const nested = resolveInboxConfig({
    WEBDAV_BASE_URL: 'https://cloud.example.com/remote.php/dav/files/alice/',
    WEBDAV_INBOX_DIR: 'queues/sms inbox',
  });
  assert.equal(nested.inboxUrl, 'https://cloud.example.com/remote.php/dav/files/alice/queues/sms%20inbox/');

  assert.throws(() => resolveInboxConfig({ WEBDAV_INBOX_DIR: '../obsidian' }), /unsafe path/i);
  assert.throws(() => resolveInboxConfig({ WEBDAV_INBOX_DIR: '.hidden' }), /unsafe path/i);
  assert.throws(() => resolveInboxConfig({ WEBDAV_BASE_URL: 'http://dav.jianguoyun.com/dav', WEBDAV_INBOX_DIR: 'inbox' }), /HTTPS/);
  assert.throws(() => resolveInboxConfig({ WEBDAV_BASE_URL: 'https://user:pass@dav.jianguoyun.com/dav', WEBDAV_INBOX_DIR: 'inbox' }), /HTTPS/);
});

test('parseWebdavInboxXml extracts only direct non-hidden JSON files, ignores dirs/foreign origins, and sorts oldest-first', () => {
  const cfg = resolveInboxConfig({ WEBDAV_INBOX_DIR: 'sms-mcp-inbox' });
  const xml = `<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/sms-mcp-inbox/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/sms-mcp-inbox/subdir/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/sms-mcp-inbox/.DS_Store</d:href>
    <d:propstat>
      <d:prop><d:resourcetype/><d:getcontentlength>10</d:getcontentlength></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/sms-mcp-inbox/readme.txt</d:href>
    <d:propstat>
      <d:prop><d:resourcetype/><d:getcontentlength>42</d:getcontentlength></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>https://evil.example.com/dav/sms-mcp-inbox/spoof.json</d:href>
    <d:propstat>
      <d:prop><d:resourcetype/><d:getcontentlength>42</d:getcontentlength></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/sms-mcp-inbox/20261227-b.json</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype/>
        <d:getcontentlength>128</d:getcontentlength>
        <d:getlastmodified>Sun, 27 Dec 2026 14:10:00 GMT</d:getlastmodified>
        <d:getetag>"etag-b"</d:getetag>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/sms-mcp-inbox/%E7%9F%AD%E4%BF%A1-a.json</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype/>
        <d:getcontentlength>96</d:getcontentlength>
        <d:getlastmodified>Sun, 27 Dec 2026 14:05:00 GMT</d:getlastmodified>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>`;

  const entries = parseWebdavInboxXml(xml, cfg);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].name, '短信-a.json');
  assert.equal(entries[0].url, 'https://dav.jianguoyun.com/dav/sms-mcp-inbox/%E7%9F%AD%E4%BF%A1-a.json');
  assert.equal(entries[1].name, '20261227-b.json');
  assert.equal(entries[1].etag, '"etag-b"');

  assert.throws(
    () => parseWebdavInboxXml('<!DOCTYPE foo><d:multistatus/>', cfg),
    /unsafe XML/i
  );
});

test('drainWebdavInbox ingests SMS with Last-Modified fallback, filters OTP, defers fresh corrupt JSON, deletes stale poison JSON, and preserves files on D1 failure', async () => {
  const db = createMockD1();
  const nowMs = Date.parse('2026-12-27T14:20:00.000Z');

  // Virtual WebDAV store
  const files = new Map([
    [
      '01-flight.json',
      {
        body: JSON.stringify({
          sender: '95583',
          body: '【中国国航】您的CA1858航班将于明日08:30起飞。',
          source: 'ios_shortcut',
        }),
        lastModified: 'Sun, 27 Dec 2026 14:10:00 GMT',
      },
    ],
    [
      '02-otp.json',
      {
        body: JSON.stringify({
          sender: '10690001',
          body: '【某平台】您的登录验证码是 123456，5分钟内有效，请勿泄露他人。',
          source: 'ios_shortcut',
        }),
        lastModified: 'Sun, 27 Dec 2026 14:11:00 GMT',
      },
    ],
    [
      '03-dup.json',
      {
        body: JSON.stringify({
          sender: '95583',
          body: '【中国国航】您的CA1858航班将于明日08:30起飞。',
          source: 'ios_shortcut',
        }),
        lastModified: 'Sun, 27 Dec 2026 14:11:30 GMT',
      },
    ],
    [
      '04-stale-bad.json',
      {
        body: '{broken json',
        lastModified: 'Sun, 27 Dec 2026 14:15:00 GMT', // 5 minutes old -> delete poison
      },
    ],
    [
      '05-fresh-bad.json',
      {
        body: '{half uploaded',
        lastModified: 'Sun, 27 Dec 2026 14:19:40 GMT', // 20s old -> defer, keep!
      },
    ],
  ]);

  const deletedNames = [];
  const expectedAuth = 'Basic ' + Buffer.from('alice@example.com:app-pass-123').toString('base64');

  const mockFetcher = async (url, init = {}) => {
    assert.equal(init.headers?.Authorization, expectedAuth);
    assert.equal(init.redirect, 'manual');

    if (init.method === 'PROPFIND') {
      const itemsXml = [...files.entries()]
        .map(
          ([name, f]) => `
        <d:response>
          <d:href>/dav/sms-mcp-inbox/${encodeURIComponent(name)}</d:href>
          <d:propstat>
            <d:prop>
              <d:resourcetype/>
              <d:getcontentlength>${Buffer.byteLength(f.body, 'utf8')}</d:getcontentlength>
              <d:getlastmodified>${f.lastModified}</d:getlastmodified>
            </d:prop>
            <d:status>HTTP/1.1 200 OK</d:status>
          </d:propstat>
        </d:response>`
        )
        .join('');
      return new Response(
        `<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/sms-mcp-inbox/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>${itemsXml}</d:multistatus>`,
        { status: 207, headers: { 'Content-Type': 'application/xml' } }
      );
    }

    const name = decodeURIComponent(new URL(url).pathname.split('/').pop());
    if (init.method === 'GET') {
      const f = files.get(name);
      if (!f) return new Response('Not Found', { status: 404 });
      return new Response(f.body, {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Last-Modified': f.lastModified,
        },
      });
    }

    if (init.method === 'DELETE') {
      if (!files.has(name)) return new Response('Not Found', { status: 404 });
      files.delete(name);
      deletedNames.push(name);
      return new Response(null, { status: 204 });
    }

    throw new Error('Unexpected method: ' + init.method);
  };

  const env = {
    SMS_DB: db,
    FILTER_OTP: 'true',
    DEFAULT_TZ_OFFSET_MINUTES: '480',
    WEBDAV_INBOX_DIR: 'sms-mcp-inbox',
    WEBDAV_USERNAME: 'alice@example.com',
    WEBDAV_PASSWORD: 'app-pass-123',
  };

  const res = await drainWebdavInbox(env, { fetcher: mockFetcher, nowMs });
  assert.equal(res.configured, true);
  assert.equal(res.scanned, 5);
  assert.equal(res.processed, 3);
  assert.equal(res.inserted, 1);
  assert.equal(res.skipped_otp, 1);
  assert.equal(res.skipped_duplicate, 1);
  assert.equal(res.rejected, 1);
  assert.equal(res.deferred, 1);
  assert.equal(res.deleted, 4);
  assert.equal(res.failed, 0);
  assert.equal(res.remaining, 0);

  // Fresh malformed file was kept; all others were deleted
  assert.deepEqual([...files.keys()], ['05-fresh-bad.json']);
  assert.deepEqual(deletedNames, ['01-flight.json', '02-otp.json', '03-dup.json', '04-stale-bad.json']);

  // Verify the inserted row used WebDAV Last-Modified as sent_at!
  const rows = db.sqlite.prepare('SELECT sender, signature, sent_at, source, body FROM messages').all();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].sender, '95583');
  assert.equal(rows[0].signature, '中国国航');
  assert.equal(rows[0].source, 'ios_shortcut');
  assert.equal(rows[0].sent_at, '2026-12-27T14:10:00.000Z');

  // Now simulate transient D1 failure: file must NOT be deleted!
  files.clear();
  files.set('06-retry.json', {
    body: JSON.stringify({ sender: '95555', body: '【招商银行】消费人民币88.00元。' }),
    lastModified: 'Sun, 27 Dec 2026 14:21:00 GMT',
  });
  const brokenDb = {
    prepare() { throw new Error('D1 temporarily unavailable'); },
    batch() { throw new Error('D1 temporarily unavailable'); },
  };
  const failRes = await drainWebdavInbox(
    { ...env, SMS_DB: brokenDb },
    { fetcher: mockFetcher, nowMs: nowMs + 60_000 }
  );
  assert.equal(failRes.failed, 1);
  assert.equal(failRes.deleted, 0);
  assert.equal(failRes.error, 'ingest_failed');
  assert.equal(files.has('06-retry.json'), true);

  // Unconfigured env makes zero network requests
  let called = false;
  const unconf = await drainWebdavInbox(
    { SMS_DB: db },
    { fetcher: async () => { called = true; return new Response(''); } }
  );
  assert.equal(unconf.configured, false);
  assert.equal(called, false);
});
