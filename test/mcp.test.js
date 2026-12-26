import test from 'node:test';
import assert from 'node:assert/strict';
import { handleMcp } from '../src/mcp.js';
import { normalizeRateLimitIp } from '../src/normalize.js';

function assertNoStoreHeaders(resp) {
  assert.equal(resp.headers.get('cache-control'), 'no-store');
  assert.equal(resp.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(resp.headers.get('referrer-policy'), 'no-referrer');
}

test('handleMcp rejects JSON-RPC batch arrays, non-POST, oversized payloads, invalid JSON, and sets NO_STORE on all responses', async () => {
  const url = 'https://sms-mcp.example.test/mcp';
  const env = {};

  // 405 Method Not Allowed
  const getResp = await handleMcp(new Request(url, { method: 'GET' }), env);
  assert.equal(getResp.status, 405);
  assert.equal(getResp.headers.get('allow'), 'POST');
  assertNoStoreHeaders(getResp);

  // 400 JSON-RPC batch array rejected
  const batchResp = await handleMcp(
    new Request(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify([
        { jsonrpc: '2.0', id: 1, method: 'tools/list' },
        { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      ]),
    }),
    env
  );
  assert.equal(batchResp.status, 400);
  assert.match(await batchResp.text(), /batching is not supported/i);
  assertNoStoreHeaders(batchResp);

  // 400 Invalid JSON
  const badJsonResp = await handleMcp(
    new Request(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad json',
    }),
    env
  );
  assert.equal(badJsonResp.status, 400);
  assertNoStoreHeaders(badJsonResp);

  // 413 Oversized payload
  const bigResp = await handleMcp(
    new Request(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: 'a'.repeat(70000) }),
    }),
    env
  );
  assert.equal(bigResp.status, 413);
  assertNoStoreHeaders(bigResp);

  // 200 Valid single JSON-RPC object (tools/list)
  const okResp = await handleMcp(
    new Request(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    }),
    env
  );
  assert.equal(okResp.status, 200);
  assertNoStoreHeaders(okResp);
  const body = await okResp.json();
  assert.equal(body.result.tools.length, 5);
  // Every Zod tool parameter across all 5 tools has a non-empty description
  for (const tool of body.result.tools) {
    const props = tool.inputSchema?.properties || {};
    for (const [paramName, schema] of Object.entries(props)) {
      assert.ok(
        typeof schema.description === 'string' && schema.description.trim().length > 0,
        `Missing description on ${tool.name}.${paramName}`
      );
    }
  }
});

test('normalizeRateLimitIp normalizes IPv6 addresses to /64 prefixes while keeping IPv4 intact', () => {
  assert.equal(normalizeRateLimitIp('198.51.100.7'), '198.51.100.7');
  assert.equal(normalizeRateLimitIp('::ffff:198.51.100.7'), '198.51.100.7');
  assert.equal(
    normalizeRateLimitIp('2001:db8:abcd:0012:1111:2222:3333:4444'),
    '2001:db8:abcd:12::/64'
  );
  assert.equal(
    normalizeRateLimitIp('2001:db8:abcd:0012:9999:8888:7777:6666'),
    '2001:db8:abcd:12::/64'
  );
  assert.equal(normalizeRateLimitIp('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(normalizeRateLimitIp('::1'), '0:0:0:0::/64');
  assert.equal(normalizeRateLimitIp(''), 'unknown');
});
