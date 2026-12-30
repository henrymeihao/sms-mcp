import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function runStdioSession(messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['src/stdio.js'], {
      cwd: rootDir,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        ...process.env,
        PUBLIC_ORIGIN: 'https://sms-mcp.example.workers.dev',
      },
    });

    const responses = [];
    let buffer = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`stdio server timed out. stderr=${stderr}`));
    }, 8000);

    child.stderr.on('data', chunk => {
      stderr += chunk.toString('utf8');
    });

    child.stdout.on('data', chunk => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        responses.push(JSON.parse(trimmed));
      }
      if (responses.length >= 2) {
        clearTimeout(timer);
        child.kill('SIGTERM');
      }
    });

    child.on('error', err => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', () => {
      clearTimeout(timer);
      resolve({ responses, stderr });
    });

    for (const msg of messages) {
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    }
  });
}

test('stdio server responds to initialize and tools/list without D1 binding', async () => {
  const { responses } = await runStdioSession([
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'stdio-test', version: '1.0.0' },
      },
    },
    {
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    },
    {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
      params: {},
    },
  ]);

  const initRes = responses.find(r => r.id === 1);
  assert.ok(initRes?.result?.serverInfo?.name === 'sms-mcp');

  const listRes = responses.find(r => r.id === 2);
  const names = (listRes?.result?.tools || []).map(t => t.name).sort();
  assert.deepEqual(names, [
    'get_message_context',
    'get_sms_stats',
    'list_recent_messages',
    'list_senders',
    'search_messages',
  ]);
});
