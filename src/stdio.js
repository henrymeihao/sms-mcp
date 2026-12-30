import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer } from './mcp.js';

const server = createServer(process.env);
const transport = new StdioServerTransport();

async function shutdown() {
  try {
    await server.close();
  } catch {
    // ignore shutdown errors
  }
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

await server.connect(transport);
