// One session with an official TypeScript SDK. Reads a JSON plan, prints a JSON result.
import { readFileSync } from 'node:fs';

const plan = JSON.parse(readFileSync(0, 'utf8'));
const info = { name: 'check', version: '1.0.0' };
let client, StdioClientTransport;
if (plan.sdk === 'v1') {
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  ({ StdioClientTransport } = await import('@modelcontextprotocol/sdk/client/stdio.js'));
  client = new Client(info);
} else {
  const { Client } = await import('@modelcontextprotocol/client');
  ({ StdioClientTransport } = await import('@modelcontextprotocol/client/stdio'));
  client = new Client(info, { versionNegotiation: { mode: plan.mode } });
}
await client.connect(new StdioClientTransport({ command: plan.command, args: plan.args, env: plan.env }));
const tools = (await client.listTools()).tools.map(tool => tool.name);
const results = [];
for (const [name, args] of plan.calls) {
  const result = await client.callTool({ name, arguments: args });
  results.push({ error: Boolean(result.isError), text: result.content.map(part => part.text ?? '').join('') });
}
let cancelled = null;
if (plan.cancel) {
  const stop = new AbortController();
  setTimeout(() => stop.abort(), 1000);
  const start = Date.now();
  try {
    const [name, args] = plan.cancel;
    plan.sdk === 'v1'
      ? await client.callTool({ name, arguments: args }, undefined, { signal: stop.signal })
      : await client.callTool({ name, arguments: args }, { signal: stop.signal });
    cancelled = false;
  } catch {
    const after = await client.callTool({ name: plan.calls[0][0], arguments: plan.calls[0][1] });
    cancelled = Date.now() - start < 10000 && !after.isError;
  }
}
await client.close();
console.log(JSON.stringify({ tools, results, cancelled }));
