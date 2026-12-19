import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { createMcpRuntime } from '../src/mcp.ts';
import { createBashRuntime } from '../src/bash.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

async function start() {
  const child = spawn(process.execPath, ['src/kernel.ts'], { cwd: root, stdio: ['pipe', 'pipe', 'pipe'] });
  const events = [];
  let buffer = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buffer += chunk;
    for (;;) {
      const index = buffer.indexOf('\n');
      if (index < 0) break;
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 1);
      if (line) events.push(JSON.parse(line));
    }
  });
  const wait = async predicate => {
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      const value = events.find(predicate);
      if (value) return value;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    throw new Error(JSON.stringify(events));
  };
  await wait(event => event.event === 'ready');
  return { child, events, wait, send: request => child.stdin.write(JSON.stringify(request) + '\n') };
}

test('TypeScript state and top-level await persist', async t => {
  const kernel = await start();
  t.after(() => kernel.child.kill('SIGKILL'));
  kernel.send({ type: 'execute', id: 'a', code: 'const greeting: string = "hello"; await Promise.resolve(); greeting' });
  assert.match((await kernel.wait(event => event.event === 'result' && event.id === 'a')).text, /hello/);
  kernel.send({ type: 'execute', id: 'b', code: 'greeting + " world"' });
  assert.match((await kernel.wait(event => event.event === 'result' && event.id === 'b')).text, /hello world/);
});

test('host request reply round-trip', async t => {
  const kernel = await start();
  t.after(() => kernel.child.kill('SIGKILL'));
  kernel.send({ type: 'execute', id: 'host', code: 'await rlm.host_request("test.echo", { value: 42 })' });
  const request = await kernel.wait(event => event.event === 'host_request');
  kernel.send({ type: 'host_reply', id: request.id, data: { status: 'ok', result: { echoed: 42 } } });
  assert.match((await kernel.wait(event => event.event === 'result' && event.id === 'host')).text, /echoed: 42/);
});

test('interrupt rejects an awaited cell without retiring the Node worker', async t => {
  const kernel = await start();
  t.after(() => kernel.child.kill('SIGKILL'));
  kernel.send({ type: 'execute', id: 'wait', code: "console.log('waiting-for-interrupt'); await new Promise(() => {})" });
  await kernel.wait(event => event.event === 'stdout' && event.id === 'wait' && event.text.includes('waiting-for-interrupt'));
  kernel.child.kill('SIGINT');
  const done = await kernel.wait(event => event.event === 'done' && event.id === 'wait');
  assert.equal(done.status, 'error');
  assert.equal(kernel.child.exitCode, null);
  kernel.send({ type: 'execute', id: 'after', code: '40 + 2' });
  assert.match((await kernel.wait(event => event.event === 'result' && event.id === 'after')).text, /42/);
});

test('MCP host inventory, allow/deny policy, and tool results', async () => {
  const calls = [];
  const runtime = createMcpRuntime(async (type, payload = {}) => {
    calls.push({ type, payload });
    if (type === 'mcp.list_plugins') return { plugins: [{ name: 'demo', apiKey: 'must-not-leak' }], nextCursor: null };
    if (type === 'mcp.search_plugins') return { plugins: [{ name: 'demo' }], nextCursor: null };
    if (type === 'mcp.list_connections') return { connections: [{ server: 'demo', connected: true, accessToken: 'secret' }] };
    if (type === 'mcp.config') return { type: 'http', enabledTools: ['safe'], disabledTools: ['blocked'] };
    throw new Error('unexpected host request ' + type);
  }, async () => ({
    async listTools() {
      return { tools: [
        { name: 'safe', description: 'safe tool', inputSchema: { type: 'object' } },
        { name: 'blocked', description: 'blocked tool', inputSchema: {} },
      ] };
    },
    async callTool({ name }) { return { content: [{ type: 'text', text: name }] }; },
    async close() {},
  }));
  const plugins = await runtime.listPlugins({ limit: 5 });
  assert.equal(plugins.plugins[0].apiKey, undefined);
  assert.deepEqual(await runtime.listTools('demo'), [{ name: 'safe', description: 'safe tool', inputSchema: { type: 'object' } }]);
  assert.equal(await runtime.callTool('demo', 'safe'), 'safe');
  await assert.rejects(runtime.callTool('demo', 'blocked'), /no available tool/);
  assert.equal((await runtime.listConnections())[0].accessToken, undefined);
  assert.ok(calls.some(call => call.type === 'mcp.config' && call.payload.server === 'demo'));
});

test('MCP error responses remain errors', async () => {
  const runtime = createMcpRuntime(async () => ({ type: 'http' }), async () => ({
    async listTools() { return { tools: [{ name: 'fail' }] }; },
    async callTool() { return { isError: true, content: [{ type: 'text', text: 'tool failed' }] }; },
    async close() {},
  }));
  await assert.rejects(runtime.callTool('demo', 'fail'), /tool failed/);
});

test('bash handles emit activity and preserve command results', async () => {
  const displays = [];
  const runtime = createBashRuntime({
    output() {},
    display(data) { displays.push(data); },
    async hostRequest() { return {}; },
  });
  const handle = runtime.bash("printf 'hello\\n'");
  const result = await handle;
  assert.equal(result.exitCode, 0);
  assert.match(result.stdout, /hello/);
  assert.ok(displays.some(item => item['application/vnd.prime-agent.bash-activity+json']?.active === true));
  assert.ok(displays.some(item => item['application/vnd.prime-agent.bash-activity+json']?.active === false));
  await runtime.close();
});
