import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

type JsonObject = Record<string, unknown>;
type HostRequest = (type: string, payload?: JsonObject) => Promise<any>;
interface McpClientLike {
  listTools(): Promise<{ tools: any[] }>;
  callTool(params: { name: string; arguments: JsonObject }): Promise<any>;
  close(): Promise<void>;
}
interface Connection { server: string; config: JsonObject; client: McpClientLike; tools: Map<string, any>; openedAt: number }
type ConnectFactory = (server: string, config: JsonObject, hostRequest: HostRequest) => Promise<McpClientLike>;

const EXPIRY_SKEW_MS = 30_000;
const DEFAULT_STARTUP_TIMEOUT_MS = 20_000;
const DEFAULT_CALL_TIMEOUT_MS = 60_000;
const MAX_SEARCH_CONNECTIONS = 8;
const MAX_CURSOR_CHARS = 512;
const SECRET_KEY = /(?:token|secret|password|credential|authorization|api.?key|private.?key)/i;
const SAFE_ENV = process.platform === 'win32'
  ? ['APPDATA', 'COMSPEC', 'HOMEDRIVE', 'HOMEPATH', 'LOCALAPPDATA', 'PATH', 'PATHEXT', 'PROCESSOR_ARCHITECTURE', 'SYSTEMDRIVE', 'SYSTEMROOT', 'TEMP', 'TMP', 'USERPROFILE']
  : ['HOME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'PATH', 'TMPDIR', 'USER', 'XDG_CONFIG_HOME'];

function object(value: unknown): JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as JsonObject : {};
}
function nonEmpty(value: unknown, label: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(label + ' must be a non-empty string');
  return value.trim();
}
function boundedInteger(value: unknown, fallback: number, maximum: number, label: string): number {
  if (value === undefined || value === null) return fallback;
  if (!Number.isSafeInteger(value) || Number(value) < 1) throw new TypeError(label + ' must be a positive integer');
  return Math.min(Number(value), maximum);
}
function safeError(error: unknown): string {
  const e = error instanceof Error ? error : new Error(String(error));
  const message = e.message
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [redacted]')
    .replace(/(authorization|api[-_ ]?key|token|secret|password)\s*[:=]\s*[^,\s}]+/gi, '$1=[redacted]')
    .replace(/([?&](?:access_token|token|api_key|key)=)[^&\s]+/gi, '$1[redacted]')
    .slice(0, 1200);
  return e.name + ': ' + message;
}
function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => {
      timer = setTimeout(() => reject(new Error(label + ' timed out after ' + ms + 'ms')), ms);
      timer.unref?.();
    }),
  ]).finally(() => { if (timer) clearTimeout(timer); });
}
function agentDirectory(): string {
  const configured = process.env.PRIME_AGENT_CODING_AGENT_DIR
    || process.env.PI_CODING_AGENT_DIR
    || resolve(homedir(), '.prime', 'agent');
  return resolve(configured.replace(/^~(?=$|[\\/])/, homedir()));
}
async function readAuth(provider: string): Promise<JsonObject | null> {
  try {
    const parsed: unknown = JSON.parse(await readFile(resolve(agentDirectory(), 'auth.json'), 'utf8'));
    const credential = object(object(parsed)[provider]);
    return Object.keys(credential).length ? credential : null;
  } catch { return null; }
}
function boundCredential(credential: JsonObject | null, endpoint: string): JsonObject | null {
  return credential && typeof credential.endpoint === 'string' && credential.endpoint === endpoint ? credential : null;
}
async function authHeaders(server: string, config: JsonObject, hostRequest: HostRequest): Promise<Record<string, string>> {
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(object(config.headers))) {
    if (typeof value !== 'string') throw new TypeError('MCP HTTP headers must contain strings');
    normalized[key] = value;
  }
  if (config.credentialSource === 'acp') return normalized;

  const endpoint = typeof config.url === 'string' ? config.url : '';
  const bearerEnv = typeof config.bearerTokenEnvVar === 'string' ? config.bearerTokenEnvVar : '';
  let token = bearerEnv ? (process.env[bearerEnv] || '').trim() : '';

  if (config.credentialSource === 'static-token') {
    const credential = boundCredential(await readAuth('mcp:' + server), endpoint);
    token = typeof credential?.bearer === 'string' ? credential.bearer.trim() : '';
    if (!token) throw new Error("MCP credentials for '" + server + "' are not available; connect it in Prime Agent");
    normalized.Authorization = 'Bearer ' + token;
    return normalized;
  }

  if (config.oauth === true && !token) {
    let credential = boundCredential(await readAuth('mcp:' + server), endpoint);
    const expires = credential?.expires;
    if (typeof expires === 'number' && expires <= Date.now() + EXPIRY_SKEW_MS) {
      try { await hostRequest('mcp.refresh', { server }); } catch { /* re-read below */ }
      credential = boundCredential(await readAuth('mcp:' + server), endpoint);
    }
    token = typeof credential?.access === 'string' ? credential.access.trim() : '';
    const expiry = credential?.expires;
    if (!token || (typeof expiry === 'number' && expiry <= Date.now())) {
      throw new Error("MCP credentials for '" + server + "' are not available; connect it in Prime Agent");
    }
  }
  if (token) normalized.Authorization = 'Bearer ' + token;
  else if (config.oauth === true || bearerEnv) {
    throw new Error("MCP credentials for '" + server + "' are not available; connect it in Prime Agent");
  }
  return normalized;
}

async function defaultConnect(server: string, config: JsonObject, hostRequest: HostRequest): Promise<McpClientLike> {
  if (config.type !== 'http' && config.type !== 'stdio') {
    throw new Error("MCP server '" + server + "' has an unsupported transport");
  }
  const client = new Client(
    { name: 'prime-agent-typescript-kernel', version: '1.0.0' },
    { listMaxPages: 25 },
  );
  let transport: StreamableHTTPClientTransport | StdioClientTransport;
  if (config.type === 'http') {
    const url = nonEmpty(config.url, "MCP server '" + server + "' URL");
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
      throw new Error("MCP server '" + server + "' has an invalid HTTP URL");
    }
    transport = new StreamableHTTPClientTransport(parsed, {
      requestInit: { headers: await authHeaders(server, config, hostRequest) },
      redirectPolicy: 'same-origin',
    });
  } else {
    const command = nonEmpty(config.command, "MCP server '" + server + "' command");
    const rawArgs = config.args ?? [];
    if (!Array.isArray(rawArgs) || !rawArgs.every(value => typeof value === 'string')) {
      throw new TypeError("MCP server '" + server + "' arguments must be strings");
    }
    const env: Record<string, string> = {};
    for (const name of SAFE_ENV) {
      const value = process.env[name];
      if (value !== undefined) env[name] = value;
    }
    for (const [name, reference] of Object.entries(object(config.env))) {
      if (config.credentialSource === 'acp') {
        if (typeof reference !== 'string') throw new TypeError('ACP MCP stdio env must contain string values');
        env[name] = reference;
      } else {
        const envName = object(reference).env;
        if (typeof envName !== 'string' || !envName || process.env[envName] === undefined) {
          throw new Error("MCP stdio environment reference for '" + name + "' is unavailable");
        }
        env[name] = process.env[envName]!;
      }
    }
    transport = new StdioClientTransport({
      command,
      args: rawArgs as string[],
      cwd: typeof config.cwd === 'string' ? config.cwd : process.cwd(),
      env,
      stderr: 'ignore',
    });
  }
  try {
    const startupTimeout = boundedInteger(config.startupTimeoutMs, DEFAULT_STARTUP_TIMEOUT_MS, 120_000, 'startupTimeoutMs');
    await withTimeout(client.connect(transport), startupTimeout, "MCP server '" + server + "' startup");
    return client;
  } catch (error) {
    try { await client.close(); } catch { /* cleanup only */ }
    throw error;
  }
}
function sanitizeInventory(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sanitizeInventory);
  if (value && typeof value === 'object') {
    const result: JsonObject = {};
    for (const [key, nested] of Object.entries(value as JsonObject)) {
      if (!SECRET_KEY.test(key)) result[key] = sanitizeInventory(nested);
    }
    return result;
  }
  return value;
}
function parseToolResult(result: any): unknown {
  const texts = (Array.isArray(result?.content) ? result.content : [])
    .filter((block: any) => block && block.type === 'text' && typeof block.text === 'string')
    .map((block: any) => block.text);
  if (result?.isError === true) throw new Error(texts.join('\n') || 'MCP tool returned an error');
  if (Object.prototype.hasOwnProperty.call(result ?? {}, 'structuredContent')) return result.structuredContent;
  if (texts.length) return texts.join('\n');
  if (Array.isArray(result?.content) && result.content.length) return result.content;
  return result;
}

export function createMcpRuntime(hostRequest: HostRequest, connectFactory: ConnectFactory = defaultConnect) {
  const connections = new Map<string, Connection>();
  const opening = new Map<string, Promise<Connection>>();

  async function open(serverName: string): Promise<Connection> {
    const server = nonEmpty(serverName, 'server');
    const existing = connections.get(server);
    if (existing) return existing;
    const pending = opening.get(server);
    if (pending) return pending;
    const promise = (async () => {
      const config = object(await hostRequest('mcp.config', { server }));
      if (!Object.keys(config).length) throw new Error("MCP server '" + server + "' is not declared in user settings");
      if (config.enabled === false) throw new Error("MCP server '" + server + "' is disabled");
      const client = await connectFactory(server, config, hostRequest);
      try {
        const timeout = boundedInteger(config.startupTimeoutMs, DEFAULT_STARTUP_TIMEOUT_MS, 120_000, 'startupTimeoutMs');
        const listed = await withTimeout(client.listTools(), timeout, "MCP server '" + server + "' tool discovery");
        const tools = new Map<string, any>();
        for (const tool of listed.tools) if (tool && typeof tool.name === 'string') tools.set(tool.name, tool);
        const connection: Connection = { server, config, client, tools, openedAt: Date.now() };
        connections.set(server, connection);
        return connection;
      } catch (error) {
        try { await client.close(); } catch { /* cleanup only */ }
        throw error;
      }
    })();
    opening.set(server, promise);
    try { return await promise; } finally { opening.delete(server); }
  }
  function allows(connection: Connection, name: string): boolean {
    const disabled = Array.isArray(connection.config.disabledTools)
      ? connection.config.disabledTools.filter((value): value is string => typeof value === 'string') : [];
    const enabled = Array.isArray(connection.config.enabledTools)
      ? connection.config.enabledTools.filter((value): value is string => typeof value === 'string') : [];
    return !disabled.includes(name) && (enabled.length === 0 || enabled.includes(name));
  }
  function publicTools(connection: Connection): any[] {
    return [...connection.tools.values()].filter(tool => allows(connection, tool.name)).map(tool => ({
      name: tool.name,
      description: typeof tool.description === 'string' ? tool.description : '',
      inputSchema: tool.inputSchema && typeof tool.inputSchema === 'object' ? tool.inputSchema : {},
    }));
  }
  async function listTools(server: string): Promise<any[]> { return publicTools(await open(server)); }
  async function callTool(server: string, tool: string, args: JsonObject = {}): Promise<unknown> {
    const connection = await open(server);
    const name = nonEmpty(tool, 'tool');
    if (!connection.tools.has(name) || !allows(connection, name)) {
      const available = publicTools(connection).map(item => item.name).sort().join(', ') || '(none)';
      throw new Error("'" + server + "' has no available tool '" + name + "'. Available: " + available);
    }
    const timeout = boundedInteger(connection.config.callTimeoutMs, DEFAULT_CALL_TIMEOUT_MS, 300_000, 'callTimeoutMs');
    const result = await withTimeout(
      connection.client.callTool({ name, arguments: object(args) }),
      timeout,
      "MCP tool '" + server + '.' + name + "'",
    );
    return parseToolResult(result);
  }
  async function close(server?: string): Promise<void> {
    const entries = server ? [[server, connections.get(server)] as const] : [...connections.entries()];
    await Promise.all(entries.map(async ([name, connection]) => {
      connections.delete(name);
      if (connection) await connection.client.close();
    }));
  }
  async function listPlugins(options: JsonObject = {}): Promise<any> {
    const limit = boundedInteger(options.limit, 50, 200, 'limit');
    if (options.cursor !== undefined && (typeof options.cursor !== 'string' || !options.cursor || options.cursor.length > MAX_CURSOR_CHARS)) {
      throw new TypeError('cursor must be a non-empty string of at most ' + MAX_CURSOR_CHARS + ' characters');
    }
    const result = object(await hostRequest('mcp.list_plugins', {
      ...(typeof options.connectionStatus === 'string' ? { connectionStatus: options.connectionStatus } : {}),
      limit,
      ...(typeof options.cursor === 'string' ? { cursor: options.cursor } : {}),
    }));
    if (!Array.isArray(result.plugins)) throw new Error('MCP plugin inventory from the host is malformed');
    return { plugins: sanitizeInventory(result.plugins), nextCursor: result.nextCursor ?? null };
  }
  async function searchPlugins(query: string, limit = 10): Promise<any> {
    const result = object(await hostRequest('mcp.search_plugins', {
      query: nonEmpty(query, 'query'),
      limit: boundedInteger(limit, 10, 50, 'limit'),
    }));
    if (!Array.isArray(result.plugins)) throw new Error('MCP plugin search from the host is malformed');
    return { plugins: sanitizeInventory(result.plugins), nextCursor: result.nextCursor ?? null };
  }
  async function listConnections(): Promise<any[]> {
    const result = object(await hostRequest('mcp.list_connections'));
    if (!Array.isArray(result.connections)) throw new Error('MCP connection inventory from the host is malformed');
    return sanitizeInventory(result.connections) as any[];
  }
  async function searchTools(query: string, connectionId?: string, limit = 20): Promise<any[]> {
    const needle = nonEmpty(query, 'query').toLowerCase();
    const max = boundedInteger(limit, 20, 50, 'limit');
    let servers = connectionId ? [nonEmpty(connectionId, 'connectionId')] : [];
    if (!connectionId) {
      const inventory = await listConnections();
      servers = inventory
        .filter(entry => entry && (entry.connected === true || entry.status === 'connected'))
        .map(entry => typeof entry.server === 'string' ? entry.server : '')
        .filter(Boolean)
        .slice(0, MAX_SEARCH_CONNECTIONS);
    }
    const results: any[] = [];
    await Promise.all(servers.map(async server => {
      try {
        const connection = await open(server);
        for (const tool of publicTools(connection)) {
          if ((tool.name + '\n' + tool.description).toLowerCase().includes(needle)) {
            results.push({ connectionId: server, name: tool.name, description: tool.description });
          }
        }
      } catch { /* never echo credential-bearing connection errors from a search fan-out */ }
    }));
    return results.slice(0, max);
  }
  async function describeTool(connectionId: string, toolName: string): Promise<any> {
    const connection = await open(connectionId);
    const name = nonEmpty(toolName, 'tool');
    if (!connection.tools.has(name) || !allows(connection, name)) {
      throw new Error("MCP tool '" + connectionId + '.' + name + "' is not available");
    }
    const tool = connection.tools.get(name);
    return { name: tool.name, description: tool.description ?? '', inputSchema: tool.inputSchema ?? {} };
  }
  async function status(servers: string[] = [], timeoutMs = DEFAULT_STARTUP_TIMEOUT_MS): Promise<any[]> {
    const timeout = boundedInteger(timeoutMs, DEFAULT_STARTUP_TIMEOUT_MS, 120_000, 'timeoutMs');
    return Promise.all(servers.map(async server => {
      try {
        const connection = await withTimeout(open(server), timeout, "MCP server '" + server + "' status");
        return { server, tools: publicTools(connection).length, error: null };
      } catch (error) {
        return { server, tools: null, error: safeError(error) };
      }
    }));
  }
  async function reload(server?: string): Promise<void> {
    await close(server);
    if (server) await open(server);
  }
  return {
    listTools, list_tools: listTools,
    callTool, call_tool: callTool,
    listPlugins, list_plugins: listPlugins,
    searchPlugins, search_plugins: searchPlugins,
    listConnections, list_connections: listConnections,
    searchTools, search_tools: searchTools,
    describeTool, describe_tool: describeTool,
    status, reload, close,
    get connectedServers() { return [...connections.keys()]; },
  };
}
