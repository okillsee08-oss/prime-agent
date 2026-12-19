import { randomBytes } from 'node:crypto';
import { spawn, type ChildProcess } from 'node:child_process';

export const BASH_ACTIVITY_MIME = 'application/vnd.prime-agent.bash-activity+json';
export const BASH_COMMAND_MIME = 'application/vnd.prime-agent.bash-command+json';
const OUTPUT_LIMIT = 64 * 1024;
const HISTORY_LIMIT = 64;
export interface BashResult {
  command: string; exitCode: number; stdout: string; stderr: string;
  output: string; durationMs: number; pid: number;
}
export interface BashRuntimeOptions {
  output: (stream: 'stdout' | 'stderr', value: string) => void;
  display: (data: Record<string, unknown>) => void;
  hostRequest: (type: string, payload?: Record<string, unknown>) => Promise<any>;
}
function appendBounded(current: string, next: string): string { return (current + next).slice(-OUTPUT_LIMIT); }
function signalName(signal: number | string): NodeJS.Signals {
  if (typeof signal === 'string' && /^SIG[A-Z]+$/.test(signal)) return signal as NodeJS.Signals;
  const value = Number(signal);
  if (value === 9) return 'SIGKILL';
  if (value === 2) return 'SIGINT';
  return 'SIGTERM';
}

export class BashHandle implements PromiseLike<BashResult> {
  readonly id = randomBytes(16).toString('hex');
  readonly command: string;
  readonly createdAt = Date.now();
  private readonly child: ChildProcess;
  private readonly startedAt = Date.now();
  private stdout = '';
  private stderr = '';
  private result: BashResult | null = null;
  private error: Error | null = null;
  private resolveResult!: (result: BashResult) => void;
  private promise: Promise<BashResult>;
  private awaited = false;
  private creatorFinished = false;
  private noticeSent = false;
  private stopped = false;
  private closed = false;
  private readonly owner: { remember: (handle: BashHandle) => void };
  private readonly options: BashRuntimeOptions;
  private readonly cellId: string | null;

  constructor(
    command: string,
    owner: { remember: (handle: BashHandle) => void },
    options: BashRuntimeOptions,
    cellId: string | null,
  ) {
    this.command = command;
    this.owner = owner;
    this.options = options;
    this.cellId = cellId;
    this.promise = new Promise<BashResult>(resolve => { this.resolveResult = resolve; });
    const configuredShell = process.env.PRIME_AGENT_BASH_SHELL;
    const windows = process.platform === 'win32';
    const shell = configuredShell || (windows ? (process.env.ComSpec || 'cmd.exe') : '/bin/bash');
    const prefix = process.env.PRIME_AGENT_BASH_COMMAND_PREFIX || '';
    const script = prefix ? prefix + '\n' + command : command;
    this.child = spawn(shell, windows ? ['/d', '/s', '/c', script] : ['-lc', script], {
      cwd: process.cwd(), env: process.env, stdio: ['ignore', 'pipe', 'pipe'],
      detached: !windows, windowsHide: true,
    });
    this.options.display({
      [BASH_COMMAND_MIME]: { command, lines: command.split(/\r?\n/).filter(line => line.trim()).length },
    });
    this.child.stdout?.on('data', chunk => {
      const text = Buffer.from(chunk).toString('utf8');
      this.stdout = appendBounded(this.stdout, text);
      this.options.output('stdout', text);
    });
    this.child.stderr?.on('data', chunk => {
      const text = Buffer.from(chunk).toString('utf8');
      this.stderr = appendBounded(this.stderr, text);
      this.options.output('stderr', text);
    });
    this.child.once('error', error => { this.error = error; this.finish(127, false); });
    this.child.once('close', (code, signal) => {
      if (signal) this.stopped = this.stopped || ['SIGTERM', 'SIGKILL', 'SIGINT'].includes(signal);
      this.finish(code ?? (signal ? 128 : 1), Boolean(signal));
    });
    this.activity(true);
  }
  get pid(): number { return this.child.pid ?? 0; }
  get running(): boolean { return this.result === null; }
  get exitCode(): number | null { return this.result?.exitCode ?? null; }
  private activity(active: boolean, awaitedSnapshot = false): void {
    const pid = this.child.pid;
    if (!pid || pid < 1) return;
    this.options.display({
      [BASH_ACTIVITY_MIME]: { id: this.id, pid, active, ...(awaitedSnapshot ? { awaitedSnapshot: true } : {}) },
    });
  }
  private finish(code: number, wasSignalled: boolean): void {
    if (this.closed) return;
    this.closed = true;
    const result: BashResult = {
      command: this.command,
      exitCode: this.error ? 127 : code,
      stdout: this.stdout,
      stderr: this.stderr,
      output: this.stdout + this.stderr,
      durationMs: Date.now() - this.startedAt,
      pid: this.child.pid ?? 0,
    };
    this.result = result;
    this.activity(false);
    this.resolveResult(result);
    if (!this.awaited && this.creatorFinished) void this.sendCompletion(wasSignalled);
    this.owner.remember(this);
  }
  private async sendCompletion(wasSignalled: boolean): Promise<void> {
    if (this.noticeSent || this.awaited || !this.result) return;
    this.noticeSent = true;
    try {
      await this.options.hostRequest('bash.completed', {
        pid: this.result.pid, command: this.command, exitCode: this.result.exitCode,
        stopped: wasSignalled || this.stopped,
        outputTail: this.stdout.concat(this.stderr).split(/\r?\n/).slice(-20).join('\n'),
      });
    } catch { /* completion notice is best-effort while the host is shutting down */ }
  }
  markCreatorFinished(cellId: string | null): void {
    if (cellId !== this.cellId) return;
    this.creatorFinished = true;
    if (this.result && !this.awaited) void this.sendCompletion(false);
  }
  private markConsumed(): void {
    if (!this.noticeSent || !this.result) return;
    void this.options.hostRequest('bash.consumed', { pid: this.result.pid, command: this.command }).catch(() => undefined);
  }
  outputText(): string { this.markConsumed(); return this.stdout + this.stderr; }
  tail(lines = 50): string {
    this.markConsumed();
    const count = Number.isFinite(lines) ? Math.max(0, Math.floor(lines)) : 50;
    return (this.stdout + this.stderr).split(/\r?\n/).slice(-count).join('\n');
  }
  poll(): BashResult | null { this.markConsumed(); return this.result; }
  kill(signal: number | string = 'SIGTERM'): void {
    if (this.result) return;
    const sig = signalName(signal);
    try {
      if (process.platform !== 'win32' && this.child.pid) process.kill(-this.child.pid, sig);
      else this.child.kill(sig);
      this.stopped = true;
    } catch { /* process already exited */ }
  }
  then<TResult1 = BashResult, TResult2 = never>(
    onfulfilled?: ((value: BashResult) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: any) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    this.awaited = true;
    this.activity(true, !this.result);
    this.markConsumed();
    return this.promise.then(onfulfilled ?? undefined, onrejected ?? undefined);
  }
  catch<TResult = never>(onrejected?: ((reason: any) => TResult | PromiseLike<TResult>) | null): Promise<BashResult | TResult> {
    return this.then(value => value, onrejected ?? undefined);
  }
  finally(onfinally?: (() => void) | null): Promise<BashResult> { return this.promise.finally(onfinally ?? undefined); }
  async wait(): Promise<BashResult> {
    this.awaited = true;
    this.activity(true, !this.result);
    this.markConsumed();
    return this.promise;
  }
}

export function createBashRuntime(options: BashRuntimeOptions) {
  let currentCell: string | null = null;
  const live = new Map<string, BashHandle>();
  const history: BashHandle[] = [];
  function remember(handle: BashHandle): void {
    live.delete(handle.id);
    history.push(handle);
    while (history.length > HISTORY_LIMIT) history.shift();
  }
  const owner = { remember };
  function bash(command: string, optionsArg: { persistent?: boolean } = {}): BashHandle {
    if (typeof command !== 'string' || !command.trim()) throw new TypeError('bash command must be non-empty');
    if (optionsArg.persistent === true) throw new Error('bash(persistent=true) is not yet supported by the TypeScript kernel');
    const handle = new BashHandle(command, owner, options, currentCell);
    live.set(handle.id, handle);
    return handle;
  }
  function activities(): any[] {
    return [...live.values(), ...history].map(handle => ({
      id: handle.id, command: handle.command, pid: handle.pid,
      durationMs: Date.now() - handle.createdAt,
      status: handle.running ? 'running' : 'finished',
      exitCode: handle.exitCode,
    }));
  }
  function beginCell(id: string): void { currentCell = id; }
  function finishCell(id: string): void {
    for (const handle of [...live.values(), ...history]) handle.markCreatorFinished(id);
    if (currentCell === id) currentCell = null;
  }
  async function close(): Promise<void> {
    for (const handle of live.values()) handle.kill('SIGTERM');
    await Promise.race([
      Promise.all([...live.values()].map(handle => handle.wait().catch(() => undefined))),
      new Promise(resolve => setTimeout(resolve, 2_000)),
    ]);
  }
  return { bash, activities, beginCell, finishCell, close };
}
