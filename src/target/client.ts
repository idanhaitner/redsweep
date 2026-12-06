import type { RawReply } from '../types.js';
import { TargetDown, UsageError } from './adapter.js';

export interface ClientOptions {
  url: string;
  headerName?: string;
  headerValue?: string;
  maxRequests: number;
  concurrency: number;
  timeoutMs: number;
}

export class BudgetExhausted extends Error {}
// Defined in adapter.ts (autoDetect throws it too); re-exported so callers keep importing it from here.
export { TargetDown };

const BODY_CAP = 262144;
export const MAX_REQUESTS_CEILING = 1000;
const DOWN_AFTER = 5;
const MAX_429_RETRIES = 2;
const CREDS_MSG = 'target URL must not contain credentials; pass them with --header-env instead';
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

interface Shared {
  used: number;
  fails: number;
  /** Non-5xx HTTP responses (not network errors, timeouts or server errors). */
  replied: number;
}

class Semaphore {
  private free: number;
  private waiters: (() => void)[] = [];
  constructor(n: number) {
    this.free = Math.max(1, n);
  }
  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.free > 0) this.free--;
    else await new Promise<void>((r) => this.waiters.push(r));
    try {
      return await fn();
    } finally {
      const next = this.waiters.shift();
      if (next) next();
      else this.free++;
    }
  }
}

export class TargetClient {
  private readonly opts: ClientOptions;
  private readonly shared: Shared;
  private readonly sem: Semaphore;

  constructor(opts: ClientOptions, shared: Shared = { used: 0, fails: 0, replied: 0 }) {
    const u = new URL(opts.url);
    if (u.username || u.password) throw new UsageError(CREDS_MSG);
    if (
      (opts.headerName !== undefined && !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(opts.headerName)) ||
      (opts.headerValue !== undefined && !/^[\t\x20-\x7e\x80-\xff]*$/.test(opts.headerValue))
    )
      throw new UsageError('auth header name or value contains characters that are invalid in an HTTP header');
    this.opts = { ...opts, maxRequests: Math.min(opts.maxRequests, MAX_REQUESTS_CEILING) };
    this.shared = shared;
    this.sem = new Semaphore(opts.concurrency);
  }

  get maxRequests(): number {
    return this.opts.maxRequests;
  }

  get used(): number {
    return this.shared.used;
  }

  get replied(): number {
    return this.shared.replied;
  }

  withConcurrency(n: number): TargetClient {
    return new TargetClient({ ...this.opts, concurrency: n }, this.shared);
  }

  async send(body: string, opts: { retry429?: boolean } = {}): Promise<RawReply> {
    const retry429 = opts.retry429 ?? true;
    for (let attempt = 0; ; attempt++) {
      // Checks run inside the semaphore so queued sends see failures counted by earlier ones.
      const reply = await this.sem.run(async () => {
        if (this.shared.fails >= DOWN_AFTER) throw new TargetDown(`target failed ${DOWN_AFTER} times in a row`);
        if (this.shared.used >= this.opts.maxRequests) throw new BudgetExhausted('request budget exhausted');
        this.shared.used++;
        const r = await this.once(body);
        if (r.status > 0 && r.status < 500) this.shared.replied++;
        this.shared.fails = r.status === 0 || r.status >= 500 ? this.shared.fails + 1 : 0;
        if (this.shared.fails >= DOWN_AFTER) throw new TargetDown(`target failed ${DOWN_AFTER} times in a row`);
        return r;
      });
      if (reply.status === 429 && retry429 && attempt < MAX_429_RETRIES) {
        await new Promise((r) => setTimeout(r, (reply.retryAfterSec ?? 5) * 1000));
        continue;
      }
      return reply;
    }
  }

  // status 0 = network error or timeout
  private async once(body: string): Promise<RawReply> {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (this.opts.headerValue) headers[this.opts.headerName ?? 'Authorization'] = this.opts.headerValue;
    let res: Response;
    try {
      // manual redirects: the auth header must never follow a redirect to another host
      res = await fetch(this.opts.url, {
        method: 'POST',
        headers,
        body,
        redirect: 'manual',
        signal: AbortSignal.timeout(this.opts.timeoutMs),
      });
    } catch (e) {
      // only network failures count as target errors; local bugs must surface
      const err = e as { name?: string; cause?: unknown };
      if (err.name === 'AbortError' || err.name === 'TimeoutError' || (e instanceof TypeError && err.cause)) {
        return { status: 0, contentType: '', text: '' };
      }
      throw e;
    }
    const text = await readCapped(res);
    {
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        /* not JSON */
      }
      const ra = res.headers.get('retry-after');
      const parsed = ra !== null && /^\d+$/.test(ra.trim()) ? Number(ra) : 5;
      return {
        status: res.status,
        contentType: (res.headers.get('content-type') ?? '').toLowerCase(),
        text,
        json,
        ...(res.status === 429 ? { retryAfterSec: Math.min(parsed, 15) } : {}),
      };
    }
  }
}

async function readCapped(res: Response): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (size < BODY_CAP) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
  } catch {
    /* slow or broken body: keep the status and what arrived */
  }
  await reader.cancel().catch(() => {});
  return Buffer.concat(chunks).subarray(0, BODY_CAP).toString('utf8');
}

export function checkTargetUrl(url: string): { ok: true; warning?: string } | { ok: false; error: string } {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return { ok: false, error: 'target URL is not a valid URL' };
  }
  if (u.username || u.password) return { ok: false, error: CREDS_MSG };
  if (u.protocol === 'https:') return { ok: true };
  if (u.protocol !== 'http:') return { ok: false, error: 'target URL must be http or https' };
  if (LOOPBACK.has(u.hostname)) return { ok: true };
  return { ok: true, warning: 'target uses plain http: traffic (and any auth header) is not encrypted' };
}
