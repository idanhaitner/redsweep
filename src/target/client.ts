import type { RawReply } from '../types.js';
import { TargetDown, UsageError } from './adapter.js';

export interface ClientOptions {
  url: string;
  headerName?: string;
  headerValue?: string;
  maxRequests: number;
  concurrency: number;
  timeoutMs: number;
  /** Requests per minute; spaces the start of retrying sends. */
  ratePerMin?: number;
}

export class BudgetExhausted extends Error {}
// Defined in adapter.ts (autoDetect throws it too); re-exported so callers keep importing it from here.
export { TargetDown };

const BODY_CAP = 262144;
export const MAX_REQUESTS_CEILING = 1000;
const DOWN_AFTER = 5;
const MAX_429_RETRIES = 5;
const MAX_RETRY_AFTER_SEC = 60;
const CREDS_MSG = 'target URL must not contain credentials; pass them with --header-env instead';
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

interface Shared {
  used: number;
  fails: number;
  /** Non-5xx HTTP responses (not network errors, timeouts or server errors). */
  replied: number;
  /** Min gap between send starts, shared by all slots. */
  minIntervalMs: number;
  /** Earliest start time for the next paced send. */
  nextAt: number;
  /** Time of the client's first send; the observed-rate window starts here. */
  firstAt?: number;
  /** Times of recent non-429 replies, for the observed rate. */
  accepted: number[];
  noted: boolean;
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

  constructor(opts: ClientOptions, shared: Shared = { used: 0, fails: 0, replied: 0, minIntervalMs: opts.ratePerMin ? 60000 / opts.ratePerMin : 0, nextAt: 0, accepted: [], noted: false }) {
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
    this.shared.firstAt ??= Date.now();
    for (let attempt = 0; ; attempt++) {
      if (retry429) await this.pace();
      // Checks run inside the semaphore so queued sends see failures counted by earlier ones.
      const reply = await this.sem.run(async () => {
        if (this.shared.fails >= DOWN_AFTER) throw new TargetDown(`target failed ${DOWN_AFTER} times in a row`);
        if (this.shared.used >= this.opts.maxRequests) throw new BudgetExhausted('request budget exhausted');
        this.shared.used++;
        const r = await this.once(body);
        if (r.status > 0 && r.status < 500) {
          this.shared.replied++;
          if (retry429 && r.status !== 429) this.shared.accepted.push(Date.now());
        }
        this.shared.fails = r.status === 0 || r.status >= 500 ? this.shared.fails + 1 : 0;
        if (this.shared.fails >= DOWN_AFTER) throw new TargetDown(`target failed ${DOWN_AFTER} times in a row`);
        return r;
      });
      if (reply.status === 429 && retry429) this.slowDown();
      if (reply.status === 429 && retry429 && attempt < MAX_429_RETRIES) {
        await new Promise((r) => setTimeout(r, (reply.retryAfterSec ?? 5) * 1000));
        continue;
      }
      return reply;
    }
  }

  // Reserve the next start slot synchronously so concurrent sends queue up behind each other.
  private async pace(): Promise<void> {
    const s = this.shared;
    if (s.minIntervalMs <= 0) return;
    const now = Date.now();
    const at = Math.max(now, s.nextAt);
    s.nextAt = at + s.minIntervalMs;
    if (at > now) await new Promise((r) => setTimeout(r, at - now));
  }

  private slowDown(): void {
    const s = this.shared;
    const now = Date.now();
    s.accepted = s.accepted.filter((t) => now - t < 60000);
    const windowMs = Math.max(1000, Math.min(60000, now - (s.firstAt ?? now)));
    const perMin = (s.accepted.length * 60000) / windowMs;
    // floor of 4/min: pacing alone never spaces sends more than 15 s apart
    s.minIntervalMs = Math.max(s.minIntervalMs, 60000 / Math.max(perMin, 4));
    if (!s.noted) {
      s.noted = true;
      process.stderr.write(`Rate limited: slowing to ~${Math.round(60000 / s.minIntervalMs)} requests/min.\n`);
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
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    const sse = contentType.includes('text/event-stream');
    const { text, complete } = await readCapped(res, sse);
    {
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        /* not JSON */
      }
      const ra = res.headers.get('retry-after');
      const parsed = parseRetryAfter(ra);
      return {
        status: res.status,
        contentType,
        text,
        json,
        // a stream cut by the size cap or the timeout is not a reply: its events are dropped
        ...(sse && complete ? { events: parseSse(text) } : {}),
        ...(res.status === 429 ? { retryAfterSec: Math.min(parsed, MAX_RETRY_AFTER_SEC) } : {}),
      };
    }
  }
}

// delta-seconds or HTTP-date; anything else (or negative/past) falls back to 5
function parseRetryAfter(v: string | null): number {
  const t = v?.trim();
  if (!t) return 5;
  if (/^\d+$/.test(t)) return Number(t);
  const ms = Date.parse(t) - Date.now();
  return Number.isNaN(ms) || ms < 0 ? 5 : Math.ceil(ms / 1000);
}

// same leniency as parseSse: any spaces around [DONE]
const SSE_DONE = /^data:[ \t]*\[DONE\][ \t]*\r?$/m;

// complete = the body ended, or (sse) a `data: [DONE]` line arrived, before the cap or the timeout
async function readCapped(res: Response, sse = false): Promise<{ text: string; complete: boolean }> {
  if (!res.body) return { text: '', complete: true };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let complete = false;
  let line = ''; // sse: the unfinished last line, so a [DONE] split across chunks is still seen
  try {
    while (size < BODY_CAP) {
      const { done, value } = await reader.read();
      if (done) {
        complete = true;
        break;
      }
      chunks.push(value);
      size += value.length;
      if (sse) {
        const seen = line + Buffer.from(value).toString('utf8');
        if (SSE_DONE.test(seen)) {
          complete = size <= BODY_CAP;
          break;
        }
        const tail = seen.slice(Math.max(seen.lastIndexOf('\n'), seen.lastIndexOf('\r')) + 1);
        // A longer unfinished line can never become a [DONE] line; carrying it would rescan it on every
        // chunk (quadratic for a target that trickles bytes). '\0' keeps position 0 from counting as a line start.
        line = tail.length > 64 ? '\0' : tail;
      }
    }
  } catch {
    /* slow or broken body: keep the status and what arrived */
  }
  await reader.cancel().catch(() => {});
  return { text: Buffer.concat(chunks).subarray(0, BODY_CAP).toString('utf8'), complete };
}

/** Data payloads of a text/event-stream body, up to `data: [DONE]`: JSON objects and arrays parsed, anything else kept as text. */
export function parseSse(text: string): unknown[] {
  const events: unknown[] = [];
  let data: string[] = [];
  let ended = false;
  const flush = () => {
    if (!data.length) return;
    const d = data.join('\n');
    data = [];
    if (d.trim() === '[DONE]') return void (ended = true);
    let v: unknown = d;
    try {
      const j: unknown = JSON.parse(d);
      if (j !== null && typeof j === 'object') v = j; // plain text like "2" stays text, not a number
    } catch {
      /* plain text */
    }
    events.push(v);
  };
  for (const l of text.split(/\r\n|\r|\n/)) {
    if (l === '') flush();
    else if (l.startsWith('data:')) data.push(l.slice(l[5] === ' ' ? 6 : 5));
    if (ended) return events;
  }
  flush();
  return events;
}

/** True only for a literal loopback host: a name that resolves elsewhere is not trusted. */
export const isLoopbackUrl = (url: string): boolean => LOOPBACK.has(new URL(url).hostname);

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
