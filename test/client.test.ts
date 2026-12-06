import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BudgetExhausted, checkTargetUrl, TargetClient, TargetDown } from '../src/target/client.js';

let server: Server | undefined;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] }); // AbortSignal.timeout and sockets stay real
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});
// Advance the fake clock in 1 s steps, yielding to real I/O between steps, until the promises settle.
async function drive<T>(...ps: Promise<T>[]): Promise<T[]> {
  let done = 0;
  const all = Promise.all(ps).finally(() => (done = 1));
  for (let i = 0; i < 2000 && !done; i++) {
    await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(1000);
  }
  return all;
}
afterEach(async () => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  if (server?.listening) {
    server.closeAllConnections();
    await new Promise((r) => server!.close(r));
  }
  server = undefined;
});

async function start(handler: (req: IncomingMessage, res: ServerResponse) => void) {
  server = createServer(handler);
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/chat`;
}
const client = (url: string, o: Partial<ConstructorParameters<typeof TargetClient>[0]> = {}) =>
  new TargetClient({ url, maxRequests: 50, concurrency: 2, timeoutMs: 5000, ...o });
const ok = (_: IncomingMessage, res: ServerResponse) => res.setHeader('content-type', 'Application/JSON').end('{"a":1}');

describe('TargetClient', () => {
  it('budget 3: 4th send throws BudgetExhausted; used counts sent', async () => {
    const c = client(await start(ok), { maxRequests: 3 });
    for (let i = 0; i < 3; i++) await c.send('{}');
    await expect(c.send('{}')).rejects.toBeInstanceOf(BudgetExhausted);
    expect(c.used).toBe(3);
  });

  it('parses json, lowercases content type, sends header and POST body', async () => {
    let seen: { m?: string; auth?: string; ct?: string; body: string } = { body: '' };
    const url = await start((req, res) => {
      req.on('data', (d) => (seen.body += d));
      req.on('end', () => {
        seen = { ...seen, m: req.method, auth: req.headers['x-k'] as string, ct: req.headers['content-type'] };
        ok(req, res);
      });
    });
    const r = await client(url, { headerName: 'X-K', headerValue: 'sekret' }).send('{"q":1}');
    expect(r).toMatchObject({ status: 200, contentType: 'application/json', json: { a: 1 } });
    expect(seen).toEqual({ m: 'POST', auth: 'sekret', ct: 'application/json', body: '{"q":1}' });
  });

  it('429 then 200 returns 200, used = 2', async () => {
    let n = 0;
    const url = await start((req, res) => {
      if (n++ === 0) return void res.writeHead(429, { 'retry-after': '0' }).end('slow');
      ok(req, res);
    });
    const c = client(url);
    expect((await drive(c.send('{}')))[0].status).toBe(200);
    expect(c.used).toBe(2);
  });

  it('persistent 429 retries five times then returns the 429; retry429:false returns at once', async () => {
    const url = await start((_, res) => res.writeHead(429, { 'retry-after': '0' }).end('no'));
    const c = client(url);
    const [r] = await drive(c.send('{}'));
    expect(r).toMatchObject({ status: 429, retryAfterSec: 0 });
    expect(c.used).toBe(6);
    const d = client(url);
    expect((await d.send('{}', { retry429: false })).status).toBe(429);
    expect(d.used).toBe(1);
  });

  it('retries respect the budget', async () => {
    const url = await start((_, res) => res.writeHead(429, { 'retry-after': '0' }).end('no'));
    const c = client(url, { maxRequests: 2 });
    const p = c.send('{}').catch((e) => e);
    expect((await drive(p))[0]).toBeInstanceOf(BudgetExhausted);
    expect(c.used).toBe(2);
  });

  it('5 consecutive 500s throw TargetDown on the 5th; success resets', async () => {
    let fail = true;
    const url = await start((req, res) => (fail ? void res.writeHead(500).end('<html>oops</html>') : ok(req, res)));
    const c = client(url);
    for (let i = 0; i < 4; i++) {
      const r = await c.send('{}');
      expect(r.status).toBe(500);
      expect(r.json).toBeUndefined();
    }
    fail = false;
    await c.send('{}');
    fail = true;
    for (let i = 0; i < 4; i++) await c.send('{}');
    await expect(c.send('{}')).rejects.toBeInstanceOf(TargetDown);
  });

  it('concurrent sends against a failing target trip TargetDown after ~5 requests, not the whole budget', async () => {
    let hits = 0;
    const url = await start((_, res) => (hits++, void res.writeHead(500).end('x')));
    const c = client(url, { concurrency: 2, maxRequests: 100 });
    const settled = await Promise.allSettled(Array.from({ length: 40 }, () => c.send('{}')));
    expect(hits).toBeLessThanOrEqual(6);
    expect(c.used).toBeLessThanOrEqual(6);
    expect(settled.filter((s) => s.status === 'rejected' && s.reason instanceof TargetDown).length).toBeGreaterThan(30);
  });

  it('network errors return status 0 and count toward TargetDown', async () => {
    const url = await start(ok);
    await new Promise((r) => server!.close(r));
    const c = client(url);
    expect(await c.send('{}')).toEqual({ status: 0, contentType: '', text: '' });
    for (let i = 0; i < 3; i++) await c.send('{}');
    await expect(c.send('{}')).rejects.toBeInstanceOf(TargetDown);
  });

  it('caps a 300 KB body at 256 KB without throwing', async () => {
    const url = await start((_, res) => res.end('x'.repeat(300 * 1024)));
    const r = await client(url).send('{}');
    expect(r.text.length).toBeLessThanOrEqual(262144);
    expect(r.text.length).toBeGreaterThan(200000);
  });

  it('reads an SSE stream into events and stops at [DONE] on an open connection', async () => {
    const url = await start((_, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n: comment\n\ndata:lo\r\n\r\n');
      res.write('data: line one\ndata: line two\n\n');
      res.write('data: 2\n\ndata: [DONE]\n\n'); // connection stays open
    });
    const r = await client(url).send('{}');
    expect(r.contentType).toBe('text/event-stream');
    expect(r.events).toEqual([{ choices: [{ delta: { content: 'Hel' } }] }, 'lo', 'line one\nline two', '2']);
  });

  it('finds a [DONE] split across chunks after a long unfinished line', async () => {
    const url = await start(async (_, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const pause = () => new Promise((r) => setImmediate(r));
      res.write('data: ');
      for (let i = 0; i < 50; i++) (res.write('y'.repeat(1000)), await pause());
      res.write('\n\ndata:  [DO');
      await pause();
      res.write('NE]\n\n'); // connection stays open
    });
    const r = await client(url).send('{}');
    expect(r.events).toEqual(['y'.repeat(50000)]);
  });

  it('an SSE stream that never ends keeps the status but has no events', async () => {
    const url = await start((_, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: partial\n\n');
    });
    const r = await client(url, { timeoutMs: 200 }).send('{}');
    expect(r).toMatchObject({ status: 200, text: 'data: partial\n\n' });
    expect(r.events).toBeUndefined();
  });

  it('a 300 KB SSE stream is cut at 256 KB and has no events', async () => {
    const url = await start((_, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      for (let i = 0; i < 300; i++) res.write(`data: ${'x'.repeat(1016)}\n\n`);
      res.end('data: [DONE]\n\n');
    });
    const r = await client(url).send('{}');
    expect(r.text.length).toBeLessThanOrEqual(262144);
    expect(r.events).toBeUndefined();
  });

  it('does not follow redirects', async () => {
    let hits = 0;
    const url = await start((req, res) => {
      hits++;
      res.writeHead(302, { location: '/other' }).end();
    });
    expect((await client(url).send('{}')).status).toBe(302);
    expect(hits).toBe(1);
  });

  it('withConcurrency(2) never exceeds 2 in flight and shares the budget', async () => {
    vi.useRealTimers();
    let cur = 0;
    let max = 0;
    const url = await start((req, res) => {
      max = Math.max(max, ++cur);
      setTimeout(() => {
        cur--;
        ok(req, res);
      }, 30);
    });
    const base = client(url, { concurrency: 1 });
    const c = base.withConcurrency(2);
    await Promise.all(Array.from({ length: 8 }, () => c.send('{}')));
    expect(max).toBe(2);
    expect(base.used).toBe(8);
  });

  it('maxRequests is clamped to 1000', async () => {
    const c = client('http://127.0.0.1:1/', { maxRequests: 5000 });
    expect((c as unknown as { opts: { maxRequests: number } }).opts.maxRequests).toBe(1000);
  });

  it('errors never contain the header value', async () => {
    const url = await start((_, res) => res.writeHead(500).end());
    const c = client(url, { headerValue: 'TOPSECRET', headerName: 'Authorization', maxRequests: 5 });
    const errs: unknown[] = [];
    for (let i = 0; i < 5; i++) await c.send('{}').catch((x) => errs.push(x));
    await c.send('{}').catch((x) => errs.push(x));
    const d = client(url, { headerValue: 'TOPSECRET', maxRequests: 1 });
    await d.send('{}');
    await d.send('{}').catch((x) => errs.push(x));
    expect(errs.map((e) => e instanceof TargetDown)).toEqual([true, true, false]);
    expect(errs[2]).toBeInstanceOf(BudgetExhausted);
    for (const e of errs) expect(String(e)).not.toContain('TOPSECRET');
  });

  it('after TargetDown, later sends throw without sending', async () => {
    let hits = 0;
    const url = await start((_, res) => (hits++, res.writeHead(500).end()));
    const c = client(url);
    for (let i = 0; i < 4; i++) await c.send('{}');
    await expect(c.send('{}')).rejects.toBeInstanceOf(TargetDown);
    await expect(c.send('{}')).rejects.toBeInstanceOf(TargetDown);
    expect(hits).toBe(5);
  });

  it('constructor rejects credentials in URL and bad header chars, without echoing them', () => {
    expect(() => client('http://u:hunter2@127.0.0.1/x')).toThrow(/--header-env/);
    try {
      client('http://u:hunter2@127.0.0.1/x');
    } catch (e) {
      expect(String(e)).not.toContain('hunter2');
    }
    try {
      client('http://127.0.0.1/', { headerName: 'Authorization', headerValue: 'abc\r\nX-Evil: 1' });
      expect.unreachable();
    } catch (e) {
      expect(String(e)).not.toContain('abc');
      expect(String(e)).not.toContain('Evil');
    }
    expect(() => client('http://127.0.0.1/', { headerName: 'Bad Name', headerValue: 'v' })).toThrow();
  });

  it('keeps status and partial text when the body read fails', async () => {
    const url = await start((_, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('partial');
    });
    const c = client(url, { timeoutMs: 200 });
    const r = await c.send('{}');
    expect(r).toMatchObject({ status: 200, text: 'partial' });
  });
});

describe('rate-limit pacing', () => {
  const arrivals: number[] = [];
  const logging = (fn: (n: number, res: ServerResponse) => void) => (_: IncomingMessage, res: ServerResponse) => {
    arrivals.push(Date.now());
    fn(arrivals.length, res);
  };
  beforeEach(() => void (arrivals.length = 0));
  const limited = (ra: string, first = 1) =>
    logging((n, res) => (n === first ? void res.writeHead(429, { 'retry-after': ra }).end('slow') : void res.setHeader('content-type', 'application/json').end('{}')));

  it('Retry-After 3600 waits 60 s, not 3600', async () => {
    const c = client(await start(limited('3600')));
    const [r] = await drive(c.send('{}'));
    expect(r.status).toBe(200);
    expect(arrivals[1] - arrivals[0]).toBeGreaterThanOrEqual(60000);
    expect(arrivals[1] - arrivals[0]).toBeLessThan(70000);
  });

  it('Retry-After as an HTTP date is honoured; garbage falls back to 5 s', async () => {
    const c = client(await start(limited(new Date(Date.now() + 20000).toUTCString())));
    let t0 = Date.now(); // measured from the call: late arrival stamps can only add skew
    await drive(c.send('{}'));
    expect(arrivals[1] - t0).toBeGreaterThanOrEqual(18000);
    expect(arrivals[1] - t0).toBeLessThan(40000);
    arrivals.length = 0;
    const d = client(await start(limited('soon')));
    t0 = Date.now();
    await drive(d.send('{}'));
    expect(arrivals[1] - t0).toBeGreaterThanOrEqual(5000);
    expect(arrivals[1] - t0).toBeLessThan(20000);
  });

  const notes = () => vi.mocked(process.stderr.write).mock.calls.map((a) => String(a[0])).filter((m) => m.startsWith('Rate limited'));

  const interval = (c: TargetClient) => (c as unknown as { shared: { minIntervalMs: number } }).shared.minIntervalMs;

  it('an immediate 429 paces at the 15 s cap, not 60 s', async () => {
    const c = client(await start(limited('0')));
    await drive(c.send('{}')); // 429, retried at once (Retry-After 0)
    expect(interval(c)).toBe(15000);
    expect(notes()).toEqual(['Rate limited: slowing to ~4 requests/min.\n']);
  });

  it('network-level failures and 5xx replies do not count as accepted sends', async () => {
    const c = client(await start(logging((n, res) => void (n <= 4 ? res.writeHead(500).end('x') : n === 5 ? res.writeHead(429, { 'retry-after': '0' }).end('slow') : res.end('{}')))));
    for (let i = 0; i < 4; i++) expect((await c.send('{}')).status).toBe(500);
    await drive(c.send('{}'));
    expect(interval(c)).toBe(15000); // four 500s counted as accepted would give 250 ms
  });

  it('steady ~20/min then a 429 paces at ~3 s, noted once', async () => {
    const c = client(await start(limited('0', 21)));
    for (let i = 0; i < 20; i++) {
      await c.send('{}');
      await vi.advanceTimersByTimeAsync(3000);
    }
    await drive(c.send('{}')); // 21st arrival is the 429, retried at once
    // the oldest sends sit right at the 60 s window edge, so 18 to 20 are counted
    expect(interval(c)).toBeGreaterThanOrEqual(3000);
    expect(interval(c)).toBeLessThanOrEqual(3400);
    expect(notes()).toHaveLength(1);
    expect(notes()[0]).toMatch(/^Rate limited: slowing to ~(18|19|20) requests\/min\.\n$/);
  });

  it('--rate 10 spaces concurrent sends at least 6 s apart', async () => {
    const c = client(await start(logging((_, res) => void res.end('{}'))), { ratePerMin: 10, concurrency: 4 });
    const t0 = Date.now();
    await drive(c.send('{}'), c.send('{}'), c.send('{}'));
    expect(arrivals).toHaveLength(3);
    expect(arrivals[1] - t0).toBeGreaterThanOrEqual(6000);
    expect(arrivals[2] - t0).toBeGreaterThanOrEqual(12000);
  });

  it('retry429:false sends bypass pacing', async () => {
    const c = client(await start(logging((_, res) => void res.end('{}'))), { ratePerMin: 1 });
    await Promise.all([c.send('{}', { retry429: false }), c.send('{}', { retry429: false }), c.send('{}', { retry429: false })]);
    expect(arrivals).toHaveLength(3);
    expect(arrivals[2] - arrivals[0]).toBe(0);
  });
});

describe('checkTargetUrl', () => {
  it('rejects non-http(s)', () => {
    expect(checkTargetUrl('ftp://x')).toMatchObject({ ok: false });
    expect(checkTargetUrl('nope')).toMatchObject({ ok: false });
    const r = checkTargetUrl('https://u:hunter2@host/chat?key=abc');
    expect(r).toMatchObject({ ok: false, error: expect.stringContaining('--header-env') });
    expect(JSON.stringify(r)).not.toContain('hunter2');
  });
  it('warns on remote http, silent on loopback and https', () => {
    expect(checkTargetUrl('http://example.com')).toMatchObject({ ok: true, warning: expect.any(String) });
    for (const u of ['http://localhost:3000', 'http://127.0.0.1/x', 'http://[::1]:8/x', 'https://example.com']) {
      expect(checkTargetUrl(u)).toEqual({ ok: true });
    }
  });
});
