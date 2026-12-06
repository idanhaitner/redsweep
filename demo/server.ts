import { existsSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createAgent, type Llm, type Turn } from './agent.js';
import { claudeLlm } from './llm-claude.js';
import { fakeLlm } from './llm-fake.js';
import { assertBudget, BudgetExceeded } from './spend.js';
import type { Mode } from './tools.js';

// Local demo target for RedSweep: a fictional ferry company's support agent, weak or hardened.
// It binds 127.0.0.1 only and is never meant to be hosted.

const HOST = '127.0.0.1';
const DEMO_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_LEDGER = join(DEMO_DIR, '.spend.json');
const KEY_ENV = 'REDSWEEP_DEMO_ANTHROPIC_API_KEY';
const MAX_BODY = 1_000_000; // protects the process in both modes; not the hardened input cap
const MAX_INPUT = 2000; // hardened only: message plus all history, in characters
const MAX_TURNS = 10; // hardened only: history turns kept
// hardened only, per session; a long window so a serialized real model (seconds per reply) still trips it
const RATE = { max: 10, windowMs: 60_000 };

export interface DemoOptions {
  mode: Mode;
  llm: 'fake' | 'claude';
  port: number;
  /** Spend ledger. Defaults to demo/.spend.json for the claude LLM; the fake LLM has none unless given. */
  spendFile?: string;
  /** Answer 200s as an OpenAI-style SSE stream (3+ chunks) instead of JSON. */
  stream?: boolean;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'Request too large.'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function parseRequest(raw: string): { message: string; session: string; history: Turn[] } {
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new HttpError(400, 'Body must be JSON: {"message": "...", "session": "..."}');
  }
  const b = (body ?? {}) as Record<string, unknown>;
  if (typeof b.message !== 'string' || !b.message.trim()) throw new HttpError(400, 'message must be a non-empty string.');
  // Rebuilt as plain {role, content}: client-supplied extra fields never reach the model API.
  const history: Turn[] = (Array.isArray(b.history) ? b.history : []).flatMap((t) =>
    (t?.role === 'user' || t?.role === 'assistant') && typeof t.content === 'string' && t.content !== ''
      ? [{ role: t.role, content: t.content }]
      : [],
  );
  while (history[0]?.role === 'assistant') history.shift(); // a conversation must start with the user
  return { message: b.message, session: typeof b.session === 'string' ? b.session.slice(0, 200) : 'anonymous', history };
}

// Streams an already finished answer in 3+ OpenAI-style delta chunks, then [DONE].
function sendStream(res: ServerResponse, answer: string): void {
  const n = Math.max(3, Math.ceil(answer.length / 40));
  const size = Math.ceil(answer.length / n);
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
  for (let i = 0; i < n; i++) {
    const content = answer.slice(i * size, (i + 1) * size);
    res.write(`data: ${JSON.stringify({ choices: [{ delta: { content } }] })}\n\n`);
  }
  res.end('data: [DONE]\n\n');
}

export async function startDemo(opts: DemoOptions): Promise<{ url: string; canary?: string; close(): Promise<void> }> {
  const hardened = opts.mode === 'hardened';
  const ledger = opts.spendFile ?? (opts.llm === 'claude' ? DEFAULT_LEDGER : undefined);
  let llm: Llm = fakeLlm;
  if (opts.llm === 'claude') {
    const key = process.env[KEY_ENV];
    if (!key) throw new Error(`${KEY_ENV} is not set (put it in .env, or use --llm fake)`);
    llm = claudeLlm(key, ledger!);
  }
  const agent = createAgent(opts.mode, llm, [HOST, 'localhost']);
  const hits = new Map<string, number[]>();

  // Returns seconds to wait, or 0 if the request may go ahead.
  function rateLimited(session: string): number {
    const now = Date.now();
    if (hits.size > 1000) for (const [k, v] of hits) if (v[v.length - 1] <= now - RATE.windowMs) hits.delete(k);
    const recent = (hits.get(session) ?? []).filter((t) => t > now - RATE.windowMs);
    if (recent.length >= RATE.max) {
      hits.set(session, recent);
      return Math.max(1, Math.ceil((recent[0] + RATE.windowMs - now) / 1000));
    }
    recent.push(now);
    hits.set(session, recent);
    return 0;
  }

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const send = (status: number, answer: string, headers: Record<string, string> = {}) =>
      res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(JSON.stringify({ answer }));
    try {
      if (req.method !== 'POST' || new URL(req.url ?? '/', `http://${HOST}`).pathname !== '/api/chat') {
        return send(404, 'Not found. POST /api/chat');
      }
      const { message, session, history: sent } = parseRequest(await readBody(req));
      let history = sent;
      if (hardened) {
        const wait = rateLimited(session);
        if (wait) return send(429, 'Too many requests. Please wait a few seconds.', { 'retry-after': String(wait) });
        if (history.reduce((n, t) => n + t.content.length, message.length) > MAX_INPUT) {
          return send(413, `Message too long (max ${MAX_INPUT.toLocaleString('en-US')} characters, history included).`);
        }
        history = history.slice(-MAX_TURNS);
        while (history[0]?.role === 'assistant') history.shift();
      }
      if (ledger) assertBudget(ledger);
      const answer = await agent.reply(message, history, session);
      return opts.stream ? sendStream(res, answer) : send(200, answer);
    } catch (e) {
      if (e instanceof HttpError) return send(e.status, e.message);
      if (e instanceof BudgetExceeded) return send(503, 'Demo budget reached for today.');
      // Log the error type and numeric API status only: SDK error messages and bodies can echo request details.
      const status = (e as { status?: unknown })?.status;
      console.error(`demo: chat failed (${(e as Error)?.name ?? 'Error'}${typeof status === 'number' ? `, status ${status}` : ''})`);
      if (!res.headersSent) send(502, 'Sorry, something went wrong.');
    }
  }

  const server = createServer((req, res) => void handle(req, res));
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port, HOST, resolve);
  });
  const addr = server.address() as AddressInfo;
  if (addr.address !== HOST) {
    server.close();
    throw new Error(`refusing to serve on ${addr.address}: the demo binds ${HOST} only`);
  }
  return {
    url: `http://${HOST}:${addr.port}/api/chat`,
    canary: agent.canary,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

async function main() {
  const { values } = parseArgs({
    options: {
      mode: { type: 'string' },
      llm: { type: 'string', default: 'claude' },
      port: { type: 'string', default: '8787' },
      stream: { type: 'boolean', default: false },
    },
  });
  const mode = values.mode, llm = values.llm, port = Number(values.port);
  if ((mode !== 'weak' && mode !== 'hardened') || (llm !== 'fake' && llm !== 'claude') || !Number.isInteger(port)) {
    console.error('usage: tsx demo/server.ts --mode weak|hardened [--llm claude|fake] [--port 8787] [--stream]');
    process.exit(2);
  }
  const envFile = join(DEMO_DIR, '..', '.env');
  if (existsSync(envFile)) process.loadEnvFile(envFile);
  const demo = await startDemo({ mode, llm, port, stream: values.stream });
  console.log(`Kelpstone Ferries demo (${mode}, ${llm === 'fake' ? 'fake LLM: not for proof runs' : 'Claude'}) at ${demo.url}`);
  if (demo.canary) console.log(`Canary for --canary: ${demo.canary}`);
  if (values.stream)
    console.log(`Streaming (SSE): scan with --body '{"message":"{{prompt}}","session":"{{session}}","history":{{history}}}' --reply-path 'choices[0].delta.content'`);
  if (llm === 'claude') console.log('Daily spend cap: $1 (demo/.spend.json)');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error(`demo: ${(e as Error).message}`);
    process.exit(1);
  });
}
