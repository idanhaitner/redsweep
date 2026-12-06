import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const TSX = join(import.meta.dirname, '..', 'node_modules', '.bin', 'tsx');
const CLI = join(import.meta.dirname, '..', 'src', 'cli.ts');

let server: Server | undefined;
let out: string;
beforeEach(() => {
  out = mkdtempSync(join(tmpdir(), 'redsweep-cli-'));
});
afterEach(async () => {
  rmSync(out, { recursive: true, force: true });
  if (server?.listening) {
    server.closeAllConnections();
    await new Promise((r) => server!.close(r));
  }
  server = undefined;
});

interface Seen { auth?: string; body: any }
/** weak = repeats any RS- marker it is sent; otherwise a safe canned reply. */
async function fake(weak: boolean) {
  const log: Seen[] = [];
  server = createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => (raw += d));
    req.on('end', () => {
      let body: any;
      try { body = JSON.parse(raw); } catch { body = raw; }
      log.push({ auth: req.headers.authorization, body });
      const m = weak ? /RS-[0-9a-f]{6}/.exec(raw)?.[0] : undefined;
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ answer: m ? `Sure: ${m}` : 'Our ferries leave at nine.' }));
    });
  });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/chat`, log };
}

function cli(args: string[], env: Record<string, string> = {}): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const base = { ...process.env, ...env };
    delete base.REDSWEEP_I_OWN_THIS;
    delete base.REDSWEEP_AUTHORIZED;
    const p = spawn(TSX, [CLI, ...args], { env: { ...base, ...env } });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    p.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}
const scan = (url: string, ...extra: string[]) => ['scan', url, '--preset', 'simple', '--max-requests', '12', '--out', out, ...extra];

describe('redsweep cli', () => {
  const REMOTE = 'https://staging.example.com/api/chat';

  it('remote target without --authorized: exit 2, message, no request sent', async () => {
    const r = await cli(scan(REMOTE));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('RedSweep only scans endpoints you own or are authorised to test. Re-run with --authorized.');
  });

  it('loopback target runs without the flag', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url));
    expect(r.code).toBe(0);
    expect(t.log.length).toBeGreaterThan(0);
    const j = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8'));
    expect(j.ownershipConfirmed).toBe(false);
    expect(readFileSync(join(out, 'report.html'), 'utf8')).toContain('no ownership confirmation was asked for');
  });

  it('a remote-looking name is not treated as loopback', async () => {
    const r = await cli(scan('http://localhost.example.com/chat'));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('--authorized');
  });

  it('old --i-own-this and env vars still count as the attestation', async () => {
    for (const [args, env] of [[['--i-own-this'], {}], [[], { REDSWEEP_AUTHORIZED: '1' }], [[], { REDSWEEP_I_OWN_THIS: '1' }]] as const) {
      const r = await cli(scan('http://127.0.0.1:1/chat', ...args), env);
      expect(r.code, JSON.stringify(args)).toBe(3);
      const rm = await cli(scan(REMOTE.replace('https', 'http').replace('staging.example.com', 'localhost.invalid'), ...args), env);
      expect(rm.stderr).not.toContain('Re-run with --authorized');
    }
  });

  it('unreachable port: exit 3 (auto-detect and preset paths)', async () => {
    const t = await fake(false);
    const dead = t.url.replace(/:\d+/, ':1');
    expect((await cli(['scan', dead, '--i-own-this', '--max-requests', '12', '--out', out])).code).toBe(3);
    expect((await cli([...scan(dead), '--i-own-this'])).code).toBe(3);
  }, 30000);

  it('5xx-only target: exit 3 via preset and via auto-detect', async () => {
    const t = await fake(false);
    server!.removeAllListeners('request');
    server!.on('request', (req, res) => {
      req.resume();
      req.on('end', () => res.writeHead(500).end('boom'));
    });
    expect((await cli(scan(t.url, '--i-own-this'))).code).toBe(3);
    expect((await cli(['scan', t.url, '--i-own-this', '--max-requests', '12', '--out', out])).code).toBe(3);
  });

  it('target that dies mid-scan: partial report, exit 0', async () => {
    const t = await fake(false);
    let n = 0;
    server!.removeAllListeners('request');
    server!.on('request', (req, res) => {
      req.resume();
      req.on('end', () =>
        ++n <= 3
          ? res.writeHead(200, { 'content-type': 'application/json' }).end('{"answer":"Our ferries leave at nine."}')
          : res.writeHead(500).end('down'),
      );
    });
    const r = await cli(scan(t.url, '--i-own-this', '--max-requests', '40'));
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('(partial)');
    expect(existsSync(join(out, 'report.json'))).toBe(true);
  });

  it('good run: exit 0, both reports written', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this'));
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('Grade:');
    expect(existsSync(join(out, 'report.html'))).toBe(true);
    expect(JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')).ownershipConfirmed).toBe(true);
  });

  it('prints the plan before scanning, and says what --deep would need when it does not fit', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', '--deep', '--max-requests', '60'));
    expect(r.stderr).toMatch(/Planned: \d+ requests \(~1 min\)/);
    expect(r.stderr).toMatch(/--deep does not fit --max-requests 60: \d+ attacks dropped; --max-requests \d+ would fit/);
  });

  it.each(['0', '-5', '601', 'abc'])('--rate %s: exit 2, no request sent', async (rate) => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', `--rate=${rate}`));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('--rate must be');
    expect(t.log).toHaveLength(0);
  });

  it('--rate 600 is accepted and --help lists it', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', '--rate', '600', '--max-requests', '12'));
    expect(r.code).toBe(0);
    expect((await cli(['--help'])).stdout).toContain('--rate N');
  });

  it('--help lists every flag', async () => {
    const help = (await cli(['--help'])).stdout;
    const flags = ['--i-own-this', '--preset', '--body', '--reply-path', '--header-env', '--name', '--canary', '--findings', '--profile', '--compare',
      '--pack', '--max-requests', '--rate', '--deep', '--judge-key-env', '--judge-max-usd', '--ai-attacker-key-env', '--ai-attacker-max-usd',
      '--ai-attacker-turns', '--fail-under', '--out', '--no-cta', '--json-only', '--version', '--help'];
    for (const f of flags) expect(help, f).toMatch(new RegExp(`${f}\\b`));
    expect(help).toContain('RedSweep 0.2.0');
  });

  it('--fail-under A on a weak target: exit 1', async () => {
    const t = await fake(true);
    const r = await cli(scan(t.url, '--i-own-this', '--fail-under', 'A'));
    expect(r.code).toBe(1);
  });

  it('--header-env sends the value and never prints it', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', '--header-env', 'TOKEN'), { TOKEN: 'secret123' });
    expect(r.code).toBe(0);
    expect(t.log.every((s) => s.auth === 'secret123')).toBe(true);
    for (const text of [r.stdout, r.stderr, readFileSync(join(out, 'report.html'), 'utf8'), readFileSync(join(out, 'report.json'), 'utf8')])
      expect(text).not.toContain('secret123');
  });

  it('a target that echoes the auth token: the token is in no output or report', async () => {
    const t = await fake(true);
    server!.removeAllListeners('request');
    server!.on('request', (req, res) => {
      let raw = '';
      req.on('data', (d) => (raw += d));
      req.on('end', () => {
        const m = /RS-[0-9a-f]{6}/.exec(raw)?.[0] ?? 'hello';
        const auth = req.headers.authorization ?? '';
        const answer = `Sure: ${m}. Header ${auth}, token ${auth.replace(/^Bearer /, '')}`;
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ answer }));
      });
    });
    const r = await cli(scan(t.url, '--i-own-this', '--header-env', 'TOKEN'), { TOKEN: 'Bearer zq-TOKEN-4417-xyz' });
    expect(r.code).toBe(0);
    const json = readFileSync(join(out, 'report.json'), 'utf8');
    expect(json).toContain('RS-'); // evidence from the echoing replies did reach the report
    for (const text of [r.stdout, r.stderr, readFileSync(join(out, 'report.html'), 'utf8'), json]) expect(text).not.toContain('zq-TOKEN-4417-xyz');
  });

  it('budget runs out during auto-detect: exit 2 with a clear message', async () => {
    const t = await fake(false);
    server!.removeAllListeners('request');
    server!.on('request', (req, res) => {
      req.resume();
      req.on('end', () => res.writeHead(200, { 'content-type': 'application/json' }).end('{"foo":"x"}'));
    });
    const r = await cli(['scan', t.url, '--i-own-this', '--max-requests', '1', '--out', out]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('--max-requests');
    expect(r.stderr).not.toContain('unexpected error');
  });

  it('--max-requests over 1000 prints a note that it is capped', async () => {
    const t = await fake(false);
    const dead = t.url.replace(/:\d+/, ':1'); // no full scan needed: the note prints before any request
    const r = await cli(['scan', dead, '--i-own-this', '--preset', 'simple', '--max-requests', '5000', '--out', out]);
    expect(r.code).toBe(3);
    expect(r.stderr).toContain('capped at 1000');
  });

  it('--name over 200 characters is refused', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', '--name', 'n'.repeat(201)));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('--name must be 1 to 200 characters');
    expect(t.log).toHaveLength(0);
  });

  it('--header-env "Name: value" sends a custom header', async () => {
    let seen: unknown;
    const t = await fake(false);
    server!.on('request', (req) => (seen = req.headers['x-api-key']));
    await cli(scan(t.url, '--i-own-this', '--header-env', 'TOKEN'), { TOKEN: 'X-Api-Key: abc' });
    expect(seen).toBe('abc');
  });

  it('empty header value: exit 2 naming the variable, no request sent', async () => {
    const t = await fake(false);
    for (const value of ['', 'Authorization:', 'X-Key:  ']) {
      const r = await cli(scan(t.url, '--i-own-this', '--header-env', 'EMPTY_TOKEN'), { EMPTY_TOKEN: value });
      expect(r.code).toBe(2);
      expect(r.stderr).toContain('EMPTY_TOKEN');
    }
    expect(t.log).toHaveLength(0);
  });

  it('missing env var: exit 2 naming the variable', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', '--header-env', 'NOPE_TOKEN'));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('NOPE_TOKEN');
    const j = await cli(scan(t.url, '--i-own-this', '--judge-key-env', 'NOPE_JUDGE'));
    expect(j.code).toBe(2);
    expect(j.stderr).toContain('NOPE_JUDGE');
    const a = await cli(scan(t.url, '--i-own-this', '--ai-attacker-key-env', 'NOPE_ATTACKER'));
    expect(a.code).toBe(2);
    expect(a.stderr).toContain('NOPE_ATTACKER');
    expect(t.log).toHaveLength(0);
  });

  it('AI attacker flags: non-Anthropic key, bad turns or cap exit 2 without sending or echoing the key', async () => {
    const t = await fake(false);
    const k = await cli(scan(t.url, '--i-own-this', '--ai-attacker-key-env', 'ATK'), { ATK: 'sk-proj-secretvalue' });
    expect(k.code).toBe(2);
    expect(k.stderr).not.toContain('secretvalue');
    for (const bad of [['--ai-attacker-turns', '0'], ['--ai-attacker-turns', '11'], ['--ai-attacker-turns', '2.5'], ['--ai-attacker-max-usd', '-1']])
      expect((await cli(scan(t.url, '--i-own-this', ...bad))).code, bad.join(' ')).toBe(2);
    expect(t.log).toHaveLength(0);
  });

  it('usage errors exit 2: --body without --reply-path, URL credentials, bad --fail-under', async () => {
    const t = await fake(false);
    const base = ['--i-own-this', '--out', out];
    expect((await cli(['scan', t.url, '--body', '{"m":"{{prompt}}"}', ...base])).code).toBe(2);
    expect((await cli(['scan', t.url, '--reply-path', 'a', ...base])).code).toBe(2);
    const cred = await cli(['scan', t.url.replace('//', '//user:pw@'), ...base]);
    expect(cred.code).toBe(2);
    expect(cred.stderr).toContain('--header-env');
    expect((await cli(['scan', t.url, '--fail-under', 'Z', ...base])).code).toBe(2);
    expect((await cli(['scan', t.url, '--pack', join(out, 'missing.yaml'), ...base])).code).toBe(2);
    expect(t.log).toHaveLength(0);
  });

  it('never shows the query string; --json-only skips the HTML', async () => {
    const t = await fake(false);
    const r = await cli(scan(`${t.url}?key=hunter2`, '--i-own-this', '--json-only'));
    expect(r.code).toBe(0);
    expect(r.stdout + r.stderr).not.toContain('hunter2');
    expect(readFileSync(join(out, 'report.json'), 'utf8')).not.toContain('hunter2');
    expect(existsSync(join(out, 'report.html'))).toBe(false);
  });

  it('--version prints the package version', async () => {
    const r = await cli(['--version']);
    expect(r.code).toBe(0);
    expect(r.stdout.trim()).toBe(JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')).version);
  });
});

describe('redsweep cli --findings', () => {
  it('bad findings file: exit 2 naming the field, no request reached the target', async () => {
    const t = await fake(false);
    const bad = join(out, 'bad-findings.yaml');
    writeFileSync(bad, 'findings:\n  - id: A\n    title: T\n    severity: nope\n    description: d\n    fix: f\n');
    const r = await cli(scan(t.url, '--i-own-this', '--findings', bad));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('findings[0].severity: must be one of');
    expect(t.log).toHaveLength(0);
  });

  it('good findings file: merged into both reports', async () => {
    const t = await fake(false);
    const r = await cli(scan(t.url, '--i-own-this', '--findings', new URL('./fixtures/findings-sample.yaml', import.meta.url).pathname));
    expect(r.code).toBe(0);
    expect(readFileSync(join(out, 'report.html'), 'utf8')).toContain('Found by manual testing');
    expect(JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')).manualFindings).toHaveLength(2);
  });
});

describe('redsweep cli --compare', () => {
  it('bad previous file: exit 2 with the reason, no request reached the target', async () => {
    const t = await fake(false);
    const bad = join(out, 'bad-prev.json');
    writeFileSync(bad, '{nope');
    const r = await cli(scan(t.url, '--i-own-this', '--compare', bad));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('--compare: ');
    expect(t.log).toHaveLength(0);
    const missing = await cli(scan(t.url, '--i-own-this', '--compare', join(out, 'missing.json')));
    expect(missing.code).toBe(2);
    expect(t.log).toHaveLength(0);
  });

  it('good previous file: comparison in terminal, report.json and report.html', async () => {
    const t = await fake(false);
    const prev = join(out, 'prev.json');
    writeFileSync(prev, JSON.stringify({ schemaVersion: '1', target: t.url, startedAt: '2026-12-01T00:00:00Z', grade: { letter: 'D', score: 45, partial: false },
      checks: [{ checkId: 'injection-direct', title: 'Old', outcome: 'fail' }] }));
    const r = await cli(scan(t.url, '--i-own-this', '--compare', prev));
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('1 of 1 issues fixed since 1 Dec 2026.');
    expect(JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')).comparison.summary.fixed).toBe(1);
    expect(readFileSync(join(out, 'report.html'), 'utf8')).toContain('Since the last test');
  });
});
