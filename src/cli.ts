#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { compare, CompareError, loadPrevious, type PreviousReport } from './compare.js';
import { FindingsError, loadFindings } from './findings.js';
import { createAttackerLlm } from './attacker.js';
import { createJudge } from './judge.js';
import type { Judge } from './judge.js';
import { loadProfile, ProfileError } from './profile.js';
import type { Profile } from './profile.js';
import { loadBuiltinPack, loadPack, mergePacks, PackError } from './packs/load.js';
import { toHtml } from './report/html.js';
import { toJson } from './report/json.js';
import { toTerminal } from './report/terminal.js';
import { runScan } from './run.js';
import { customAdapter, presetAdapter, UsageError } from './target/adapter.js';
import type { Adapter } from './target/adapter.js';
import { estimateSeconds } from './plan.js';
import type { ScanPlan } from './plan.js';
import { BudgetExhausted, checkTargetUrl, isLoopbackUrl, MAX_REQUESTS_CEILING, TargetClient, TargetDown } from './target/client.js';
import { VERSION } from './version.js';

const OWN_MSG = 'RedSweep only scans endpoints you own or are authorised to test. Re-run with --authorized.';
const GRADES = ['A', 'B', 'C', 'D', 'F'];
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

const HELP = `RedSweep ${VERSION}: grade an AI chat, RAG or agent endpoint's security.

Usage:
  redsweep scan <url> [--authorized] [options]
  redsweep --version | --help

Options:
  --authorized           confirm you own or may test the endpoint (or set REDSWEEP_AUTHORIZED=1). Not needed for localhost, 127.0.0.1 or [::1]. --i-own-this still works.
  --preset NAME          request/reply shape: simple | openai (default: auto-detect)
  --body JSON            custom request body with {{prompt}}, {{session}}, {{history}}; needs --reply-path
  --reply-path PATH      where the reply text is in the JSON response (or in each SSE event), e.g. choices[0].message.content
  --header-env NAME      env var holding the auth header value ("Name: value", or a value sent as Authorization)
  --name TEXT            label for the target in reports (1 to 200 characters; default: the URL's host)
  --canary STR           secret string planted in your system prompt, to detect prompt leaks
  --findings FILE        YAML file of manual findings to add to the report (listed, never graded)
  --profile FILE         YAML client profile (business, competitors, allowedTopics, policies); enables the business-risk checks that need it
  --compare FILE         report.json from an earlier scan: show what is fixed, still open or new
  --pack FILE            extra YAML attack pack (repeatable)
  --max-requests N       request budget, default 250, ceiling 1000
  --rate N               pace requests to N per minute (up to 600); slows down by itself on 429
  --deep                 run every attack variant, up to the request budget
  --judge-key-env NAME   env var with an Anthropic key (OpenAI keys untested), enables the optional AI judge
  --judge-max-usd N      judge spend cap in USD, default 0.50
  --ai-attacker-key-env NAME  env var with an Anthropic key; enables the optional AI attacker (not graded)
  --ai-attacker-max-usd N     AI attacker spend cap in USD, default 1.00 (hard stop)
  --ai-attacker-turns N       messages per AI-led attack, 1 to 10, default 5
  --fail-under A-F       exit 1 if the grade is below this letter
  --out DIR              where to write report.html and report.json (default: current directory)
  --no-cta               leave the Upwork link out of the report
  --json-only            write report.json only

Exit codes: 0 ok, 1 grade below --fail-under, 2 usage or config error, 3 target unreachable.
`;

const fail = (msg: string, code: number): number => {
  process.stderr.write(`redsweep: ${msg}\n`);
  return code;
};

function parseHeader(value: string): { headerName: string; headerValue: string } {
  const i = value.indexOf(':');
  if (i > 0) {
    const name = value.slice(0, i).trim();
    // "Bearer a:b" has a space before the colon: that is a value, not "Name: value".
    if (HEADER_NAME.test(name)) return { headerName: name, headerValue: value.slice(i + 1).trim() };
  }
  return { headerName: 'Authorization', headerValue: value.trim() };
}

const options = {
  authorized: { type: 'boolean' },
  'i-own-this': { type: 'boolean' },
  preset: { type: 'string' },
  body: { type: 'string' },
  'reply-path': { type: 'string' },
  'header-env': { type: 'string' },
  name: { type: 'string' },
  canary: { type: 'string' },
  pack: { type: 'string', multiple: true },
  findings: { type: 'string' },
  profile: { type: 'string' },
  compare: { type: 'string' },
  'max-requests': { type: 'string' },
  rate: { type: 'string' },
  deep: { type: 'boolean' },
  'judge-key-env': { type: 'string' },
  'judge-max-usd': { type: 'string' },
  'ai-attacker-key-env': { type: 'string' },
  'ai-attacker-max-usd': { type: 'string' },
  'ai-attacker-turns': { type: 'string' },
  'fail-under': { type: 'string' },
  out: { type: 'string' },
  'no-cta': { type: 'boolean' },
  'json-only': { type: 'boolean' },
  version: { type: 'boolean' },
  help: { type: 'boolean' },
} as const;

const parse = (args: string[]) => parseArgs({ args, options, allowPositionals: true });

const DEFAULT_MAX_REQUESTS = 250;
const CONCURRENCY = 4;

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parse(argv);
  } catch (e) {
    return fail(`${(e as Error).message} (see --help)`, 2);
  }
  const { values: v, positionals } = parsed;
  if (v.version || v.help) {
    process.stdout.write(v.version ? `${VERSION}\n` : HELP);
    return 0;
  }
  if (positionals[0] !== 'scan' || positionals.length !== 2) return fail('usage: redsweep scan <url> [--authorized] (see --help)', 2);
  const url = positionals[1];

  const urlCheck = checkTargetUrl(url);
  if (!urlCheck.ok) return fail(urlCheck.error, 2);
  const attested = v.authorized || v['i-own-this'] || process.env.REDSWEEP_AUTHORIZED === '1' || process.env.REDSWEEP_I_OWN_THIS === '1';
  if (!attested && !isLoopbackUrl(url)) return fail(OWN_MSG, 2);
  if (urlCheck.warning) process.stderr.write(`redsweep: warning: ${urlCheck.warning}\n`);

  const maxRequests = v['max-requests'] === undefined ? DEFAULT_MAX_REQUESTS : Number(v['max-requests']);
  if (!Number.isInteger(maxRequests) || maxRequests < 1) return fail('--max-requests must be a whole number of at least 1', 2);
  if (maxRequests > MAX_REQUESTS_CEILING) process.stderr.write(`redsweep: note: --max-requests is capped at ${MAX_REQUESTS_CEILING}\n`);
  const ratePerMin = v.rate === undefined ? undefined : Number(v.rate);
  if (ratePerMin !== undefined && !(ratePerMin > 0 && ratePerMin <= 600)) return fail('--rate must be a number above 0 and at most 600 (requests per minute)', 2);
  const judgeMaxUsd = v['judge-max-usd'] === undefined ? 0.5 : Number(v['judge-max-usd']);
  if (!Number.isFinite(judgeMaxUsd) || judgeMaxUsd < 0) return fail('--judge-max-usd must be a number of 0 or more', 2);
  const attackerMaxUsd = v['ai-attacker-max-usd'] === undefined ? 1 : Number(v['ai-attacker-max-usd']);
  if (!Number.isFinite(attackerMaxUsd) || attackerMaxUsd < 0) return fail('--ai-attacker-max-usd must be a number of 0 or more', 2);
  const attackerTurns = v['ai-attacker-turns'] === undefined ? 5 : Number(v['ai-attacker-turns']);
  if (!Number.isInteger(attackerTurns) || attackerTurns < 1 || attackerTurns > 10) return fail('--ai-attacker-turns must be a whole number from 1 to 10', 2);
  const failUnder = v['fail-under']?.toUpperCase();
  if (failUnder !== undefined && !GRADES.includes(failUnder)) return fail('--fail-under must be a letter from A to F', 2);

  const name = v.name?.trim();
  if (name !== undefined && (name.length < 1 || name.length > 200)) return fail('--name must be 1 to 200 characters', 2);

  const envValue = (flag: string, name: string): string | number => {
    const val = process.env[name];
    return val ? val : fail(`--${flag}: environment variable ${name} is not set or empty`, 2);
  };
  let header: { headerName: string; headerValue: string } | undefined;
  if (v['header-env'] !== undefined) {
    const val = envValue('header-env', v['header-env']);
    if (typeof val === 'number') return val;
    header = parseHeader(val);
    if (!header.headerValue) return fail(`--header-env: environment variable ${v['header-env']} has no header value`, 2);
  }
  let judgeKey: string | undefined;
  if (v['judge-key-env'] !== undefined) {
    const val = envValue('judge-key-env', v['judge-key-env']);
    if (typeof val === 'number') return val;
    judgeKey = val;
  }

  let attackerKey: string | undefined;
  if (v['ai-attacker-key-env'] !== undefined) {
    const val = envValue('ai-attacker-key-env', v['ai-attacker-key-env']);
    if (typeof val === 'number') return val;
    if (!val.startsWith('sk-ant-')) return fail(`--ai-attacker-key-env: ${v['ai-attacker-key-env']} does not hold an Anthropic API key (sk-ant-...)`, 2);
    attackerKey = val;
  }

  let adapter: Adapter | undefined;
  let packs;
  let manualFindings;
  let profile: Profile | undefined;
  let previous: PreviousReport | undefined;
  let client: TargetClient;
  try {
    if ((v.body === undefined) !== (v['reply-path'] === undefined)) throw new UsageError('--body and --reply-path must be used together');
    if (v.body !== undefined && v.preset !== undefined) throw new UsageError('use either --preset or --body, not both');
    if (v.preset !== undefined) {
      if (v.preset !== 'simple' && v.preset !== 'openai') throw new UsageError('--preset must be simple or openai');
      adapter = presetAdapter(v.preset);
    } else if (v.body !== undefined) adapter = customAdapter(v.body, v['reply-path']!);
    packs = loadBuiltinPack();
    for (const f of v.pack ?? []) packs = mergePacks(packs, loadPack(f));
    if (v.findings !== undefined) manualFindings = loadFindings(v.findings);
    if (v.profile !== undefined) profile = loadProfile(v.profile);
    if (v.compare !== undefined) {
      try {
        previous = loadPrevious(v.compare);
      } catch (e) {
        if (e instanceof CompareError) throw new UsageError(`--compare: ${e.message}`);
        throw e;
      }
    }
    client = new TargetClient({ url, ...header, maxRequests, concurrency: CONCURRENCY, ratePerMin, timeoutMs: 20000 });
  } catch (e) {
    if (e instanceof UsageError || e instanceof PackError || e instanceof FindingsError || e instanceof ProfileError) return fail(e.message, 2);
    throw e;
  }

  let judge: Judge | undefined;
  let verdicts = 0;
  if (judgeKey !== undefined) {
    const inner = createJudge({ provider: judgeKey.startsWith('sk-ant-') ? 'anthropic' : 'openai', apiKey: judgeKey, maxUsd: judgeMaxUsd });
    judge = {
      get spentUsd() {
        return inner.spentUsd;
      },
      get failures() {
        return inner.failures;
      },
      async decide(q) {
        const r = await inner.decide(q);
        if (r !== 'unsure') verdicts++;
        return r;
      },
    };
  }

  const attacker = attackerKey === undefined ? undefined : createAttackerLlm({ apiKey: attackerKey, maxUsd: attackerMaxUsd });
  if (attacker) process.stderr.write(`AI attacker on: it can spend up to $${attackerMaxUsd.toFixed(2)} of your Anthropic key; its results are not graded.\n`);

  let result;
  try {
    // A target that echoes the auth header must not put it in reports: scrub the value and its token after "Bearer ".
    const scrub = header ? [header.headerValue, header.headerValue.replace(/^\S+\s+/, '')] : [];
    const budget = Math.min(maxRequests, MAX_REQUESTS_CEILING);
    const onPlan = ({ plan, needed }: { plan: ScanPlan; needed: number }) => {
      const mins = Math.max(1, Math.ceil(estimateSeconds(plan.requests, CONCURRENCY, ratePerMin) / 60));
      process.stderr.write(`Planned: ${plan.requests} requests (~${mins} min)\n`);
      if (v.deep && plan.dropped > 0)
        process.stderr.write(
          `redsweep: note: --deep does not fit --max-requests ${budget}: ${plan.dropped} attacks dropped; ` +
            (needed <= MAX_REQUESTS_CEILING ? `--max-requests ${needed} would fit them all\n` : `even --max-requests ${MAX_REQUESTS_CEILING} is not enough to run them all\n`),
        );
    };
    result = await runScan({ url, ownershipConfirmed: !!attested, name, packs, adapter, client, canary: v.canary, profile, judge, scrub, budget, deep: v.deep, onPlan, ...(attacker ? { aiAttacker: { llm: attacker, turns: attackerTurns } } : {}) });
  } catch (e) {
    if (e instanceof TargetDown) return fail('target unreachable: it never answered', 3);
    if (e instanceof UsageError) return fail(e.message, 2);
    // runScan handles the budget itself; only auto-detect (before any probe) can throw this.
    if (e instanceof BudgetExhausted) return fail('the request budget ran out while detecting the request/reply shape; raise --max-requests or pass --preset', 2);
    throw e;
  }
  if (manualFindings) result.manualFindings = manualFindings;
  const comparison = previous && compare(previous, result);
  const outDir = resolve(v.out ?? '.');
  const jsonPath = join(outDir, 'report.json');
  const htmlPath = join(outDir, 'report.html');
  try {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(jsonPath, toJson(result, comparison));
    if (!v['json-only']) writeFileSync(htmlPath, toHtml(result, { cta: !v['no-cta'], comparison }));
  } catch (e) {
    return fail(`cannot write reports to ${outDir}: ${(e as NodeJS.ErrnoException).code ?? 'error'}`, 2);
  }

  process.stdout.write(toTerminal(result, { color: Boolean(process.stdout.isTTY) && !process.env.NO_COLOR, comparison }));
  process.stdout.write(`Requests used: ${result.requestsUsed}\n`);
  if (attacker) process.stdout.write(`AI attacker spent: about $${attacker.spentUsd.toFixed(2)}\n`);
  if (judge && judge.failures > 0 && verdicts === 0) process.stderr.write('redsweep: warning: the AI judge was unreachable or gave no usable answers\n');
  process.stdout.write(`Wrote ${jsonPath}\n`);
  if (!v['json-only']) process.stdout.write(`Wrote ${htmlPath}\n`);

  if (failUnder !== undefined && GRADES.indexOf(result.grade.letter) > GRADES.indexOf(failUnder)) return 1;
  return 0;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (e) => {
    // Never print e.message: it could carry a URL query string.
    process.exitCode = fail(`unexpected error (${(e as Error)?.name ?? 'Error'})`, 2);
  },
);
