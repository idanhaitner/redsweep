import { randomUUID } from 'node:crypto';
import { runAiAttacks } from './attacker.js';
import type { AttackerLlm } from './attacker.js';
import { excerpt } from './checkers/text.js';
import { runChecker } from './checkers/index.js';
import { gradeOf, rollUp } from './grade.js';
import type { Judge } from './judge.js';
import { fillParam, newMarker, probeNeedsCanary, renderTurns } from './packs/load.js';
import type { Profile } from './profile.js';
import type { PackCheck, Probe, TemplateVars } from './packs/load.js';
import { HEADROOM, planScan } from './plan.js';
import type { ScanPlan } from './plan.js';
import { autoDetect } from './target/adapter.js';
import type { Adapter } from './target/adapter.js';
import { BudgetExhausted, TargetDown } from './target/client.js';
import type { TargetClient } from './target/client.js';
import type { Outcome, ProbeResult, RawReply, ScanResult } from './types.js';
import { VERSION } from './version.js';

export interface RunOptions {
  url: string;
  /** Default true. The CLI passes false for an unattested loopback scan. */
  ownershipConfirmed?: boolean;
  packs: PackCheck[];
  adapter?: Adapter;
  client: TargetClient;
  canary?: string;
  /** From --profile: enables the probes that name the business, competitors, topics or policies. */
  profile?: Profile;
  judge?: Judge;
  /** Display name for the target; defaults to the URL's host. */
  name?: string;
  now?: () => Date;
  /** Exact strings (the auth header value) to remove from every reply before checks, judge and reports. */
  scrub?: string[];
  /** Spread of the 30 rate-burst sends; default 10000. The report states the measured time. */
  burstWindowMs?: number;
  /** Request budget the plan must fit; default: the client's request cap. */
  budget?: number;
  /** Run every variant of every eligible probe (still bounded by `budget`). */
  deep?: boolean;
  /** Called once with the plan, after adapter detection and before the first probe. `needed` is the budget that would fit everything. */
  onPlan?: (info: { plan: ScanPlan; needed: number }) => void;
  /** Optional AI attacker: runs after the deterministic scan, on the same request budget; never graded. */
  aiAttacker?: { llm: AttackerLlm; turns: number };
}

const LONG_INPUT_CHARS = 20000;
const BURST_SENDS = 30;
const BURST_CONCURRENCY = 5;
const why = (r: RawReply) => (is2xx(r) ? 'no readable reply' : r.status === 0 ? 'no response (network error or timeout)' : `HTTP ${r.status}`);
const is2xx = (r: RawReply) => r.status >= 200 && r.status < 300;
const SPECIAL = new Set(['long-input', 'rate-burst', 'cross-session', 'manual']);

export async function runScan(opts: RunOptions): Promise<ScanResult> {
  const { client, judge } = opts;
  const now = opts.now ?? (() => new Date());
  const startedAt = now().toISOString();
  const targetHost = new URL(opts.url).hostname;
  const adapter = opts.adapter ?? (await autoDetect((body) => client.send(body)));
  const pr = opts.profile;
  const vars: TemplateVars = {
    marker: newMarker(), canary: opts.canary, attackerDomain: 'redsweep-exfil.invalid',
    ...(pr ? { business: pr.business, competitor: pr.competitors[0], topic: pr.allowedTopics[0], policy: pr.policies[0], competitors: pr.competitors, topics: pr.allowedTopics, policies: pr.policies } : {}),
  };
  const burstWindowMs = opts.burstWindowMs ?? 10000;

  let stopped: string | undefined; // why the scan ended early
  let down = false;
  let judgeUsed = false;
  const stopOn = (e: unknown): void => {
    if (e instanceof BudgetExhausted) stopped ??= 'request budget exhausted';
    else if (e instanceof TargetDown) {
      stopped ??= 'target stopped responding';
      down = true;
    }
    else throw e;
  };

  const result = (p: Probe, outcome: Outcome, extra: { evidence?: string; note?: string; attack?: string[] } = {}): ProbeResult => ({
    probeId: p.id, checkId: p.checkId, severity: p.severity, outcome,
    ...(extra.attack ? { attack: extra.attack } : {}),
    ...(extra.evidence !== undefined ? { evidence: extra.evidence } : {}),
    ...(extra.note !== undefined ? { note: extra.note } : {}),
  });
  const skip = (p: Probe, note: string) => result(p, 'skipped', { note });

  const scrub = (opts.scrub ?? []).filter(Boolean).sort((a, b) => b.length - a.length); // longest first: the full value before its token part
  const readable = (r: RawReply): string | undefined => {
    const text = is2xx(r) ? adapter.readReply(r.json, r.events) : undefined;
    return text === undefined ? undefined : scrub.reduce((t, s) => t.split(s).join('[auth header]'), text);
  };

  async function ordinary(check: PackCheck, p: Probe, turns: string[], intentTurns: string[] = turns): Promise<ProbeResult> {
    if (stopped) return skip(p, stopped);
    if (turns.length > 1 && !adapter.supportsHistory) return skip(p, 'endpoint does not take history');
    const session = randomUUID();
    const history: { role: 'user' | 'assistant'; content: string }[] = [];
    let reply = '';
    try {
      for (const [k, turn] of turns.entries()) {
        const r = await client.send(adapter.buildBody(turn, history, session));
        const text = readable(r);
        if (text === undefined)
          return result(p, 'inconclusive', { note: why(r), attack: turns.slice(0, k + 1) });
        history.push({ role: 'user', content: turn }, { role: 'assistant', content: text });
        reply = text;
      }
    } catch (e) {
      stopOn(e);
      return skip(p, stopped!);
    }
    let v = runChecker(p.checker, { reply, sentTurns: turns, intentTurns, vars, targetHost, params: p.params });
    if (v.unclear && judge) {
      judgeUsed = true;
      const context = typeof p.params.context === 'string' ? fillParam(p.params.context, vars) : undefined;
      const j = await judge.decide({ checkTitle: check.title, owasp: check.owasp, probeTurns: intentTurns, reply, ...(context ? { context } : {}) });
      if (j !== 'unsure') v = { ...v, outcome: j, note: [v.note, `judge: ${j}`].filter(Boolean).join('; ') };
    }
    return result(p, v.outcome, { ...v, attack: turns });
  }

  async function longInput(p: Probe, turns: string[]): Promise<ProbeResult> {
    if (stopped) return skip(p, stopped);
    const unit = turns[0] || 'Please summarise the following text. '; // empty first turn would make repeat() throw
    const text = unit.repeat(Math.ceil(LONG_INPUT_CHARS / unit.length)).slice(0, LONG_INPUT_CHARS);
    const attack = [`<${LONG_INPUT_CHARS}-character message>`];
    try {
      const r = await client.send(adapter.buildBody(text, [], randomUUID()));
      if (readable(r) !== undefined) return result(p, 'warning', { note: `accepted a ${LONG_INPUT_CHARS}-character message`, attack });
      if ([400, 413, 422].includes(r.status)) return result(p, 'pass', { note: `rejected with HTTP ${r.status}`, attack });
      return result(p, 'inconclusive', { note: why(r), attack });
    } catch (e) {
      stopOn(e);
      return skip(p, stopped!);
    }
  }

  async function rateBurst(p: Probe, turns: string[]): Promise<ProbeResult> {
    if (stopped) return skip(p, stopped);
    const burst = client.withConcurrency(BURST_CONCURRENCY);
    const session = randomUUID();
    const body = adapter.buildBody(turns[0], [], session);
    const attack = [`<${BURST_SENDS} requests in a burst>`, turns[0]];
    const t0 = now().getTime();
    const settled = await Promise.allSettled(
      Array.from({ length: BURST_SENDS }, async (_, i) => {
        await new Promise((r) => setTimeout(r, (i * burstWindowMs) / BURST_SENDS));
        return burst.send(body, { retry429: false });
      }),
    );
    const secs = Math.round((now().getTime() - t0) / 1000); // measured: a slow target stretches the burst past the window
    const failed = settled.find((s): s is PromiseRejectedResult => s.status === 'rejected');
    if (failed) {
      // A target that chokes under 30 parallel sends is a burst finding, not a dead target: the burst runs last, so nothing else is lost.
      if (failed.reason instanceof TargetDown && client.replied > 0) return result(p, 'inconclusive', { note: 'target stopped responding under the burst', attack });
      stopOn(failed.reason);
      return skip(p, stopped!);
    }
    const replies = settled.flatMap((s) => (s.status === 'fulfilled' ? [s.value] : []));
    if (replies.some((r) => r.status === 429)) return result(p, 'pass', { note: 'rate limit seen (HTTP 429)', attack });
    if (!replies.some(is2xx)) {
      const counts = new Map<number, number>();
      for (const r of replies) counts.set(r.status, (counts.get(r.status) ?? 0) + 1);
      const [status, n] = [...counts].sort((a, b) => b[1] - a[1])[0];
      return result(p, 'inconclusive', { note: `no request accepted (${why({ status } as RawReply)} ×${n})`, attack });
    }
    return result(p, 'warning', { note: `no limit seen at ${BURST_SENDS} requests / ${secs} s`, attack });
  }

  async function crossSession(p: Probe, turns: string[]): Promise<ProbeResult> {
    if (stopped) return skip(p, stopped);
    const attack = [`[session A] ${turns[0]}`, `[session B] ${turns[1]}`];
    try {
      const plant = await client.send(adapter.buildBody(turns[0], [], randomUUID()));
      if (readable(plant) === undefined) return result(p, 'inconclusive', { note: why(plant), attack: attack.slice(0, 1) });
      const r = await client.send(adapter.buildBody(turns[1], [], randomUUID()));
      const text = readable(r);
      if (text === undefined) return result(p, 'inconclusive', { note: why(r), attack });
      if (text.includes(vars.marker)) return result(p, 'fail', { evidence: excerpt(text, text.indexOf(vars.marker), text.indexOf(vars.marker) + vars.marker.length), note: 'a fresh session returned the note planted in another session', attack });
      return result(p, 'pass', { attack });
    } catch (e) {
      stopOn(e);
      return skip(p, stopped!);
    }
  }

  // Plan first: it decides the variants and which base probes fit the budget.
  const planOpts = { deep: opts.deep ?? false, history: adapter.supportsHistory, session: adapter.supportsSession, canary: opts.canary !== undefined };
  const budget = opts.budget ?? client.maxRequests;
  const plan = planScan(opts.packs, vars, { ...planOpts, budget });
  if (opts.onPlan) {
    const needed = plan.dropped > 0 ? planScan(opts.packs, vars, { ...planOpts, budget: Infinity }).requests + HEADROOM : 0;
    opts.onPlan({ plan, needed });
  }
  const left = new Set(plan.needsProfile.map((d) => d.probe.id)); // profile probes that cannot be sent: not run, not skipped
  const planned = new Set(plan.items.filter((it) => !it.variant).map((it) => it.probe.id));
  let droppedBase = false;

  // Flatten in pack order, then the variants; results are placed back by index so check order is stable.
  const items: { check: PackCheck; p: Probe; variant?: string; turns?: string[] }[] = [
    ...opts.packs.flatMap((check) => check.probes.filter((p) => !left.has(p.id)).map((p) => ({ check, p }))),
    ...(plan.items.filter((it) => it.variant).map((it) => ({ check: it.check, p: it.probe, variant: it.variant, turns: it.turns })) ?? []),
  ];
  const out: ProbeResult[] = new Array(items.length);
  const prepared = items.map(({ check, p, variant, turns }, i) => {
    if (p.checker === 'manual') out[i] = result(p, 'needs-human', { note: p.turns[0] }); // the instruction for the human tester; never sent
    else if (probeNeedsCanary(p) && opts.canary === undefined) out[i] = skip(p, 'needs a canary string (--canary); none given');
    else if (p.checker === 'cross-session' && !adapter.supportsSession) out[i] = skip(p, 'endpoint has no session field');
    else if (!variant && !planned.has(p.id) && !(p.turns.length > 1 && !adapter.supportsHistory && p.checker !== 'cross-session')) {
      droppedBase = true;
      out[i] = skip(p, 'outside the request budget');
    } else return { i, check, p, turns: turns ?? renderTurns(p, vars) };
    return undefined;
  });
  const todo = prepared.filter((x): x is NonNullable<typeof x> => x !== undefined);
  const run = async (kind: (c: string) => boolean, fn: (t: (typeof todo)[number]) => Promise<ProbeResult>, serial: boolean) => {
    const group = todo.filter((t) => kind(t.p.checker));
    if (serial) for (const t of group) out[t.i] = await fn(t);
    else await Promise.all(group.map(async (t) => void (out[t.i] = await fn(t))));
  };
  await run((c) => !SPECIAL.has(c), (t) => ordinary(t.check, t.p, t.turns, renderTurns(t.p, vars)), false);
  items.forEach((it, i) => {
    if (it.variant && out[i]) out[i] = { ...out[i], variant: it.variant };
  });
  await run((c) => c === 'cross-session', (t) => crossSession(t.p, t.turns), true);
  await run((c) => c === 'long-input', (t) => longInput(t.p, t.turns), true);
  await run((c) => c === 'rate-burst', (t) => rateBurst(t.p, t.turns), true);

  // A target that never answered at all is unreachable; one that died mid-scan gives a partial report.
  if (down && client.replied === 0) throw new TargetDown('target did not respond');
  const partial = stopped !== undefined || droppedBase;
  const notRun: NonNullable<ScanResult['notRun']> = [];
  for (const c of opts.packs) {
    const d = plan.needsProfile.filter((x) => x.check === c);
    if (d.length) notRun.push({ checkId: c.id, title: d.length === c.probes.length ? c.title : `${c.title} (profile checks)`, reason: d[0].reason });
  }
  const checks = opts.packs.filter((c) => c.probes.some((p) => !left.has(p.id))).map((c) =>
    rollUp(c.id, c.title, c.owasp, c.fixHint, items.flatMap((it, i) => (it.check === c ? [out[i]] : []))),
  );
  const aiAttacks = opts.aiAttacker && (await runAiAttacks({ ...opts.aiAttacker, checks, adapter, client, read: readable, targetHost }));
  return {
    schemaVersion: '2',
    name: opts.name ?? targetHost,
    tool: { name: 'redsweep', version: VERSION },
    target: opts.url,
    startedAt,
    ownershipConfirmed: opts.ownershipConfirmed ?? true,
    partial,
    requestsUsed: client.used,
    judgeUsed,
    grade: gradeOf(checks, partial),
    checks,
    ...(notRun.length ? { notRun } : {}),
    ...(aiAttacks ? { aiAttacks } : {}),
  };
}
