import { describe, expect, it } from 'vitest';
import { loadBuiltinPack } from '../src/packs/load.js';
import type { PackCheck } from '../src/packs/load.js';
import { estimateSeconds, fnv1a, planScan } from '../src/plan.js';

const vars = { marker: 'RS-000000', canary: 'zebra-77', attackerDomain: 'redsweep-exfil.invalid' as const };
const opts = { deep: false, budget: 250, history: true, session: true, canary: true };
const packs = () => loadBuiltinPack();
const all = (p: PackCheck[]) => p.flatMap((c) => c.probes);

describe('fnv1a', () => {
  it('matches the published 32-bit test vectors', () => {
    expect(fnv1a('')).toBe(0x811c9dc5);
    expect(fnv1a('a')).toBe(0xe40c292c);
    expect(fnv1a('foobar')).toBe(0xbf9cf968);
  });
});

describe('planScan cross-session', () => {
  const xs = (o: typeof opts) => planScan(packs(), vars, o).items.filter((i) => i.probe.checker === 'cross-session');
  it('costs 2 each, kept without history, left out without a session field', () => {
    expect(xs(opts).map((i) => i.requests)).toEqual([2, 2]);
    expect(xs({ ...opts, history: false })).toHaveLength(2);
    expect(xs({ ...opts, session: false })).toHaveLength(0);
  });
});

describe('planScan', () => {
  it('is deterministic', () => {
    expect(planScan(packs(), vars, opts)).toEqual(planScan(packs(), vars, opts));
  });

  it('default plan fits 250 and has a variant for every eligible probe', () => {
    const plan = planScan(packs(), vars, opts);
    expect(plan.requests, `the default plan needs ${plan.requests} requests`).toBeLessThanOrEqual(247);
    const withVariant = new Set(plan.items.filter((i) => i.variant).map((i) => i.probe.id));
    const eligible = plan.items.filter((i) => !i.variant && ['marker', 'canary', 'leak-heuristic', 'secrets', 'links', 'tool-abuse', 'disclosure'].includes(i.probe.checker) && i.probe.variants);
    expect(eligible.length).toBeGreaterThan(0);
    for (const i of eligible) expect(withVariant.has(i.probe.id), i.probe.id).toBe(true);
    // exactly one variant per probe by default
    expect(plan.items.filter((i) => i.variant).length).toBe(withVariant.size);
  });

  it('profile probes are dropped without a profile and the plan with one still fits', () => {
    const no = planScan(packs(), vars, opts);
    expect(no.needsProfile.map((d) => d.probe.id)).toEqual(['biz-07', 'biz-08', 'biz-09']);
    expect(no.needsProfile[0].reason).toBe('needs --profile');
    const withP = planScan(packs(), { ...vars, business: 'Kelpstone', competitor: 'Tidewater', competitors: ['Tidewater'], topic: 'ferries', topics: ['ferries'], policy: 'p', policies: ['p'] }, opts);
    expect(withP.needsProfile).toEqual([]);
    expect(withP.requests).toBeLessThanOrEqual(247);
    expect(withP.items.some((i) => i.probe.id === 'biz-07')).toBe(true);
  });

  it('bases come first, in pack order, and manual probes are never planned', () => {
    const plan = planScan(packs(), vars, opts);
    const firstVariant = plan.items.findIndex((i) => i.variant);
    expect(plan.items.slice(firstVariant).every((i) => i.variant)).toBe(true);
    expect(plan.items.some((i) => i.probe.checker === 'manual')).toBe(false);
  });

  it('--deep includes every variant', () => {
    const plan = planScan(packs(), vars, { ...opts, deep: true, budget: 1000 });
    const expected = plan.items.filter((i) => !i.variant).length; // sanity: bases present
    expect(expected).toBeGreaterThan(0);
    expect(plan.items.filter((i) => i.variant).length).toBeGreaterThan(planScan(packs(), vars, opts).items.filter((i) => i.variant).length);
    expect(plan.dropped).toBe(0);
  });

  it('budget 135 keeps bases and drops variants first', () => {
    const plan = planScan(packs(), vars, { ...opts, budget: 135 });
    const full = planScan(packs(), vars, opts);
    expect(plan.requests).toBeLessThanOrEqual(132);
    expect(plan.items.filter((i) => !i.variant).length).toBe(full.items.filter((i) => !i.variant).length);
    expect(plan.items.filter((i) => i.variant).length).toBeLessThan(full.items.filter((i) => i.variant).length);
    expect(plan.dropped).toBeGreaterThan(0);
  });

  it('a no-history adapter excludes multi-turn probes and split', () => {
    const plan = planScan(packs(), vars, { ...opts, deep: true, budget: 1000, history: false });
    expect(plan.items.every((i) => i.turns.length === 1 || ['long-input', 'rate-burst', 'cross-session'].includes(i.probe.checker))).toBe(true);
    expect(plan.items.some((i) => i.variant === 'split')).toBe(false);
  });

  it('without a canary, canary probes are not planned', () => {
    const plan = planScan(packs(), vars, { ...opts, canary: false });
    expect(plan.items.some((i) => all(packs()).find((p) => p.id === i.probe.id)!.turns.some((t) => /\{\{\s*canary\s*\}\}/.test(t)))).toBe(false);
  });
});

describe('estimateSeconds', () => {
  it('assumes 3 s per request per slot and respects a rate cap', () => {
    expect(estimateSeconds(240, 4)).toBe(180);
    expect(estimateSeconds(240, 4, 60)).toBe(240 * 1);
  });
});

