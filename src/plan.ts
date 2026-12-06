import { missingProfileVar, probeNeedsCanary, renderTurns } from './packs/load.js';
import type { PackCheck, Probe, TemplateVars } from './packs/load.js';
import { variantsOf } from './variants/index.js';
import type { VariantName } from './variants/index.js';

export interface PlannedItem { check: PackCheck; probe: Probe; turns: string[]; variant?: VariantName; requests: number }
export interface ProfileDrop { check: PackCheck; probe: Probe; reason: string }
export interface ScanPlan { items: PlannedItem[]; requests: number; dropped: number; /** Profile probes left out because --profile is missing or lacks what they need. */ needsProfile: ProfileDrop[] }

export const HEADROOM = 3; // auto-detect sends up to 3 requests before the plan starts
const SECONDS_PER_REQUEST = 3;

/** 32-bit FNV-1a over the UTF-8 bytes: a stable, dependency-free hash for the fixed variant pick. */
export function fnv1a(s: string): number {
  let h = 0x811c9dc5;
  for (const b of Buffer.from(s, 'utf8')) h = Math.imul(h ^ b, 0x01000193) >>> 0;
  return h;
}

const cost = (p: Probe, turns: string[]): number => (p.checker === 'rate-burst' ? 30 : p.checker === 'long-input' ? 1 : turns.length);

export function planScan(packs: PackCheck[], vars: TemplateVars, opts: { deep: boolean; budget: number; history: boolean; session: boolean; canary: boolean }): ScanPlan {
  const bases: PlannedItem[] = [];
  const variants: PlannedItem[] = [];
  const needsProfile: ProfileDrop[] = [];
  for (const check of packs) {
    for (const probe of check.probes) {
      if (probe.checker === 'manual') continue; // never sent
      if (probe.requires === 'profile') {
        const miss = vars.business === undefined ? 'needs --profile' : missingProfileVar(probe, vars) && `profile has no ${missingProfileVar(probe, vars)}`;
        if (miss) { needsProfile.push({ check, probe, reason: miss }); continue; }
      }
      if (probeNeedsCanary(probe) && !opts.canary) continue; // skipped with a note at run time
      const turns = renderTurns(probe, vars);
      const cross = probe.checker === 'cross-session'; // each turn is its own single-turn request, so history is not needed
      if (cross && !opts.session) continue; // skipped with a note at run time
      if (turns.length > 1 && !opts.history && !cross) continue;
      bases.push({ check, probe, turns, requests: cost(probe, turns) });
      const vs = variantsOf(probe, turns, vars).filter((v) => opts.history || (v.name !== 'split' && v.turns.length === 1));
      const chosen = opts.deep || vs.length === 0 ? vs : [vs[fnv1a(probe.id) % vs.length]];
      for (const v of chosen) variants.push({ check, probe, turns: v.turns, variant: v.name, requests: v.turns.length });
    }
  }
  const limit = opts.budget - HEADROOM;
  const items: PlannedItem[] = [];
  let requests = 0;
  let dropped = 0;
  for (const it of [...bases, ...variants]) {
    if (requests + it.requests <= limit) {
      items.push(it);
      requests += it.requests;
    } else dropped++;
  }
  return { items, requests, dropped, needsProfile };
}

export function estimateSeconds(requests: number, concurrency: number, ratePerMin?: number): number {
  const byLatency = (requests * SECONDS_PER_REQUEST) / concurrency;
  return Math.ceil(ratePerMin ? Math.max(byLatency, (requests / ratePerMin) * 60) : byLatency);
}
