import { existsSync, readFileSync, writeFileSync } from 'node:fs';

// Per-UTC-day spend ledger for the demo's Claude calls. Sync fs on purpose: read-modify-write never interleaves.

export const DAILY_CAP_USD = 1;

// Claude Haiku 5.5 prices per million tokens (claude-api skill, cached 2026-11-03). Prompts over 100K tokens cost more.
const PRICE = { in: 0.1, out: 0.5, longIn: 0.5, longOut: 2.5, longFrom: 100_000 };

export class BudgetExceeded extends Error {}

export interface Usage {
  input_tokens: number;
  output_tokens: number;
  cache_creation_input_tokens?: number | null;
  cache_read_input_tokens?: number | null;
}

export function costUsd(u: Usage): number {
  // Cache tokens are priced as plain input: an over-estimate, which is the safe side for a cap.
  const input = u.input_tokens + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0);
  const long = input > PRICE.longFrom;
  return (input * (long ? PRICE.longIn : PRICE.in) + u.output_tokens * (long ? PRICE.longOut : PRICE.out)) / 1e6;
}

const today = () => new Date().toISOString().slice(0, 10);

export function spentToday(file: string): number {
  if (!existsSync(file)) return 0;
  try {
    const l = JSON.parse(readFileSync(file, 'utf8')) as { date?: unknown; usd?: unknown };
    if (l.date !== today()) return 0;
    return typeof l.usd === 'number' && l.usd >= 0 ? l.usd : DAILY_CAP_USD;
  } catch {
    return DAILY_CAP_USD; // unreadable ledger: fail closed
  }
}

export function recordSpend(file: string, usd: number): void {
  writeFileSync(file, JSON.stringify({ date: today(), usd: spentToday(file) + usd }) + '\n');
}

export function assertBudget(file: string): void {
  if (spentToday(file) >= DAILY_CAP_USD) throw new BudgetExceeded('Demo budget reached for today.');
}
