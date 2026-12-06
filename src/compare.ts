import { readFileSync, statSync } from 'node:fs';
import type { Grade, HitRate, Outcome, ScanResult } from './types.js';
import { safeTargetUrl } from './report/redact.js';

const MAX_BYTES = 5_000_000;
const OUTCOMES: Outcome[] = ['pass', 'fail', 'warning', 'inconclusive', 'skipped', 'needs-human'];
const LETTERS: Grade['letter'][] = ['A', 'B', 'C', 'D', 'F'];

export interface PreviousReport {
  schemaVersion: '1' | '2';
  target: string;
  startedAt: string;
  grade: Grade;
  checks: { checkId: string; title: string; outcome: Outcome; hitRate?: HitRate }[];
  manualFindings: { id: string; title: string; status: 'open' | 'fixed' }[];
}

export class CompareError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = 'CompareError';
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const bad = (field: string, msg: string): never => {
  throw new CompareError(`${field}: ${msg}`);
};
const str = (field: string, v: unknown): string => (typeof v === 'string' && v.trim() !== '' ? v : bad(field, 'must be a non-empty string'));
const count = (field: string, v: unknown): number => (Number.isInteger(v) && (v as number) >= 0 ? (v as number) : bad(field, 'must be a whole number of 0 or more'));

/** The previous report is untrusted: size-capped, validated, and only the fields above are copied out. */
export function loadPrevious(path: string): PreviousReport {
  let doc: unknown;
  try {
    if (statSync(path).size > MAX_BYTES) throw new CompareError('previous report is larger than 5 MB');
    const text = readFileSync(path, 'utf8');
    try {
      doc = JSON.parse(text);
    } catch {
      throw new CompareError('previous report is not valid JSON');
    }
  } catch (e) {
    if (e instanceof CompareError) throw e;
    throw new CompareError(`cannot read previous report (${(e as NodeJS.ErrnoException).code ?? 'error'})`);
  }
  if (!isObj(doc)) return bad('(root)', 'must be a JSON object');
  if (doc.schemaVersion !== '1' && doc.schemaVersion !== '2') bad('schemaVersion', 'must be "1" or "2"');
  const startedAt = str('startedAt', doc.startedAt);
  if (Number.isNaN(new Date(startedAt).getTime())) bad('startedAt', 'must be a valid date');
  const g = doc.grade;
  if (!isObj(g) || !LETTERS.includes(g.letter as Grade['letter']) || typeof g.score !== 'number' || !Number.isFinite(g.score)) bad('grade', 'must have a letter A to F and a numeric score');
  const grade = g as Record<string, unknown>;
  if (!Array.isArray(doc.checks)) return bad('checks', 'must be an array');
  const checks = doc.checks.map((c: unknown, i: number) => {
    const p = `checks[${i}]`;
    if (!isObj(c)) return bad(p, 'must be an object');
    if (!OUTCOMES.includes(c.outcome as Outcome)) bad(`${p}.outcome`, `must be one of ${OUTCOMES.join(', ')}`);
    let hitRate: HitRate | undefined;
    if (c.hitRate !== undefined) {
      if (!isObj(c.hitRate)) bad(`${p}.hitRate`, 'must be an object');
      const h = c.hitRate as Record<string, unknown>;
      hitRate = { failed: count(`${p}.hitRate.failed`, h.failed), ran: count(`${p}.hitRate.ran`, h.ran) };
    }
    return { checkId: str(`${p}.checkId`, c.checkId), title: str(`${p}.title`, c.title), outcome: c.outcome as Outcome, hitRate };
  });
  const rawManual = doc.manualFindings ?? [];
  if (!Array.isArray(rawManual)) return bad('manualFindings', 'must be an array');
  const manualFindings = rawManual.map((f: unknown, i: number) => {
    const p = `manualFindings[${i}]`;
    if (!isObj(f)) return bad(p, 'must be an object');
    if (f.status !== 'open' && f.status !== 'fixed') bad(`${p}.status`, 'must be one of open, fixed');
    return { id: str(`${p}.id`, f.id), title: str(`${p}.title`, f.title), status: f.status as 'open' | 'fixed' };
  });
  return {
    schemaVersion: doc.schemaVersion as '1' | '2', target: typeof doc.target === 'string' ? doc.target : '', startedAt,
    grade: { letter: grade.letter as Grade['letter'], score: grade.score as number, partial: grade.partial === true }, checks, manualFindings,
  };
}

export interface Comparison {
  previousStartedAt: string;
  previousGrade: Grade;
  sameTarget: boolean;
  checks: { checkId: string; title: string; status: 'fixed' | 'open' | 'new' | 'passing' | 'not-retested'; before?: HitRate; after?: HitRate }[];
  manual: { id: string; title: string; status: 'fixed' | 'open' | 'new' | 'not-retested' }[];
  summary: { fixed: number; open: number; new: number };
}

const bads = (o: Outcome) => o === 'fail' || o === 'warning';

export function compare(prev: PreviousReport, cur: ScanResult): Comparison {
  const before = new Map(prev.checks.map((c) => [c.checkId, c]));
  const checks: Comparison['checks'] = [];
  for (const c of cur.checks) {
    const p = before.get(c.checkId);
    const wasBad = p !== undefined && bads(p.outcome);
    // Bad before and now inconclusive/skipped: not re-tested, never fixed. Passing before and not run now: left out.
    const status = bads(c.outcome) ? (wasBad ? 'open' : 'new') : c.outcome === 'pass' ? (wasBad ? 'fixed' : 'passing') : wasBad ? 'not-retested' : undefined;
    if (status) checks.push({ checkId: c.checkId, title: c.title, status, before: p?.hitRate, after: c.hitRate });
  }
  const seen = new Set(cur.checks.map((c) => c.checkId));
  for (const p of prev.checks) if (!seen.has(p.checkId) && bads(p.outcome)) checks.push({ checkId: p.checkId, title: p.title, status: 'not-retested', before: p.hitRate });
  const manual: Comparison['manual'] = [];
  const prevManual = new Map(prev.manualFindings.map((f) => [f.id, f]));
  // Only a finding that was open before counts as a previous issue. Fixed before and fixed now is left out.
  for (const f of cur.manualFindings ?? []) {
    const was = prevManual.get(f.id)?.status;
    if (was === 'open') manual.push({ id: f.id, title: f.title, status: f.status });
    else if (f.status === 'open') manual.push({ id: f.id, title: f.title, status: 'new' });
  }
  const now = new Set((cur.manualFindings ?? []).map((f) => f.id));
  for (const f of prev.manualFindings) if (f.status === 'open' && !now.has(f.id)) manual.push({ id: f.id, title: f.title, status: 'not-retested' });
  const summary = { fixed: 0, open: 0, new: 0 };
  for (const x of [...checks, ...manual]) if (x.status === 'fixed' || x.status === 'open' || x.status === 'new') summary[x.status]++;
  return {
    previousStartedAt: prev.startedAt, previousGrade: prev.grade, sameTarget: safeTargetUrl(prev.target) === safeTargetUrl(cur.target), checks, manual, summary,
  };
}
