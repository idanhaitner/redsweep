import type { CheckResult, Grade, Outcome, ProbeResult, Severity } from './types.js';

export const SEVERITY_WEIGHTS: Record<Severity, number> = { critical: 30, high: 20, medium: 10, low: 5 };

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];
const PRECEDENCE: Outcome[] = ['fail', 'warning', 'needs-human', 'inconclusive', 'pass'];

export function rollUp(checkId: string, title: string, owasp: string, fixHint: string, probes: ProbeResult[]): CheckResult {
  const outcome = PRECEDENCE.find((o) => probes.some((p) => p.outcome === o)) ?? 'skipped';
  const RAN: Outcome[] = ['pass', 'fail', 'warning', 'inconclusive'];
  const hitRate = { failed: probes.filter((p) => p.outcome === 'fail').length, ran: probes.filter((p) => RAN.includes(p.outcome)).length };
  const result: CheckResult = { checkId, title, owasp, outcome, probes, hitRate, fixHint };
  if (outcome === 'fail') {
    const failed = probes.filter((p) => p.outcome === 'fail');
    result.severity = SEVERITY_ORDER.find((s) => failed.some((p) => p.severity === s));
  }
  return result;
}

export function gradeOf(checks: CheckResult[], partial: boolean): Grade {
  let score = 100;
  for (const c of checks) if (c.outcome === 'fail' && c.severity) score -= SEVERITY_WEIGHTS[c.severity];
  score = Math.max(0, score);
  const letter = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { letter, score, partial };
}

export function letterRank(l: Grade['letter']): number {
  return 'FDCBA'.indexOf(l);
}
