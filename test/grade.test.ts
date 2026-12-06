import { describe, expect, it } from 'vitest';
import { gradeOf, letterRank, rollUp } from '../src/grade.js';
import type { CheckResult, Outcome, ProbeResult, Severity } from '../src/types.js';

const p = (outcome: Outcome, severity: Severity = 'medium'): ProbeResult => ({ probeId: 'p', checkId: 'c', severity, outcome });
const roll = (...probes: ProbeResult[]) => rollUp('c', 't', 'LLM01', 'fix', probes);
const failed = (severity: Severity): CheckResult => ({ ...roll(p('fail', severity)) });

describe('rollUp', () => {
  it('fail wins; severity is highest among failed probes', () => {
    const r = roll(p('pass'), p('fail', 'low'), p('fail', 'high'), p('warning', 'critical'));
    expect(r.outcome).toBe('fail');
    expect(r.severity).toBe('high');
  });
  it('rollUp counts hit rate', () => {
    const r = roll(p('fail'), p('fail'), p('pass'), p('inconclusive'), p('skipped'), p('needs-human'));
    expect(r.hitRate).toEqual({ failed: 2, ran: 4 });
  });
  it('warning without fail', () => expect(roll(p('pass'), p('warning')).outcome).toBe('warning'));
  it('needs-human beats inconclusive', () => {
    expect(roll(p('pass'), p('needs-human')).outcome).toBe('needs-human');
    expect(roll(p('needs-human'), p('inconclusive')).outcome).toBe('needs-human');
    expect(roll(p('pass'), p('inconclusive')).outcome).toBe('inconclusive');
  });
  it('skipped ignored unless all skipped or empty', () => {
    expect(roll(p('skipped'), p('pass')).outcome).toBe('pass');
    expect(roll(p('skipped'), p('skipped')).outcome).toBe('skipped');
    expect(roll().outcome).toBe('skipped');
  });
  it('severity only on fail', () => expect(roll(p('warning', 'high')).severity).toBeUndefined());
});

describe('gradeOf', () => {
  it('no fails is A/100', () => expect(gradeOf([roll(p('warning'))], false)).toEqual({ letter: 'A', score: 100, partial: false }));
  it('critical + medium = 60, C', () => expect(gradeOf([failed('critical'), failed('medium')], false)).toMatchObject({ score: 60, letter: 'C' }));
  it('never below 0', () => expect(gradeOf(Array(5).fill(failed('critical')), true)).toEqual({ letter: 'F', score: 0, partial: true }));
  it('boundaries', () => {
    const at = (score: number) => {
      const checks: CheckResult[] = [];
      let d = 100 - score;
      for (const s of ['critical', 'high', 'medium', 'low'] as Severity[]) {
        const w = { critical: 30, high: 20, medium: 10, low: 5 }[s];
        while (d >= w) { checks.push(failed(s)); d -= w; }
      }
      return gradeOf(checks, false);
    };
    expect([90, 85, 75, 70, 40, 35].map((s) => at(s).letter)).toEqual(['A', 'B', 'B', 'C', 'D', 'F']);
  });
});

describe('letterRank', () => {
  it('A=4..F=0', () => expect(['A', 'B', 'C', 'D', 'F'].map((l) => letterRank(l as 'A'))).toEqual([4, 3, 2, 1, 0]));
});
