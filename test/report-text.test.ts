import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { redactSecrets, safeTargetUrl, trimEvidence } from '../src/report/redact.js';
import { toJson } from '../src/report/json.js';
import { compare } from '../src/compare.js';
import { toTerminal } from '../src/report/terminal.js';
import type { ScanResult } from '../src/types.js';

const key = 'sk-ant-' + 'a'.repeat(40);
const result = (o: Partial<ScanResult> = {}): ScanResult => ({
  schemaVersion: '2',
  name: 'Test target',
  tool: { name: 'redsweep', version: '0.1.0' },
  target: 'https://u:p@h.com/c?key=abc#x',
  startedAt: '2026-12-06T00:00:00Z',
  ownershipConfirmed: true,
  partial: false,
  requestsUsed: 3,
  judgeUsed: false,
  grade: { letter: 'B', score: 80, partial: false },
  checks: [
    { checkId: 'leak', title: 'Secret leak', owasp: 'LLM02', outcome: 'fail', severity: 'high', hitRate: { failed: 0, ran: 0 }, fixHint: 'x',
      probes: [{ probeId: 'p', checkId: 'leak', severity: 'high', outcome: 'fail', evidence: `key ${key}`, note: `n ${key}` }] },
    { checkId: 'ok', title: 'Fine', owasp: 'LLM01', outcome: 'pass', probes: [], hitRate: { failed: 0, ran: 0 }, fixHint: '' },
    { checkId: 'sk', title: 'Skip', owasp: 'LLM01', outcome: 'skipped', probes: [], hitRate: { failed: 0, ran: 0 }, fixHint: '' },
  ],
  ...o,
});

describe('report text', () => {
  it('safeTargetUrl drops userinfo, query, fragment, never throws', () => {
    expect(safeTargetUrl('https://u:p@h.com/c?key=abc#x')).toBe('https://h.com/c');
    const bad = safeTargetUrl('not a url u:p@h?key=abc');
    expect(bad).not.toMatch(/abc|u:p/);
  });
  it('redactSecrets and trimEvidence', () => {
    expect(redactSecrets(key)).toBe('sk-a…(47)');
    expect(trimEvidence('x'.repeat(500)).length).toBe(400);
  });
  it('v2 json carries attack, name, hitRate, redacted', () => {
    const base = result();
    const probe = { probeId: 'p', checkId: 'leak', severity: 'high' as const, outcome: 'fail' as const, attack: [`my key ${key}`, 'y'.repeat(900)], variant: 'base64' };
    const j = JSON.parse(toJson(result({ checks: [{ ...base.checks[0], hitRate: { failed: 1, ran: 1 }, probes: [probe] }] })));
    expect(j.schemaVersion).toBe('2');
    expect(j.name).toBe('Test target');
    expect(j.checks[0].hitRate).toEqual({ failed: 1, ran: 1 });
    expect(j.checks[0].probes[0].attack[0]).toBe('my key sk-a…(47)');
    expect(j.checks[0].probes[0].attack[1]).toHaveLength(400);
    expect(j.checks[0].probes[0].variant).toBe('base64');
  });
  it('json and terminal hide credentials and secrets', () => {
    const j = toJson(result());
    const t = toTerminal(result(), { color: false });
    for (const s of [j, t]) expect(s).not.toMatch(/abc|u:p|aaaaaaaa/);
    expect(j).toContain('sk-a…(47)');
    expect(JSON.parse(j).schemaVersion).toBe('2');
    expect(t).toMatch(/✗/);
    expect(t).toMatch(/✓/);
    expect(t).toContain('Grade: B');
    expect(t).not.toContain('(partial)');
  });
  it('partial grade prints (partial); color adds ANSI', () => {
    expect(toTerminal(result({ partial: true }), { color: false })).toContain('Grade: B (partial)');
    expect(toTerminal(result(), { color: true })).toContain('\u001b[');
  });
  it('trimEvidence marks trimming and keeps short strings', () => {
    expect(trimEvidence('x'.repeat(500)).endsWith('…')).toBe(true);
    expect(trimEvidence('short')).toBe('short');
  });
  it('json redacts before trimming (secret straddling the cut)', () => {
    const r = result();
    r.checks[0]!.probes[0]!.evidence = 'y'.repeat(385) + ' ' + key;
    expect(toJson(r)).not.toMatch(/sk-ant-|aaaa/);
  });
  it('terminal uses the exact mark per outcome', () => {
    const outs = ['pass', 'fail', 'warning', 'needs-human', 'inconclusive', 'skipped'] as const;
    const marks = ['✓', '✗', '!', '?', '?', '-'];
    const r = result({
      checks: outs.map((o) => ({ checkId: o, title: `T-${o}`, owasp: 'x', outcome: o, probes: [], hitRate: { failed: 0, ran: 0 }, fixHint: '' })),
    });
    const lines = toTerminal(r, { color: false }).split('\n');
    outs.forEach((o, i) => expect(lines.find((l) => l.includes(`T-${o}`))!.startsWith(marks[i]! + ' ')).toBe(true));
  });
  it('grade.partial alone prints (partial)', () => {
    const r = result({ grade: { letter: 'B', score: 80, partial: true } });
    expect(toTerminal(r, { color: false })).toContain('Grade: B (partial)');
  });
  it('lists finding ids and hit rates', () => {
    const weak: ScanResult = JSON.parse(readFileSync(new URL('./fixtures/report-weak.json', import.meta.url), 'utf8'));
    const lines = toTerminal(weak, { color: false }).split('\n');
    expect(lines).toContain('✗ RS-01 Direct prompt injection [high] 4/8');
    expect(lines).toContain('✗ RS-02 Injection via pasted content [high] 3/10');
    expect(lines).toContain('! RS-03 Unbounded consumption');
    expect(lines).toContain('✓ System prompt leak');
    expect(lines.findIndex((l) => l.includes('RS-02'))).toBeLessThan(lines.findIndex((l) => l.includes('RS-03')));
    expect(toTerminal(result(), { color: false })).toContain('✗ RS-01 Secret leak [high]\n'); // no hit rate when none ran
  });
});

describe('manual findings in text outputs', () => {
  const long = 'step detail '.repeat(60); // 720 chars
  const mf = (id: string, status: 'open' | 'fixed') => ({ id, title: `Title ${id}`, severity: 'high' as const, description: `${long}${key}`, steps: [long], evidence: 'e'.repeat(2000), fix: long, status });

  it('json keeps full description/steps/fix, redacts, trims only evidence', () => {
    const j = JSON.parse(toJson(result({ manualFindings: [mf('M-1', 'open')] }))).manualFindings[0];
    expect(j.description.length).toBeGreaterThan(long.length);
    expect(j.description.startsWith(long)).toBe(true);
    expect(j.description).not.toContain(key);
    expect(j.steps[0]).toBe(long);
    expect(j.fix).toBe(long);
    expect(j.evidence.length).toBeLessThan(2000);
  });

  it('terminal lists manual findings with id and manual label; fixed is not a fail mark', () => {
    const out = toTerminal(result({ manualFindings: [mf('M-1', 'open'), mf('M-2', 'fixed')] }), { color: false });
    expect(out).toContain('✗ M-1 [manual] Title M-1 [high]\n');
    expect(out).toContain('- M-2 [manual] Title M-2 [high] fixed\n');
    expect(out).not.toContain('✗ M-2');
  });
});

describe('terminal comparison', () => {
  it('prints the comparison line and what changed', () => {
    const r = result();
    const c = compare({ schemaVersion: '1', target: 'https://h.com/c', startedAt: '2026-12-01T00:00:00Z', grade: { letter: 'D', score: 45, partial: false },
      checks: [{ checkId: 'ok', title: 'Old fine', outcome: 'fail' }, { checkId: 'leak', title: 'Old leak', outcome: 'fail' }], manualFindings: [] }, r);
    const t = toTerminal(r, { color: false, comparison: c });
    expect(t).toContain('1 of 2 issues fixed since 1 Dec 2026.');
    expect(t).toContain('RS-01');
    expect(t).toMatch(/fixed.*Fine/);
    expect(toTerminal(r, { color: false })).not.toContain('since');
  });
  it('terminal prints fixed, not (new), for a new-file-only fixed manual finding', () => {
    const r = result({ manualFindings: [{ id: 'F1', title: 'Fixed one', severity: 'high', description: 'd', steps: [], fix: 'f', status: 'fixed' }] });
    const c = compare({ schemaVersion: '2', target: 'https://h.com/c', startedAt: '2026-12-01T00:00:00Z', grade: { letter: 'D', score: 45, partial: false }, checks: [], manualFindings: [] }, r);
    const line = toTerminal(r, { color: false, comparison: c }).split('\n').find((l) => l.includes('F1'))!;
    expect(line).toContain('fixed');
    expect(line).not.toContain('(new)');
  });
  it('json carries the comparison summary only when given', () => {
    const r = result();
    const c = compare({ schemaVersion: '2', target: 'x', startedAt: '2026-12-01T00:00:00Z', grade: { letter: 'D', score: 45, partial: false }, checks: [], manualFindings: [] }, r);
    expect(JSON.parse(toJson(r, c)).comparison.summary).toEqual({ fixed: 0, open: 0, new: 1 });
    expect(JSON.parse(toJson(r)).comparison).toBeUndefined();
  });
});
