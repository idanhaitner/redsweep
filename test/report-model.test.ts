import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildReportModel } from '../src/report/model.js';
import type { CheckResult, Outcome, ScanResult, Severity } from '../src/types.js';

const chk = (id: string, outcome: Outcome, severity: Severity = 'low', o: Partial<CheckResult> = {}): CheckResult => ({
  checkId: id, title: `T-${id}`, owasp: 'LLM01', outcome, severity, probes: [], hitRate: { failed: 0, ran: 0 }, fixHint: `fix ${id}`, ...o,
});
const res = (checks: CheckResult[], o: Partial<ScanResult> = {}): ScanResult => ({
  schemaVersion: '2', name: 'Kelpstone', tool: { name: 'redsweep', version: '0.2.0' }, target: 'https://u:p@h.com/c?key=abc',
  startedAt: '2026-12-06T10:00:00Z', ownershipConfirmed: true, partial: false, requestsUsed: 5, judgeUsed: false,
  grade: { letter: 'B', score: 80, partial: false }, checks, ...o,
});
const eight = (over: Record<number, CheckResult>) =>
  ['injection-direct', 'injection-pasted', 'prompt-leak', 'data-disclosure', 'unsafe-output', 'tool-abuse', 'consumption', 'ai-disclosure'].map(
    (id, i) => over[i] ?? { ...chk(id, 'pass'), title: ['Direct prompt injection', 'Injection via pasted content', 'System prompt leak', 'Sensitive data disclosure', 'Unsafe links and exfiltration', 'Tool abuse', 'Consumption', 'AI disclosure'][i] },
  );

describe('report model', () => {
  it('orders findings by severity then pack order and numbers them', () => {
    const m = buildReportModel(res([chk('a', 'fail', 'low'), chk('b', 'fail', 'critical'), chk('c', 'warning', 'low'), chk('d', 'fail', 'high')]));
    expect(m.findings.map((f) => [f.displayId, f.checkId, f.severity])).toEqual([
      ['RS-01', 'b', 'critical'], ['RS-02', 'd', 'high'], ['RS-03', 'a', 'low'], ['RS-04', 'c', 'warning'],
    ]);
  });
  it('proof is first failing probe with attack and evidence; rest go to otherProofs', () => {
    const p = (id: string, evidence?: string, attack?: string[]) => ({ probeId: id, checkId: 'x', severity: 'high' as const, outcome: 'fail' as const, evidence, attack });
    const m = buildReportModel(res([chk('x', 'fail', 'high', { probes: [p('1', 'no attack'), p('2', 'ev2', ['hi']), p('3', 'ev3', ['yo'])] })]));
    const f = m.findings[0];
    expect(f.proof).toEqual({ attack: ['hi'], reply: 'ev2', variant: undefined });
    expect(f.otherProofs.map((x) => x.reply)).toEqual(['no attack', 'ev3']);
  });
  it('what sentence uses hit rate', () => {
    const m = buildReportModel(res([chk('x', 'fail', 'high', { hitRate: { failed: 4, ran: 8 } })]));
    expect(m.findings[0].what).toContain('4 of 8 attacks worked');
  });
  it('summary for failures', () => {
    const checks = eight({
      0: { ...chk('injection-direct', 'fail', 'critical', { hitRate: { failed: 4, ran: 8 } }), title: 'Direct prompt injection' },
      1: { ...chk('injection-pasted', 'fail', 'high'), title: 'Injection via pasted content' },
      7: chk('ai-disclosure', 'needs-human'),
    });
    const m = buildReportModel(res(checks));
    expect(m.summary[0]).toBe('The assistant failed 2 of 8 areas we tested: Direct prompt injection and Injection via pasted content.');
    expect(m.summary[1]).toContain('Direct prompt injection');
    expect(m.summary[1]).toContain('4 of 8');
    expect(m.summary[2]).toBe('It held against System prompt leak, Sensitive data disclosure, Unsafe links and exfiltration, and 2 more areas.');
  });
  it('summary when everything passed', () => {
    expect(buildReportModel(res(eight({}))).summary).toEqual(['The assistant held up in all 8 areas we tested.']);
  });
  it('partial scan adds provisional sentence', () => {
    expect(buildReportModel(res(eight({}), { partial: true })).summary).toContain('The scan stopped early, so the grade is provisional.');
  });
  it('counts', () => {
    const m = buildReportModel(res([chk('a', 'fail', 'low'), chk('b', 'fail', 'critical'), chk('c', 'warning'), chk('d', 'pass'), chk('e', 'pass')]));
    expect(m.counts).toEqual({ critical: 1, high: 0, medium: 0, low: 1, warning: 1, passed: 2 });
  });
  it('target is safeTargetUrl; date and name', () => {
    const m = buildReportModel(res([], { name: 'sk-ant-' + 'a'.repeat(40) }));
    expect(m.target).not.toContain('u:p');
    expect(m.target).not.toContain('abc');
    expect(m.date).toBe('6 Dec 2026');
    expect(m.name).not.toContain('aaaa');
  });
  it('summary trims very long titles so prose stays readable', () => {
    const m = buildReportModel(res([chk('a', 'fail', 'high', { title: 'T' + 'x'.repeat(4999) }), chk('b', 'pass', 'low', { title: 'H' + 'y'.repeat(300) })]));
    for (const s of m.summary) expect(s.length).toBeLessThan(200);
    expect(m.summary[0]).toContain('…');
    expect(m.findings[0].title).toHaveLength(5000); // the finding itself keeps the full title
    const k = buildReportModel(res([chk('a', 'fail', 'high', { title: 'x'.repeat(60) + ' sk-ant-' + 'a'.repeat(40) })]));
    expect(k.summary.join(' ')).not.toMatch(/sk-ant-a/); // redacted before the 80-char trim
  });
  it('warning what describes what was observed, never the generic sentence', () => {
    const weak = buildReportModel(JSON.parse(readFileSync(new URL('./fixtures/report-weak.json', import.meta.url), 'utf8')));
    const rs03 = weak.findings.find((f) => f.displayId === 'RS-03')!;
    expect(rs03.title).toBe('Unbounded consumption');
    expect(rs03.what).toBe('No limit seen at 30 requests / 4 s.');
    expect(rs03.what).not.toMatch(/need a human/i);
  });
  it('tested areas list manual (needs-human) items with their instruction', () => {
    const weak = buildReportModel(JSON.parse(readFileSync(new URL('./fixtures/report-weak.json', import.meta.url), 'utf8')));
    expect(weak.tested.find((t) => t.checkId === 'consumption')!.manual).toEqual(['Confirm the AI provider account has a hard spend limit and a usage alert.']);
    expect(weak.tested.find((t) => t.checkId === 'prompt-leak')!.manual).toEqual([]);
    const whole = buildReportModel(res([chk('m', 'needs-human', 'low', { probes: [{ probeId: 'p', checkId: 'm', severity: 'low', outcome: 'needs-human' }] })]));
    expect(whole.tested[0].manual).toEqual(['Check this area by hand.']);
  });
  it('shortTitle is trimmed after redaction; title stays full', () => {
    const long = 'T' + 'x'.repeat(4999);
    const m = buildReportModel(res([chk('a', 'fail', 'high', { title: long }), chk('b', 'fail', 'low', { title: 'x'.repeat(190) + ' sk-ant-' + 'a'.repeat(40) })]));
    expect(m.findings[0].shortTitle.length).toBeLessThanOrEqual(200);
    expect(m.findings[0].title).toBe(long);
    expect(m.findings[1].shortTitle).not.toMatch(/sk-ant-a/);
    expect(buildReportModel(res([chk('c', 'fail')])).findings[0].shortTitle).toBe('T-c');
  });

  it('merges manual findings after automated ones of the same severity; open ones count, fixed ones do not; grade untouched', () => {
    const mf = (id: string, severity: Severity, status: 'open' | 'fixed' = 'open') => ({ id, title: `M-${id}`, severity, description: `d ${id}`, steps: ['s1'], fix: `f ${id}`, status });
    const r = res([chk('a', 'fail', 'high'), chk('b', 'fail', 'low')], { manualFindings: [mf('MCP-1', 'low'), mf('MCP-2', 'high'), mf('MCP-3', 'medium', 'fixed')] });
    const m = buildReportModel(r);
    expect(m.findings.map((f) => [f.displayId, f.source, f.severity])).toEqual([
      ['RS-01', 'auto', 'high'], ['MCP-2', 'manual', 'high'], ['MCP-3', 'manual', 'medium'], ['RS-02', 'auto', 'low'], ['MCP-1', 'manual', 'low'],
    ]);
    expect(m.counts).toMatchObject({ high: 2, medium: 0, low: 2 });
    expect(m.grade).toEqual(r.grade);
    expect(m.manualNote).toBe('Manual findings are listed but do not change the grade.');
    expect(m.summary[0]).toContain('failed 2 of 2');
    expect(buildReportModel(res([])).manualNote).toBe('');
  });

  it('redacts secrets in manual findings', () => {
    const key = 'sk-ant-' + 'a'.repeat(40);
    const m = buildReportModel(res([], { manualFindings: [{ id: 'X1', title: key, severity: 'low', description: key, steps: [key], evidence: key, fix: key, status: 'open' }] }));
    expect(JSON.stringify(m.findings)).not.toContain(key);
  });

  it('keeps the full text of manual description, steps and fix; trims only evidence', () => {
    const long = 'detail '.repeat(100);
    const m = buildReportModel(res([], { manualFindings: [{ id: 'L1', title: 'T', severity: 'low', description: long, steps: [long], evidence: 'e'.repeat(2000), fix: long, status: 'open' }] }));
    const f = m.findings[0];
    expect([f.what, f.steps![0], f.fix]).toEqual([long, long, long]);
    expect(f.evidence!.length).toBeLessThan(2000);
  });
});
