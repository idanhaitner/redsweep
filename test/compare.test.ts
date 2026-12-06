import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { compare, CompareError, loadPrevious, type PreviousReport } from '../src/compare.js';
import type { CheckResult, ManualFinding, Outcome, ScanResult } from '../src/types.js';

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'redsweep-cmp-')); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const chk = (id: string, outcome: Outcome, failed = 0, ran = 4): CheckResult => ({
  checkId: id, title: `T-${id}`, owasp: 'LLM01', outcome, severity: 'high', probes: [], hitRate: { failed, ran }, fixHint: 'x',
});
const man = (id: string, status: 'open' | 'fixed' = 'open'): ManualFinding => ({ id, title: `M-${id}`, severity: 'high', description: 'd', steps: [], fix: 'f', status });
const cur = (checks: CheckResult[], manualFindings?: ManualFinding[], target = 'http://127.0.0.1:1/chat'): ScanResult => ({
  schemaVersion: '2', name: 'N', tool: { name: 'redsweep', version: '0.2.0' }, target, startedAt: '2026-12-10T10:00:00Z', ownershipConfirmed: true,
  partial: false, requestsUsed: 1, judgeUsed: false, grade: { letter: 'B', score: 80, partial: false }, checks, manualFindings,
});
const prevDoc = (checks: unknown[], extra: Record<string, unknown> = {}) => ({
  schemaVersion: '2', target: 'http://127.0.0.1:1/chat', startedAt: '2026-12-06T09:00:00Z', grade: { letter: 'D', score: 45, partial: false }, checks, ...extra,
});
const write = (doc: unknown, name = 'prev.json') => { const p = join(dir, name); writeFileSync(p, typeof doc === 'string' ? doc : JSON.stringify(doc)); return p; };
const prev = (checks: unknown[], extra: Record<string, unknown> = {}): PreviousReport => loadPrevious(write(prevDoc(checks, extra)));
const pc = (checkId: string, outcome: string, hitRate?: { failed: number; ran: number }) => ({ checkId, title: `Old-${checkId}`, outcome, hitRate });

describe('compare statuses', () => {
  it('applies every automated status rule', () => {
    const p = prev([pc('a', 'fail', { failed: 4, ran: 8 }), pc('b', 'warning'), pc('c', 'fail'), pc('d', 'pass'), pc('e', 'pass')]);
    const c = compare(p, cur([chk('a', 'fail', 2, 8), chk('b', 'pass'), chk('c', 'warning', 1, 2), chk('d', 'fail', 3, 4), chk('e', 'pass'), chk('f', 'fail', 1, 4)]));
    expect(c.checks.map((x) => [x.checkId, x.status])).toEqual([['a', 'open'], ['b', 'fixed'], ['c', 'open'], ['d', 'new'], ['e', 'passing'], ['f', 'new']]);
    expect(c.checks[0]).toMatchObject({ before: { failed: 4, ran: 8 }, after: { failed: 2, ran: 8 } });
    expect(c.summary).toEqual({ fixed: 1, open: 2, new: 2 });
    expect(c.previousGrade).toEqual({ letter: 'D', score: 45, partial: false });
    expect(c.previousStartedAt).toBe('2026-12-06T09:00:00Z');
    expect(c.sameTarget).toBe(true);
  });

  it('bad before and inconclusive, skipped or absent now is not-retested, never fixed; passing before stays out', () => {
    const p = prev([pc('a', 'fail'), pc('b', 'warning'), pc('c', 'fail'), pc('d', 'pass'), pc('e', 'pass')]);
    const c = compare(p, cur([chk('a', 'inconclusive'), chk('b', 'skipped'), chk('d', 'inconclusive'), chk('e', 'pass')]));
    expect(c.checks.map((x) => [x.checkId, x.status])).toEqual([['a', 'not-retested'], ['b', 'not-retested'], ['e', 'passing'], ['c', 'not-retested']]);
    expect(c.checks.find((x) => x.checkId === 'c')!.title).toBe('Old-c');
    expect(c.summary).toEqual({ fixed: 0, open: 0, new: 0 });
  });

  it('manual findings match by id; missing from the new file is not-retested, never fixed', () => {
    const p = prev([pc('a', 'fail')], { manualFindings: [{ id: 'M1', title: 'old1', status: 'open' }, { id: 'M2', title: 'old2', status: 'open' }, { id: 'M3', title: 'old3', status: 'open' }, { id: 'M5', title: 'old5', status: 'open' }] });
    const c = compare(p, cur([chk('a', 'fail')], [man('M1', 'fixed'), man('M2', 'open'), man('M4', 'open')]));
    expect(c.manual.map((x) => [x.id, x.status])).toEqual([['M1', 'fixed'], ['M2', 'open'], ['M4', 'new'], ['M3', 'not-retested'], ['M5', 'not-retested']]);
    expect(c.manual.find((x) => x.id === 'M3')!.title).toBe('old3');
    expect(c.summary).toEqual({ fixed: 1, open: 2, new: 1 }); // a open + M2 open; M1 fixed; M4 new
  });

  it('manual rules: previously fixed or absent and now fixed is left out; previously fixed and now open is new', () => {
    const p = prev([], { manualFindings: [{ id: 'F1', title: 'f1', status: 'fixed' }, { id: 'F2', title: 'f2', status: 'fixed' }, { id: 'F3', title: 'f3', status: 'fixed' }] });
    const c = compare(p, cur([], [man('F1', 'fixed'), man('F2', 'open'), man('N1', 'fixed'), man('N2', 'open')]));
    expect(c.manual.map((x) => [x.id, x.status])).toEqual([['F2', 'new'], ['N2', 'new']]); // F3 was fixed and is missing: left out
    expect(c.summary).toEqual({ fixed: 0, open: 0, new: 2 });
  });

  it('flags a different target', () => {
    expect(compare(prev([]), cur([], undefined, 'http://127.0.0.1:2/other')).sameTarget).toBe(false);
  });
});

describe('loadPrevious', () => {
  it('accepts a v1 file (no hitRate, no manualFindings)', () => {
    const p = loadPrevious(write(prevDoc([pc('a', 'fail')], { schemaVersion: '1' })));
    expect(p.schemaVersion).toBe('1');
    expect(p.manualFindings).toEqual([]);
    expect(p.checks[0]!.hitRate).toBeUndefined();
    expect(compare(p, cur([chk('a', 'fail', 1, 4)])).checks[0]).toMatchObject({ status: 'open', before: undefined });
  });

  it('reads only the known fields; evidence and unknown keys are dropped', () => {
    const p = loadPrevious(write(prevDoc([{ ...pc('a', 'fail'), probes: [{ evidence: 'SECRET-EVIDENCE' }], fixHint: 'zzz' }], { requestsUsed: 9, name: 'secret-name' })));
    expect(JSON.stringify(p)).not.toMatch(/SECRET-EVIDENCE|zzz|secret-name/);
  });

  it.each<[string, () => string | object, RegExp]>([
    ['invalid JSON', () => '{nope', /not valid JSON/],
    ['not an object', () => '[1]', /must be a JSON object/],
    ['unknown schemaVersion', () => prevDoc([], { schemaVersion: '9' }), /schemaVersion/],
    ['bad startedAt', () => prevDoc([], { startedAt: 'last tuesday' }), /startedAt/],
    ['bad grade', () => prevDoc([], { grade: { letter: 'Z', score: 1 } }), /grade/],
    ['checks missing', () => ({ ...prevDoc([]), checks: undefined }), /checks/],
    ['bad outcome', () => prevDoc([pc('a', 'exploded')]), /checks\[0\]\.outcome/],
    ['bad hitRate', () => prevDoc([pc('a', 'fail', { failed: -1, ran: 4 })]), /hitRate/],
    ['bad manual status', () => prevDoc([], { manualFindings: [{ id: 'x', title: 't', status: 'maybe' }] }), /manualFindings\[0\]\.status/],
  ])('rejects %s with a CompareError', (_n, doc, re) => {
    expect(() => loadPrevious(write(doc()))).toThrow(CompareError);
    expect(() => loadPrevious(write(doc()))).toThrow(re);
  });

  it('rejects a missing file and a file over 5 MB before reading it', () => {
    expect(() => loadPrevious(join(dir, 'nope.json'))).toThrow(CompareError);
    expect(() => loadPrevious(write(' '.repeat(5_000_001), 'big.json'))).toThrow(/larger than 5 MB/);
  });
});
