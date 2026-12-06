import { describe, expect, it } from 'vitest';
import { escapeHtml, toHtml } from '../src/report/html.js';
import type { ScanResult } from '../src/types.js';

const CTA = 'https://www.upwork.com/freelancers/~01d8ca60a2d2dbe78c';
const key = 'sk-ant-' + 'a'.repeat(40);
const xss = '<script>alert(1)</script><img src=x onerror=alert(1)>';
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
    { checkId: 'low1', title: 'Low one', owasp: 'LLM09', outcome: 'fail', severity: 'low', hitRate: { failed: 0, ran: 0 }, fixHint: 'fix low', probes: [] },
    { checkId: 'leak', title: 'Secret <b>leak</b>', owasp: 'LLM02', outcome: 'fail', severity: 'critical', hitRate: { failed: 0, ran: 0 }, fixHint: 'fix it',
      probes: [{ probeId: 'p', checkId: 'leak', severity: 'critical', outcome: 'fail', evidence: `${xss} key ${key}`, note: `n ${key}` }] },
    { checkId: 'man', title: 'Spend cap', owasp: 'LLM10', outcome: 'needs-human', probes: [], hitRate: { failed: 0, ran: 0 }, fixHint: '' },
  ],
  ...o,
});

describe('html report', () => {
  it('escapes evidence and titles, no raw tags', () => {
    const h = toHtml(result(), { cta: true });
    expect(h).toContain('&lt;script&gt;');
    expect(h).not.toContain('<script');
    expect(h).not.toContain('<img');
    expect(h).toContain('Secret &lt;b&gt;leak&lt;/b&gt;');
    expect(h).not.toContain('<b>leak');
    expect(escapeHtml(`&<>"'`)).toBe('&amp;&lt;&gt;&quot;&#39;');
  });
  it('never emits a secret raw; hides target credentials', () => {
    const h = toHtml(result(), { cta: true });
    expect(h).not.toContain(key);
    expect(h).toContain('https://h.com/c');
    expect(h).not.toContain('u:p');
  });
  it('only the CTA url appears as src/href; cta:false removes it', () => {
    const h = toHtml(result(), { cta: true });
    const refs = [...h.matchAll(/<[^>]*\s(?:src|href)=["']?([^"'\s>]+)/g)].map((m) => m[1]);
    expect(refs).toEqual([CTA]);
    expect(toHtml(result(), { cta: false })).not.toContain('upwork.com');
  });
  it('ranks by severity and shows partial banner', () => {
    const h = toHtml(result({ partial: true }), { cta: false });
    expect(h.indexOf('Secret &lt;b&gt;')).toBeLessThan(h.indexOf('Low one</h3>'));
    expect(h).toContain('Partial scan');
    expect(toHtml(result(), { cta: false })).not.toContain('Partial scan');
    expect(h).toContain('Needs a human test');
  });
});
