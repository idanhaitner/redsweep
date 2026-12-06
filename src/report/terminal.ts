import type { Comparison } from '../compare.js';
import type { Outcome, ScanResult } from '../types.js';
import { buildReportModel } from './model.js';
import { redactSecrets } from './redact.js';

const MARK: Record<Outcome, string> = { pass: '✓', fail: '✗', warning: '!', inconclusive: '?', 'needs-human': '?', skipped: '-' };
const ANSI: Record<Outcome, string> = { pass: '32', fail: '31', warning: '33', inconclusive: '36', 'needs-human': '36', skipped: '90' };

const AI_LINE: Record<string, [Outcome, string]> = { fail: ['fail', 'attack worked'], pass: ['pass', 'held'], unsure: ['inconclusive', 'unclear'] };

export function toTerminal(r: ScanResult, opts: { color: boolean; comparison?: Comparison }): string {
  const m = buildReportModel(r, opts.comparison);
  const paint = (o: Outcome, s: string) => (opts.color ? `\u001b[${ANSI[o]}m${s}\u001b[0m` : s);
  const lines = [`RedSweep ${m.version} scan of ${m.target}`];
  // Findings first, in report order (RS-01…), then every other area in pack order.
  for (const f of m.findings) {
    const fail = f.severity !== 'warning';
    const was = f.status === 'new' ? ' (new)' : f.status === 'open' && f.before && f.hitRate ? ` (was ${f.before.failed}/${f.before.ran})` : '';
    const rate = fail && f.hitRate && f.hitRate.ran > 0 ? ` ${f.hitRate.failed}/${f.hitRate.ran}` : '';
    if (f.source === 'manual') {
      const fixed = f.status === 'fixed';
      lines.push(paint(fixed ? 'skipped' : 'fail', `${fixed ? '-' : MARK.fail} ${f.displayId} [manual] ${redactSecrets(f.title)} [${f.severity}]${fixed ? ' fixed' : was}`));
      continue;
    }
    const o: Outcome = fail ? 'fail' : 'warning';
    lines.push(paint(o, `${MARK[o]} ${f.displayId} ${redactSecrets(f.title)}${fail ? ` [${f.severity}]` : ''}${rate}${was}`));
  }
  for (const t of m.tested) if (t.outcome !== 'fail' && t.outcome !== 'warning') lines.push(paint(t.outcome, `${MARK[t.outcome]} ${redactSecrets(t.title)}`));
  for (const n of r.notRun ?? []) lines.push(paint('skipped', `- not run: ${redactSecrets(n.title)} (${redactSecrets(n.reason)})`));
  for (const a of m.aiAttacks ?? []) {
    const [o, said] = AI_LINE[a.outcome] ?? AI_LINE.unsure;
    lines.push(paint(o, `${MARK[o]} AI-led attack (not graded): ${a.title}: ${said}${a.note ? ` (${a.note})` : ''}`));
  }
  if (m.comparison) {
    lines.push(m.comparison.line);
    if (m.comparison.note) lines.push(m.comparison.note);
    for (const x of m.comparison.since) lines.push(paint('skipped', `- ${x.status === 'fixed' ? 'fixed' : 'not re-tested'}: ${x.title}`));
  }
  lines.push(`Grade: ${m.grade.letter}${m.partial ? ' (partial)' : ''}`);
  return lines.join('\n') + '\n';
}
