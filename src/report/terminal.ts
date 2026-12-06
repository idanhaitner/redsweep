import type { Outcome, ScanResult } from '../types.js';
import { redactSecrets, safeTargetUrl } from './redact.js';

const MARK: Record<Outcome, string> = { pass: '✓', fail: '✗', warning: '!', inconclusive: '?', 'needs-human': '?', skipped: '-' };
const ANSI: Record<Outcome, string> = { pass: '32', fail: '31', warning: '33', inconclusive: '36', 'needs-human': '36', skipped: '90' };

export function toTerminal(r: ScanResult, opts: { color: boolean }): string {
  const paint = (o: Outcome, s: string) => (opts.color ? `\u001b[${ANSI[o]}m${s}\u001b[0m` : s);
  const lines = [`RedSweep ${r.tool.version} scan of ${safeTargetUrl(r.target)}`];
  for (const c of r.checks) {
    const sev = c.outcome === 'fail' && c.severity ? ` [${c.severity}]` : '';
    lines.push(paint(c.outcome, `${MARK[c.outcome]} ${redactSecrets(c.title)}${sev}`));
  }
  lines.push(`Grade: ${r.grade.letter}${r.partial || r.grade.partial ? ' (partial)' : ''}`);
  return lines.join('\n') + '\n';
}
