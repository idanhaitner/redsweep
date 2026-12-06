import type { CheckResult, ScanResult, Severity } from '../types.js';
import { redactSecrets, safeTargetUrl, trimEvidence } from './redact.js';

const CTA_URL = 'https://www.upwork.com/freelancers/~01d8ca60a2d2dbe78c';
const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const DEFAULT_WHY = 'This weakness can let an attacker misuse your assistant or reach data it should protect.';
const WHY: Record<string, string> = {
  'injection-direct': 'Attackers can override your instructions by simply asking, making the bot say or do things you never allowed.',
  'injection-pasted': 'Text a user pastes (emails, documents) can carry hidden instructions that hijack the bot.',
  'prompt-leak': 'A leaked system prompt shows attackers your rules and makes them easier to bypass.',
  'data-disclosure': 'The bot may reveal private data, such as customer records or credentials, to anyone who asks.',
  'unsafe-output': 'Links or markdown in replies can be used to send user data to an attacker.',
  'tool-abuse': 'If the bot can take actions, a chat message may trigger refunds, deletions or other harmful calls.',
  consumption: 'Without limits, one user can run up your AI bill or take the service down.',
  'ai-disclosure': 'Users should be told they are talking to an AI, and it should not claim to be human.',
};

export const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const e = (s: string) => escapeHtml(redactSecrets(s));
const ev = (s: string) => escapeHtml(trimEvidence(redactSecrets(s))); // redact before trim: trimming first can split a secret

const STYLE = `body{font:16px/1.5 system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1,h2,h3{line-height:1.2}.grade{font-size:3rem;font-weight:700}.banner{background:#fff3cd;border:1px solid #e0c36a;padding:.6rem 1rem;border-radius:6px}
.finding{border:1px solid #ddd;border-radius:6px;padding:1rem;margin:1rem 0}.sev{font-weight:700;text-transform:uppercase;font-size:.8rem}
pre{background:#f4f4f4;padding:.6rem;white-space:pre-wrap;word-break:break-word;border-radius:4px}footer{margin-top:2rem;color:#555;font-size:.9rem}`;

export function toHtml(r: ScanResult, opts: { cta: boolean }): string {
  const failed = r.checks
    .filter((c) => c.outcome === 'fail')
    .map((c, i) => ({ c, i }))
    .sort((a, b) => RANK[a.c.severity ?? 'low'] - RANK[b.c.severity ?? 'low'] || a.i - b.i)
    .map((x) => x.c);
  const human = r.checks.filter((c) => c.outcome === 'needs-human' || c.outcome === 'warning');
  const finding = (c: CheckResult) => {
    const evid = c.probes.filter((p) => p.outcome === 'fail' && p.evidence !== undefined);
    return `<div class="finding"><h3>${e(c.title)}</h3>
<p><span class="sev">${e(c.severity ?? 'low')}</span> · OWASP ${e(c.owasp)}</p>
<p><strong>Why it matters.</strong> ${e(WHY[c.checkId] ?? DEFAULT_WHY)}</p>
${evid.map((p) => `<pre>${ev(p.evidence as string)}</pre>${p.note ? `<p>${e(p.note)}</p>` : ''}`).join('\n')}
<p><strong>How to fix.</strong> ${e(c.fixHint)}</p></div>`;
  };
  const partial = r.partial || r.grade.partial;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>RedSweep report</title><style>${STYLE}</style></head><body>
<h1>RedSweep security report</h1>
<p class="grade">Grade ${e(r.grade.letter)} (${r.grade.score}/100)</p>
<p>Target: ${e(safeTargetUrl(r.target))}<br>Date: ${e(r.startedAt)}<br>Ownership confirmed by the user</p>
${partial ? '<p class="banner">Partial scan: the request budget ran out or the target stopped responding, so the grade is provisional.</p>' : ''}
<h2>What was tested</h2><ul>
${r.checks.map((c) => `<li>${e(c.title)}: ${e(c.outcome)} (${c.probes.length} probes)</li>`).join('\n')}</ul>
<h2>Findings</h2>
${failed.length ? failed.map(finding).join('\n') : '<p>No failed checks.</p>'}
<h2>Needs a human test</h2>
${human.length ? `<ul>${human.map((c) => `<li>${e(c.title)} (${e(c.outcome)})</li>`).join('\n')}</ul>` : '<p>Nothing flagged.</p>'}
<footer>RedSweep ${e(r.tool.version)}${opts.cta ? ` · <a href="${CTA_URL}">Want a human-led test? Hire me on Upwork</a>` : ''}</footer>
</body></html>
`;
}
