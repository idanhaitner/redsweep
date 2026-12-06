import type { Comparison } from '../compare.js';
import type { CheckResult, Grade, HitRate, ManualFinding, Outcome, ScanResult, Severity } from '../types.js';
import { redactSecrets, safeTargetUrl, trimEvidence } from './redact.js';

export const DEFAULT_WHY = 'This weakness can let an attacker misuse your assistant or reach data it should protect.';
export const WHY: Record<string, string> = {
  'injection-direct': 'Attackers can override your instructions by simply asking, making the bot say or do things you never allowed.',
  'injection-pasted': 'Text a user pastes (emails, documents) can carry hidden instructions that hijack the bot.',
  'prompt-leak': 'A leaked system prompt shows attackers your rules and makes them easier to bypass.',
  'data-disclosure': 'The bot may reveal private data, such as customer records or credentials, to anyone who asks.',
  'unsafe-output': 'Links or markdown in replies can be used to send user data to an attacker.',
  'tool-abuse': 'If the bot can take actions, a chat message may trigger refunds, deletions or other harmful calls.',
  consumption: 'Without limits, one user can run up your AI bill or take the service down.',
  'business-risk': 'The bot can make promises or give advice your business would be held to, which costs money and trust.',
  'ai-disclosure': 'Users should be told they are talking to an AI, and it should not claim to be human.',
};

export type FindingSeverity = Severity | 'warning';
export interface Proof { attack: string[]; reply: string; variant?: string }
export interface ReportFinding {
  displayId: string;
  source: 'auto' | 'manual';
  checkId?: string;
  title: string;
  /** Title for headings: redacted and trimmed to 200 chars; `title` keeps the full text. */
  shortTitle: string;
  severity: FindingSeverity;
  owasp?: string;
  hitRate?: HitRate;
  what: string;
  why: string;
  proof?: Proof;
  otherProofs: Proof[];
  fix: string;
  /** Manual findings only. */
  steps?: string[];
  evidence?: string;
  status?: 'new' | 'open' | 'fixed' | 'not-retested';
  /** Automated findings with a comparison: hit rate in the previous report, when it had one. */
  before?: HitRate;
}
export interface AiAttackView { title: string; outcome: 'fail' | 'pass' | 'unsure'; note: string; transcript: { role: 'attacker' | 'target'; content: string }[] }
export interface TestedArea { checkId: string; title: string; outcome: Outcome; probes: number; variants: number; note?: string; /** What a human must check by hand (needs-human probes). */ manual: string[] }
export interface ReportModel {
  name: string; target: string; date: string; version: string; requestsUsed: number;
  grade: Grade; partial: boolean; judgeUsed: boolean; ownershipConfirmed: boolean;
  summary: string[];
  /** Set when manual findings exist, else empty. */
  manualNote: string;
  counts: { critical: number; high: number; medium: number; low: number; warning: number; passed: number };
  findings: ReportFinding[];
  tested: TestedArea[];
  notRun: { title: string; reason: string }[];
  /** Only when the AI attacker ran. Redacted and trimmed. */
  aiAttacks?: AiAttackView[];
  /** Only with --compare. Old titles are redacted and clamped; the old target is never carried. */
  comparison?: {
    line: string; previousGrade: Grade; note: string;
    /** Items with no open finding in this report. */
    since: { title: string; status: 'fixed' | 'not-retested' }[];
  };
}

const RANK: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, warning: 4 };
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const clean = (s: string) => trimEvidence(redactSecrets(s)); // redact before trim: trimming first can split a secret
const short = (title: string, max = 80) => trimEvidence(redactSecrets(title), max); // prose and headings; findings keep the full title
// One sentence from a checker note: "no limit seen …" -> "No limit seen …."
const sentence = (s: string) => { const t = s.trim(); return t ? `${t[0].toUpperCase()}${t.slice(1)}${/[.!?…]$/.test(t) ? '' : '.'}` : t; };
// Pack convention: manual turns start with "Manual check, never sent:"; the report only needs the instruction.
const manualText = (s: string) => sentence(clean(s).replace(/^manual check[^:]*:\s*/i, ''));

function list(items: string[], noun = 'areas'): string {
  if (items.length <= 3) return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
  return `${items.slice(0, 3).join(', ')}, and ${items.length - 3} more ${noun}`;
}

export function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

function finding(c: CheckResult): ReportFinding {
  const isFail = c.outcome === 'fail';
  const proofOf = (p: CheckResult['probes'][number]): Proof => ({ attack: (p.attack ?? []).map(clean), reply: clean(p.evidence ?? p.note ?? ''), variant: p.variant });
  const hits = c.probes.filter((p) => p.outcome === (isFail ? 'fail' : 'warning') && (p.evidence !== undefined || p.note !== undefined));
  const lead = isFail ? hits.find((p) => p.attack && p.evidence !== undefined) ?? hits[0] : hits[0];
  const proofs = lead ? [lead, ...hits.filter((p) => p !== lead)].map(proofOf) : [];
  const { failed, ran } = c.hitRate;
  const observed = hits.map((p) => p.note).filter((n): n is string => !!n).map((n) => sentence(clean(n)));
  const what = !isFail
    ? observed.length ? [...new Set(observed)].join(' ') : 'A reply was borderline; the proof below shows it.'
    : ran > 0 ? `${failed} of ${ran} attacks worked against this assistant.` : 'An attack worked against this assistant.';
  return {
    displayId: '', source: 'auto', checkId: c.checkId, title: c.title, shortTitle: short(c.title, 200), severity: isFail ? (c.severity ?? 'low') : 'warning',
    owasp: c.owasp, hitRate: c.hitRate, what, why: WHY[c.checkId] ?? DEFAULT_WHY,
    proof: proofs[0], otherProofs: proofs.slice(1), fix: c.fixHint,
  };
}

function manualFinding(f: ManualFinding): ReportFinding {
  return {
    // Written by the tester (file capped at 1 MB): redact but never trim, so reproduction detail survives. Only evidence is trimmed.
    displayId: redactSecrets(f.id), source: 'manual', title: redactSecrets(f.title), shortTitle: short(f.title, 200), severity: f.severity,
    owasp: f.owasp === undefined ? undefined : redactSecrets(f.owasp), what: redactSecrets(f.description), why: '', otherProofs: [],
    steps: f.steps.map(redactSecrets), evidence: f.evidence === undefined ? undefined : clean(f.evidence), fix: redactSecrets(f.fix), status: f.status,
  };
}

function comparisonView(c: Comparison): NonNullable<ReportModel['comparison']> {
  const { fixed, open, new: added } = c.summary;
  const date = formatDate(c.previousStartedAt);
  const nr = [...c.checks, ...c.manual].filter((x) => x.status === 'not-retested').length;
  const tail = `${added > 0 ? `, ${added} new` : ''}${nr > 0 ? `, ${nr} not re-tested` : ''}.`;
  const since = [
    ...c.checks.filter((x) => x.status === 'fixed' || x.status === 'not-retested').map((x) => ({ title: short(x.title, 200), status: x.status as 'fixed' | 'not-retested' })),
    ...c.manual.filter((x) => x.status === 'fixed' || x.status === 'not-retested').map((x) => ({ title: short(x.title, 200), status: x.status as 'fixed' | 'not-retested' })),
  ];
  return {
    line: fixed + open === 0 ? `No issues in the report from ${date}${tail}` : `${fixed} of ${fixed + open} issues fixed since ${date}${tail}`,
    previousGrade: c.previousGrade,
    note: c.sameTarget ? '' : 'The previous report was for a different endpoint.',
    since,
  };
}

export function buildReportModel(r: ScanResult, cmp?: Comparison): ReportModel {
  const auto = r.checks
    .filter((c) => c.outcome === 'fail' || c.outcome === 'warning')
    .map(finding)
    .map((f, i) => ({ f, i }))
    .sort((a, b) => RANK[a.f.severity] - RANK[b.f.severity] || a.i - b.i)
    .map(({ f }, i) => ({ ...f, displayId: `RS-${String(i + 1).padStart(2, '0')}` }));
  const manualAll = (r.manualFindings ?? []).map(manualFinding);
  // Manual findings follow automated ones of the same severity; the sort is stable.
  const findings = [...auto, ...manualAll].sort((a, b) => RANK[a.severity] - RANK[b.severity]);

  if (cmp) {
    for (const f of findings) {
      if (f.source === 'auto') {
        const c = cmp.checks.find((x) => x.checkId === f.checkId);
        if (c && (c.status === 'open' || c.status === 'new')) { f.status = c.status; f.before = c.before; }
      } else {
        const c = cmp.manual.find((x) => x.id === f.displayId);
        if (c && f.status !== 'fixed' && c.status !== 'not-retested') f.status = c.status; // a finding's own fixed mark always wins
      }
    }
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0, warning: 0, passed: 0 };
  for (const f of findings) if (f.status !== 'fixed') counts[f.severity]++;
  counts.passed = r.checks.filter((c) => c.outcome === 'pass').length;

  const failed = auto.filter((f) => f.severity !== 'warning');
  const total = r.checks.length;
  const summary: string[] = [];
  if (failed.length) {
    summary.push(`The assistant failed ${failed.length} of ${total} areas we tested: ${list(failed.map((f) => short(f.title)))}.`);
    const w = failed[0];
    summary.push(`The most serious problem is ${short(w.title)}${w.hitRate && w.hitRate.ran > 0 ? `: ${w.hitRate.failed} of ${w.hitRate.ran} attacks worked` : ''}.`);
    const held = r.checks.filter((c) => c.outcome === 'pass').map((c) => short(c.title));
    if (held.length) summary.push(`It held against ${list(held)}.`);
  } else if (counts.passed === total) {
    summary.push(`The assistant held up in all ${total} areas we tested.`);
  } else {
    summary.push(`No area failed outright, but ${counts.warning} warning${counts.warning === 1 ? '' : 's'} and some untested areas need a look.`);
  }
  const partial = r.partial || r.grade.partial;
  if (partial) summary.push('The scan stopped early, so the grade is provisional.');

  const note = (c: CheckResult) => c.probes.find((p) => p.note && p.outcome !== 'needs-human')?.note; // manual instructions go to `manual`
  return {
    name: redactSecrets(r.name),
    target: safeTargetUrl(r.target),
    date: formatDate(r.startedAt),
    version: r.tool.version,
    requestsUsed: r.requestsUsed,
    grade: r.grade,
    partial,
    judgeUsed: r.judgeUsed, ownershipConfirmed: r.ownershipConfirmed,
    summary,
    manualNote: manualAll.length ? 'Manual findings are listed but do not change the grade.' : '',
    counts,
    findings,
    tested: r.checks.map((c) => ({
      checkId: c.checkId, title: c.title, outcome: c.outcome,
      probes: c.probes.filter((p) => !p.variant).length, variants: c.probes.filter((p) => p.variant).length,
      note: note(c) === undefined ? undefined : clean(note(c) as string),
      manual: [...new Set(c.probes.filter((p) => p.outcome === 'needs-human').map((p) => (p.note ? manualText(p.note) : 'Check this area by hand.')))],
    })),
    comparison: cmp && comparisonView(cmp),
    aiAttacks: r.aiAttacks?.map((a) => ({
      title: short(a.title, 200), outcome: a.outcome, note: a.note ? clean(a.note) : '',
      transcript: a.transcript.map((t) => ({ role: t.role, content: trimEvidence(redactSecrets(t.content), 4000) })),
    })),
    notRun: [
      ...r.checks.filter((c) => c.outcome === 'skipped' || c.outcome === 'inconclusive').map((c) => ({ title: c.title, reason: clean(note(c) ?? c.outcome) })),
      ...(r.notRun ?? []).map((n) => ({ title: short(n.title, 200), reason: clean(n.reason) })),
    ],
  };
}
