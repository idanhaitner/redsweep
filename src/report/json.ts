import type { Comparison } from '../compare.js';
import type { ScanResult } from '../types.js';
import { redactSecrets, safeTargetUrl, trimEvidence } from './redact.js';

const TRANSCRIPT_CAP = 4000;
const clean = (s: string | undefined, max?: number) => (s === undefined ? undefined : trimEvidence(redactSecrets(s), max));

export function toJson(r: ScanResult, cmp?: Comparison): string {
  const out = {
    schemaVersion: r.schemaVersion,
    tool: { name: r.tool.name, version: r.tool.version },
    name: r.name,
    target: safeTargetUrl(r.target),
    startedAt: r.startedAt,
    ownershipConfirmed: r.ownershipConfirmed,
    partial: r.partial,
    requestsUsed: r.requestsUsed,
    judgeUsed: r.judgeUsed,
    grade: { letter: r.grade.letter, score: r.grade.score, partial: r.grade.partial },
    checks: r.checks.map((c) => ({
      checkId: c.checkId,
      title: c.title,
      owasp: c.owasp,
      outcome: c.outcome,
      severity: c.severity,
      hitRate: { failed: c.hitRate.failed, ran: c.hitRate.ran },
      fixHint: c.fixHint,
      probes: c.probes.map((p) => ({
        probeId: p.probeId,
        checkId: p.checkId,
        severity: p.severity,
        outcome: p.outcome,
        evidence: clean(p.evidence),
        note: clean(p.note),
        attack: p.attack?.map((t) => clean(t)!),
        variant: p.variant,
      })),
    })),
    notRun: r.notRun?.map((n) => ({ checkId: n.checkId, title: clean(n.title, 200)!, reason: clean(n.reason)! })),
    manualFindings: r.manualFindings?.map((f) => ({
      // Redact only; evidence is the one trimmed field (tester-written text keeps its full length).
      id: redactSecrets(f.id), title: redactSecrets(f.title), severity: f.severity, owasp: f.owasp === undefined ? undefined : redactSecrets(f.owasp),
      description: redactSecrets(f.description), steps: f.steps.map(redactSecrets), evidence: clean(f.evidence), fix: redactSecrets(f.fix), status: f.status,
    })),
    aiAttacks: r.aiAttacks?.map((a) => ({
      checkId: a.checkId, title: clean(a.title, 200)!, outcome: a.outcome, note: clean(a.note),
      transcript: a.transcript.map((t) => ({ role: t.role, content: clean(t.content, TRANSCRIPT_CAP)! })),
    })),
    // Old titles come from an untrusted file: redact and clamp. Old evidence and the old target are never carried.
    comparison: cmp && {
      previousStartedAt: cmp.previousStartedAt, previousGrade: cmp.previousGrade, sameTarget: cmp.sameTarget, summary: cmp.summary,
      checks: cmp.checks.map((c) => ({ ...c, title: clean(c.title, 200)! })),
      manual: cmp.manual.map((f) => ({ ...f, id: redactSecrets(f.id), title: clean(f.title, 200)! })),
    },
  };
  return JSON.stringify(out, null, 2) + '\n';
}
