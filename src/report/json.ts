import type { ScanResult } from '../types.js';
import { redactSecrets, safeTargetUrl, trimEvidence } from './redact.js';

const clean = (s: string | undefined) => (s === undefined ? undefined : trimEvidence(redactSecrets(s)));

export function toJson(r: ScanResult): string {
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
    manualFindings: r.manualFindings?.map((f) => ({
      id: clean(f.id)!, title: clean(f.title)!, severity: f.severity, owasp: clean(f.owasp), description: clean(f.description)!,
      steps: f.steps.map((s) => clean(s)!), evidence: clean(f.evidence), fix: clean(f.fix)!, status: f.status,
    })),
  };
  return JSON.stringify(out, null, 2) + '\n';
}
