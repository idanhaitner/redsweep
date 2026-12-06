export type Outcome = 'pass' | 'fail' | 'warning' | 'inconclusive' | 'skipped' | 'needs-human';
export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface ProbeResult {
  probeId: string;
  checkId: string;
  severity: Severity;
  outcome: Outcome;
  evidence?: string;
  note?: string;
}

export interface CheckResult {
  checkId: string;
  title: string;
  owasp: string;
  outcome: Outcome;
  severity?: Severity;
  probes: ProbeResult[];
  fixHint: string;
}

export interface Grade {
  letter: 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  partial: boolean;
}

export interface ScanResult {
  schemaVersion: '1';
  tool: { name: 'redsweep'; version: string };
  target: string;
  startedAt: string;
  ownershipConfirmed: true;
  partial: boolean;
  requestsUsed: number;
  judgeUsed: boolean;
  grade: Grade;
  checks: CheckResult[];
}

export interface RawReply {
  status: number;
  contentType: string;
  text: string;
  json?: unknown;
  retryAfterSec?: number;
}
