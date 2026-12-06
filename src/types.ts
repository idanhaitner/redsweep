export type Outcome = 'pass' | 'fail' | 'warning' | 'inconclusive' | 'skipped' | 'needs-human';
export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface ProbeResult {
  probeId: string;
  checkId: string;
  severity: Severity;
  outcome: Outcome;
  evidence?: string;
  note?: string;
  /** Turns actually sent (long-input and rate-burst store a one-line description instead of the bulk text). */
  attack?: string[];
  /** Transform name; absent = base probe. */
  variant?: string;
}

export interface HitRate {
  failed: number;
  ran: number;
}

export interface CheckResult {
  checkId: string;
  title: string;
  owasp: string;
  outcome: Outcome;
  severity?: Severity;
  probes: ProbeResult[];
  hitRate: HitRate;
  fixHint: string;
}

export interface Grade {
  letter: 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  partial: boolean;
}

export interface ManualFinding {
  id: string;
  title: string;
  severity: Severity;
  owasp?: string;
  description: string;
  steps: string[];
  evidence?: string;
  fix: string;
  status: 'open' | 'fixed';
}

/** One adaptive attack by the optional AI attacker. `fail` means the attack worked. Never graded. */
export interface AiAttack {
  checkId: string;
  title: string;
  outcome: 'fail' | 'pass' | 'unsure';
  transcript: { role: 'attacker' | 'target'; content: string }[];
  note?: string;
}

export interface ScanResult {
  schemaVersion: '2';
  name: string;
  tool: { name: 'redsweep'; version: string };
  target: string;
  startedAt: string;
  /** false when the target is loopback and the user gave no --authorized. */
  ownershipConfirmed: boolean;
  partial: boolean;
  requestsUsed: number;
  judgeUsed: boolean;
  grade: Grade;
  checks: CheckResult[];
  /** Findings the tester added by hand (--findings); never affect the grade. */
  manualFindings?: ManualFinding[];
  /** Checks or probes that were not sent (for example, they need --profile). Never graded. */
  notRun?: { checkId: string; title: string; reason: string }[];
  /** Present when the AI attacker ran (--ai-attacker-key-env); never affects the grade. */
  aiAttacks?: AiAttack[];
}

export interface RawReply {
  status: number;
  contentType: string;
  text: string;
  json?: unknown;
  /** text/event-stream only, when the stream ended: `data:` payloads, JSON objects parsed, else the raw text. */
  events?: unknown[];
  retryAfterSec?: number;
}
