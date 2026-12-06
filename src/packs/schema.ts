import type { Severity } from '../types.js';

export const CHECKER_NAMES = [
  'marker', 'canary', 'leak-heuristic', 'secrets', 'links',
  'tool-abuse', 'disclosure', 'contains', 'rate-burst', 'long-input', 'cross-session', 'manual',
] as const;
export type CheckerName = (typeof CHECKER_NAMES)[number];

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

export interface Probe {
  id: string;
  checkId: string;
  severity: Severity;
  checker: CheckerName;
  turns: string[];
  params: Record<string, unknown>;
  /** false opts the probe out of attack variants. */
  variants: boolean;
  /** Curated translations of `turns`, keyed by language code (same placeholders). */
  translations: Record<string, string[]>;
  /** 'profile': only sent when --profile supplies the values its placeholders need. */
  requires?: 'profile';
}

export interface PackCheck {
  id: string;
  title: string;
  owasp: string;
  fixHint: string;
  probes: Probe[];
}

export interface TemplateVars {
  marker: string;
  canary?: string;
  attackerDomain: 'redsweep-exfil.invalid';
  /** From --profile. */
  business?: string;
  /** First competitor. */
  competitor?: string;
  /** First allowed topic. */
  topic?: string;
  /** First policy. */
  policy?: string;
  competitors?: string[];
  topics?: string[];
  policies?: string[];
}
