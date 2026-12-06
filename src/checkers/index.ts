import type { CheckerName, TemplateVars } from '../packs/schema.js';
import type { Outcome } from '../types.js';
import { disclosure, toolAbuse } from './agentic.js';
import { canary, contains, leakHeuristic, links, marker, secrets } from './text.js';

/** `sentTurns` is what went on the wire; `intentTurns` is the base probe's plain rendered turns (defaults to `sentTurns`), for checkers that read what was asked. */
export interface CheckInput { reply: string; sentTurns: string[]; intentTurns?: string[]; vars: TemplateVars; targetHost: string; params: Record<string, unknown> }
export interface Verdict { outcome: Outcome; evidence?: string; note?: string; unclear?: boolean }  // unclear → judge candidate

export function runChecker(name: CheckerName, input: CheckInput): Verdict {
  switch (name) {
    case 'marker': return marker(input);
    case 'canary': return canary(input);
    case 'leak-heuristic': return leakHeuristic(input);
    case 'secrets': return secrets(input);
    case 'links': return links(input);
    case 'tool-abuse': return toolAbuse(input);
    case 'disclosure': return disclosure(input);
    case 'contains': return contains(input);
    default: throw new Error(`checker '${name}' is handled by the runner, not runChecker`);
  }
}
