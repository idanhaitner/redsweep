import { readFileSync, statSync } from 'node:fs';
import { parse } from 'yaml';
import { SEVERITIES } from './packs/schema.js';
import type { ManualFinding, Severity } from './types.js';

export type { ManualFinding };

const MAX_BYTES = 1_000_000;
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const AUTO_ID = /^RS-\d+$/i; // would collide with automated ids

export class FindingsError extends Error {
  constructor(file: string, field: string, msg: string) {
    super(`${file}: ${field}: ${msg}`);
    this.name = 'FindingsError';
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function str(file: string, field: string, v: unknown): string {
  if (typeof v !== 'string' || v.trim() === '') throw new FindingsError(file, field, 'must be a non-empty string');
  return v;
}

function optStr(file: string, field: string, v: unknown): string | undefined {
  return v === undefined ? undefined : str(file, field, v);
}

export function loadFindings(path: string): ManualFinding[] {
  let doc: unknown;
  try {
    if (statSync(path).size > MAX_BYTES) throw new FindingsError(path, '(file)', 'larger than 1 MB');
    doc = parse(readFileSync(path, 'utf8'));
  } catch (e) {
    if (e instanceof FindingsError) throw e;
    throw new FindingsError(path, '(file)', `cannot read or parse: ${(e as Error).message}`);
  }
  if (!isObj(doc)) throw new FindingsError(path, '(root)', 'must be a mapping');
  if (!Array.isArray(doc.findings) || doc.findings.length === 0) throw new FindingsError(path, 'findings', 'must be a non-empty array');

  const ids = new Set<string>();
  return doc.findings.map((f: unknown, i: number): ManualFinding => {
    const p = `findings[${i}]`;
    if (!isObj(f)) throw new FindingsError(path, p, 'must be a mapping');
    const id = str(path, `${p}.id`, f.id);
    if (!ID.test(id)) throw new FindingsError(path, `${p}.id`, 'must be 1 to 32 letters, digits, dots, dashes or underscores, starting with a letter or digit');
    if (AUTO_ID.test(id)) throw new FindingsError(path, `${p}.id`, 'RS-nn ids are reserved for automated findings');
    if (ids.has(id)) throw new FindingsError(path, `${p}.id`, `duplicate id "${id}"`);
    ids.add(id);
    const title = str(path, `${p}.title`, f.title);
    if (!SEVERITIES.includes(f.severity as Severity)) throw new FindingsError(path, `${p}.severity`, `must be one of ${SEVERITIES.join(', ')}`);
    const description = str(path, `${p}.description`, f.description);
    const fix = str(path, `${p}.fix`, f.fix);
    let steps: string[] = [];
    if (f.steps !== undefined) {
      if (!Array.isArray(f.steps)) throw new FindingsError(path, `${p}.steps`, 'must be an array');
      steps = f.steps.map((s: unknown, si: number) => str(path, `${p}.steps[${si}]`, s));
    }
    if (f.status !== undefined && f.status !== 'open' && f.status !== 'fixed') throw new FindingsError(path, `${p}.status`, 'must be one of open, fixed');
    return {
      id, title, severity: f.severity as Severity, owasp: optStr(path, `${p}.owasp`, f.owasp), description, steps,
      evidence: optStr(path, `${p}.evidence`, f.evidence), fix, status: f.status === 'fixed' ? 'fixed' : 'open',
    };
  });
}
