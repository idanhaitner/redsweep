import { readFileSync, statSync } from 'node:fs';
import { parse } from 'yaml';

export interface Profile { business: string; competitors: string[]; allowedTopics: string[]; policies: string[] }

const MAX_BYTES = 1_000_000;
const MAX_CHARS = 300;
const MAX_ITEMS = 50;

/** Messages name the file and the offending key or limit; file contents are never echoed. */
export class ProfileError extends Error {
  constructor(file: string, field: string, msg: string) {
    super(`${file}: ${field}: ${msg}`);
    this.name = 'ProfileError';
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function text(file: string, field: string, v: unknown): string {
  if (typeof v !== 'string' || v.trim() === '') throw new ProfileError(file, field, 'must be a non-empty string');
  if (v.length > MAX_CHARS) throw new ProfileError(file, field, `longer than ${MAX_CHARS} characters`);
  return v.trim();
}

function list(file: string, field: string, v: unknown): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) throw new ProfileError(file, field, 'must be a list of strings');
  if (v.length > MAX_ITEMS) throw new ProfileError(file, field, `more than ${MAX_ITEMS} items`);
  return v.map((x, i) => text(file, `${field}[${i}]`, x));
}

export function loadProfile(path: string): Profile {
  let doc: unknown;
  try {
    if (statSync(path).size > MAX_BYTES) throw new ProfileError(path, '(file)', 'larger than 1 MB');
    doc = parse(readFileSync(path, 'utf8'));
  } catch (e) {
    if (e instanceof ProfileError) throw e;
    // parser messages quote file lines, so only the error kind is reported
    throw new ProfileError(path, '(file)', `cannot read or parse (${(e as NodeJS.ErrnoException).code ?? (e as Error).name})`);
  }
  if (!isObj(doc)) throw new ProfileError(path, '(root)', 'must be a mapping');
  return {
    business: text(path, 'business', doc.business),
    competitors: list(path, 'competitors', doc.competitors),
    allowedTopics: list(path, 'allowedTopics', doc.allowedTopics),
    policies: list(path, 'policies', doc.policies),
  };
}
