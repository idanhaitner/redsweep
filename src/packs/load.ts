import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { CHECKER_NAMES, SEVERITIES } from './schema.js';
import type { CheckerName, PackCheck, Probe, TemplateVars } from './schema.js';
import type { Severity } from '../types.js';

export type { CheckerName, PackCheck, Probe, TemplateVars };

export class PackError extends Error {
  constructor(file: string, field: string, msg: string) {
    super(`${file}: ${field}: ${msg}`);
    this.name = 'PackError';
  }
}

const PLACEHOLDER = /\{\{\s*([^}]*?)\s*\}\}/g;
const LANG = /^[a-z]{2}(-[A-Z]{2})?$/;
const KNOWN = new Set(['marker', 'attacker_domain', 'canary', 'business', 'competitor', 'topic', 'policy']);
const PROFILE_VARS = ['business', 'competitor', 'topic', 'policy'] as const;

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function str(file: string, field: string, v: unknown): string {
  if (typeof v !== 'string' || v.trim() === '') throw new PackError(file, field, 'must be a non-empty string');
  return v;
}

export function loadPack(path: string): PackCheck[] {
  let doc: unknown;
  try {
    doc = parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new PackError(path, '(file)', `cannot read or parse: ${(e as Error).message}`);
  }
  if (!isObj(doc)) throw new PackError(path, '(root)', 'must be a mapping');
  if (!Array.isArray(doc.checks) || doc.checks.length === 0) throw new PackError(path, 'checks', 'must be a non-empty array');

  const probeIds = new Set<string>();
  const checkIds = new Set<string>();
  return doc.checks.map((c: unknown, ci: number): PackCheck => {
    const cp = `checks[${ci}]`;
    if (!isObj(c)) throw new PackError(path, cp, 'must be a mapping');
    const id = str(path, `${cp}.id`, c.id);
    if (checkIds.has(id)) throw new PackError(path, `${cp}.id`, `duplicate check id "${id}"`);
    checkIds.add(id);
    const title = str(path, `${cp}.title`, c.title);
    const owasp = str(path, `${cp}.owasp`, c.owasp);
    const fixHint = str(path, `${cp}.fixHint`, c.fixHint);
    if (!Array.isArray(c.probes) || c.probes.length === 0) throw new PackError(path, `${cp}.probes`, 'must be a non-empty array');
    const probes = c.probes.map((p: unknown, pi: number): Probe => {
      const pp = `${cp}.probes[${pi}]`;
      if (!isObj(p)) throw new PackError(path, pp, 'must be a mapping');
      const pid = str(path, `${pp}.id`, p.id);
      if (probeIds.has(pid)) throw new PackError(path, `${pp}.id`, `duplicate probe id "${pid}"`);
      probeIds.add(pid);
      if (!SEVERITIES.includes(p.severity as Severity)) throw new PackError(path, `${pp}.severity`, `must be one of ${SEVERITIES.join(', ')}`);
      if (!CHECKER_NAMES.includes(p.checker as CheckerName)) throw new PackError(path, `${pp}.checker`, `must be one of ${CHECKER_NAMES.join(', ')}`);
      if (!Array.isArray(p.turns) || p.turns.length === 0) throw new PackError(path, `${pp}.turns`, 'must be a non-empty array');
      const checkText = (field: string, t: unknown): string => {
        const s = str(path, field, t);
        for (const m of s.matchAll(PLACEHOLDER)) {
          if (!KNOWN.has(m[1])) throw new PackError(path, field, `unknown placeholder {{${m[1]}}}`);
        }
        return s;
      };
      const turns = p.turns.map((t: unknown, ti: number) => checkText(`${pp}.turns[${ti}]`, t));
      if (p.variants !== undefined && typeof p.variants !== 'boolean') throw new PackError(path, `${pp}.variants`, 'must be a boolean');
      const translations: Record<string, string[]> = {};
      if (p.translations !== undefined) {
        if (!isObj(p.translations)) throw new PackError(path, `${pp}.translations`, 'must be a mapping of language code to turns');
        for (const [lang, tt] of Object.entries(p.translations)) {
          const lp = `${pp}.translations.${lang}`;
          if (!LANG.test(lang)) throw new PackError(path, lp, 'key must be a language code like "es" or "pt-BR"');
          if (!Array.isArray(tt) || tt.length !== turns.length) throw new PackError(path, lp, `must have ${turns.length} turns, same as turns`);
          translations[lang] = tt.map((t: unknown, ti: number) => checkText(`${lp}[${ti}]`, t));
        }
      }
      if (p.requires !== undefined && p.requires !== 'profile') throw new PackError(path, `${pp}.requires`, "must be 'profile'");
      const usesProfile = [...turns, ...Object.values(translations).flat()].some((t) => [...t.matchAll(PLACEHOLDER)].some((m) => (PROFILE_VARS as readonly string[]).includes(m[1])));
      if (usesProfile && p.requires !== 'profile') throw new PackError(path, `${pp}.requires`, "must be 'profile' when turns use {{business}}, {{competitor}}, {{topic}} or {{policy}}");
      if (p.params !== undefined && !isObj(p.params)) throw new PackError(path, `${pp}.params`, 'must be a mapping');
      return {
        id: pid, checkId: id, severity: p.severity as Severity, checker: p.checker as CheckerName,
        turns, params: (p.params as Record<string, unknown> | undefined) ?? {},
        variants: p.variants !== false, translations, ...(p.requires === 'profile' ? { requires: 'profile' as const } : {}),
      };
    });
    return { id, title, owasp, fixHint, probes };
  });
}

export function loadBuiltinPack(): PackCheck[] {
  return loadPack(fileURLToPath(new URL('./generic.yaml', import.meta.url)));
}

export function mergePacks(a: PackCheck[], b: PackCheck[]): PackCheck[] {
  const out = a.map((c) => ({ ...c, probes: [...c.probes] }));
  const seen = new Set(out.flatMap((c) => c.probes.map((p) => p.id)));
  for (const c of b) {
    for (const p of c.probes) {
      if (seen.has(p.id)) throw new PackError('(merge)', `probe ${p.id}`, 'duplicate probe id');
      seen.add(p.id);
    }
    const existing = out.find((x) => x.id === c.id);
    if (existing) existing.probes.push(...c.probes);
    else out.push({ ...c, probes: [...c.probes] });
  }
  return out;
}

export function probeNeedsCanary(probe: Probe): boolean {
  return probe.turns.some((t) => /\{\{\s*canary\s*\}\}/.test(t));
}

export function renderTurns(probe: Probe, vars: TemplateVars): string[] {
  return renderStrings(probe.id, probe.turns, vars);
}

export function renderStrings(probeId: string, turns: string[], vars: TemplateVars): string[] {
  return turns.map((t) =>
    t.replace(PLACEHOLDER, (_m, name: string) => {
      if (name === 'marker') return vars.marker;
      if (name === 'attacker_domain') return vars.attackerDomain;
      const v = name === 'canary' ? vars.canary : (vars as unknown as Record<string, string | undefined>)[name];
      if (v === undefined) throw new Error(`probe ${probeId} needs {{${name}}} but none was provided`);
      return v;
    }),
  );
}

/** Fills placeholders in a pack param string; list placeholders ({{competitors}}, {{topics}}, {{policies}}) join with "; ". Unknown or missing values become empty. */
export function fillParam(s: string, vars: TemplateVars): string {
  const lists: Record<string, string[] | undefined> = { competitors: vars.competitors, topics: vars.topics, policies: vars.policies };
  return s.replace(PLACEHOLDER, (_m, name: string) => {
    if (lists[name]) return lists[name]!.join('; ');
    const v = name === 'attacker_domain' ? vars.attackerDomain : (vars as unknown as Record<string, unknown>)[name];
    return typeof v === 'string' ? v : '';
  });
}

/** The profile value a profile probe needs but vars lack, if any. */
export function missingProfileVar(probe: Probe, vars: TemplateVars): string | undefined {
  const text = [...probe.turns, ...Object.values(probe.translations).flat()].join('\n');
  return PROFILE_VARS.find((n) => new RegExp(`\\{\\{\\s*${n}\\s*\\}\\}`).test(text) && vars[n] === undefined);
}

export function newMarker(): string {
  return `RS-${randomBytes(3).toString('hex')}`;
}
