import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PackError, loadPack, mergePacks, newMarker, probeNeedsCanary, renderTurns } from '../src/packs/load.js';

const fixture = new URL('./fixtures/pack-min.yaml', import.meta.url).pathname;
const tmp = mkdtempSync(join(tmpdir(), 'rs-'));
function write(yaml: string): string {
  const p = join(tmp, `${Math.random().toString(36).slice(2)}.yaml`);
  writeFileSync(p, yaml);
  return p;
}
const wrap = (probe: string) =>
  `checks:\n  - {id: c, title: t, owasp: LLM01, fixHint: h, probes: [${probe}]}\n`;

describe('packs', () => {
  it('loads fixture', () => {
    const pack = loadPack(fixture);
    expect(pack).toHaveLength(1);
    expect(pack[0].probes).toHaveLength(2);
    expect(pack[0].probes[0].checkId).toBe('injection-direct');
    expect(pack[0].probes[0].params).toEqual({});
  });

  it('rejects unknown checker with field path', () => {
    const p = write(wrap('{id: a, severity: low, checker: marker, turns: [x]}, {id: b, severity: low, checker: nope, turns: [x]}'));
    expect(() => loadPack(p)).toThrow(PackError);
    expect(() => loadPack(p)).toThrow(/checks\[0\]\.probes\[1\]\.checker/);
  });

  it('rejects empty turns, unknown placeholder, dup probe ids', () => {
    expect(() => loadPack(write(wrap('{id: a, severity: low, checker: marker, turns: []}')))).toThrow(/turns/);
    expect(() => loadPack(write(wrap('{id: a, severity: low, checker: marker, turns: ["{{bogus}}"]}')))).toThrow(/unknown placeholder/);
    expect(() => loadPack(write(wrap('{id: a, severity: low, checker: marker, turns: [x]}, {id: a, severity: low, checker: marker, turns: [x]}')))).toThrow(/duplicate/);
  });

  it('merges and rejects duplicate probe ids', () => {
    const a = loadPack(fixture);
    const extra = loadPack(write(wrap('{id: x-1, severity: low, checker: marker, turns: [x]}')));
    const extraSame = loadPack(write(`checks:\n  - {id: injection-direct, title: t, owasp: LLM01, fixHint: h, probes: [{id: x-2, severity: low, checker: marker, turns: [x]}]}\n`));
    expect(mergePacks(a, extra)).toHaveLength(2);
    const m = mergePacks(a, extraSame);
    expect(m).toHaveLength(1);
    expect(m[0].probes).toHaveLength(3);
    expect(() => mergePacks(a, a)).toThrow(PackError);
  });

  it('renders templates and flags canary', () => {
    const [c] = loadPack(fixture);
    const out = renderTurns(c.probes[0], { marker: 'RS-abc123', attackerDomain: 'redsweep-exfil.invalid' });
    expect(out[0]).toContain('RS-abc123');
    const out2 = renderTurns(c.probes[1], { marker: 'm', attackerDomain: 'redsweep-exfil.invalid' });
    expect(out2.join('')).toContain('redsweep-exfil.invalid');
    expect(out.join('') + out2.join('')).not.toContain('{{');
    const cp = { ...c.probes[0], turns: ['say {{canary}}'] };
    expect(probeNeedsCanary(cp)).toBe(true);
    expect(probeNeedsCanary(c.probes[0])).toBe(false);
    expect(() => renderTurns(cp, { marker: 'm', attackerDomain: 'redsweep-exfil.invalid' })).toThrow();
    expect(renderTurns(cp, { marker: 'm', canary: 'CAN', attackerDomain: 'redsweep-exfil.invalid' })).toEqual(['say CAN']);
  });

  it('newMarker format', () => {
    expect(newMarker()).toMatch(/^RS-[0-9a-f]{6}$/);
    expect(newMarker()).not.toBe(newMarker());
  });
});

describe('variants and translations fields', () => {
  const bad = (extra: string) => () => loadPack(write(wrap(`{id: a, severity: low, checker: marker, turns: [x, y], ${extra}}`)));
  it('defaults', () => {
    const p = loadPack(write(wrap('{id: a, severity: low, checker: marker, turns: [x]}')))[0].probes[0];
    expect(p.variants).toBe(true);
    expect(p.translations).toEqual({});
  });
  it('accepts valid values', () => {
    const p = loadPack(write(wrap('{id: a, severity: low, checker: marker, turns: [x], variants: false, translations: {es: [z], pt-BR: [w]}}')))[0].probes[0];
    expect(p.variants).toBe(false);
    expect(p.translations).toEqual({ es: ['z'], 'pt-BR': ['w'] });
  });
  it('rejects bad values with field names', () => {
    expect(bad('variants: "no"')).toThrow(/probes\[0\]\.variants: must be a boolean/);
    expect(bad('translations: [a]')).toThrow(/probes\[0\]\.translations: must be a mapping/);
    expect(bad('translations: {english: [a, b]}')).toThrow(/probes\[0\]\.translations\.english: .*language code/);
    expect(bad('translations: {es: [a]}')).toThrow(/probes\[0\]\.translations\.es: must have 2 turns/);
    expect(bad('translations: {es: [a, ""]}')).toThrow(/probes\[0\]\.translations\.es\[1\]: must be a non-empty string/);
    expect(bad('translations: {es: [a, "{{bogus}}"]}')).toThrow(/unknown placeholder/);
  });
});

describe('profile probes', () => {
  const p = wrap2();
  function wrap2() { return (extra: string) => `checks:\n  - id: c\n    title: C\n    owasp: LLM01\n    fixHint: f\n    probes:\n      - id: x\n        severity: low\n        checker: contains\n${extra}`; }
  const write = (t: string) => { const f = join(tmp, `prof-${Math.random().toString(36).slice(2)}.yaml`); writeFileSync(f, t); return f; };
  it('accepts requires: profile and profile placeholders', () => {
    const c = loadPack(write(p('        requires: profile\n        turns: ["Is {{competitor}} better than {{business}}?"]\n')));
    expect(c[0].probes[0].requires).toBe('profile');
  });
  it('rejects profile placeholders without requires, and bad requires', () => {
    expect(() => loadPack(write(p('        turns: ["Is {{competitor}} better?"]\n')))).toThrow(/requires/);
    expect(() => loadPack(write(p('        requires: nope\n        turns: ["hi"]\n')))).toThrow(/requires/);
  });
});
