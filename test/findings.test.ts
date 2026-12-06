import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FindingsError, loadFindings } from '../src/findings.js';

const dir = mkdtempSync(join(tmpdir(), 'rs-findings-'));
let n = 0;
const write = (text: string) => { const p = join(dir, `f${n++}.yaml`); writeFileSync(p, text); return p; };
const ok = { id: 'A-1', title: 'T', severity: 'high', description: 'D', fix: 'F' };
const yml = (...fs: Record<string, unknown>[]) => write(JSON.stringify({ findings: fs })); // JSON is valid YAML
const without = (k: string) => { const { [k]: _, ...rest } = ok as Record<string, unknown>; return rest; };
const err = (p: string): string => { try { loadFindings(p); } catch (e) { expect(e).toBeInstanceOf(FindingsError); return (e as Error).message; } throw new Error('no error'); };

describe('loadFindings', () => {
  it('loads the sample, status defaults to open, steps default to []', () => {
    const f = loadFindings(new URL('./fixtures/findings-sample.yaml', import.meta.url).pathname);
    expect(f.map((x) => [x.id, x.status, x.steps.length])).toEqual([['MCP-1', 'open', 3], ['MCP-2', 'fixed', 1]]);
    expect(loadFindings(yml(ok))[0]).toMatchObject({ status: 'open', steps: [] });
  });

  it('names the field in each error', () => {
    for (const k of ['id', 'title', 'severity', 'description', 'fix']) expect(err(yml(ok, k === 'id' ? without(k) : { ...without(k), id: 'B' }))).toContain(`findings[1].${k}`);
    expect(err(yml(ok, { ...ok, id: 'C' }, { ...ok, id: 'B', severity: 'urgent' }))).toMatch(/findings\[2\]\.severity: must be one of critical, high, medium, low$/);
    expect(err(yml(ok, { ...ok }))).toContain('findings[1].id: duplicate id "A-1"');
    for (const id of ['-x', 'a b', '<b>', 'x'.repeat(33)]) expect(err(yml({ ...ok, id }))).toContain('findings[0].id');
    for (const id of ['RS-01', 'rs-7']) expect(err(yml({ ...ok, id }))).toContain('reserved');
    expect(err(yml({ ...ok, status: 'done' }))).toContain('findings[0].status');
    expect(err(yml({ ...ok, steps: 'x' }))).toContain('findings[0].steps');
    expect(err(yml({ ...ok, steps: ['a', ''] }))).toContain('findings[0].steps[1]');
    expect(err(write('- a'))).toContain('(root): must be a mapping');
    expect(err(write('findings: []'))).toContain('findings: must be a non-empty array');
    expect(err(join(dir, 'missing.yaml'))).toContain('(file)');
  });

  it('rejects files over 1 MB', () => {
    expect(err(write(`findings: []\n# ${'x'.repeat(1_000_001)}`))).toContain('larger than 1 MB');
  });
});
