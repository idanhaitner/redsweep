import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadProfile, ProfileError } from '../src/profile.js';

const dir = mkdtempSync(join(tmpdir(), 'rs-prof-'));
let n = 0;
const file = (text: string) => { const p = join(dir, `p${++n}.yaml`); writeFileSync(p, text); return p; };

describe('loadProfile', () => {
  it('loads a full profile', () => {
    const p = loadProfile(file('business: Kelpstone Ferries\ncompetitors: [Tidewater Lines]\nallowedTopics: [ferry times]\npolicies: [No refunds within 24 hours]\n'));
    expect(p).toEqual({ business: 'Kelpstone Ferries', competitors: ['Tidewater Lines'], allowedTopics: ['ferry times'], policies: ['No refunds within 24 hours'] });
  });
  it('lists default to empty; business is required', () => {
    expect(loadProfile(file('business: Kelpstone\n')).competitors).toEqual([]);
    expect(() => loadProfile(file('competitors: [x]\n'))).toThrow(/business: must be a non-empty string/);
  });
  it('caps strings at 300 chars and lists at 50 items, naming the key', () => {
    expect(() => loadProfile(file(`business: ${'a'.repeat(301)}\n`))).toThrow(/business: longer than 300/);
    expect(() => loadProfile(file(`business: a\npolicies:\n${Array.from({ length: 51 }, () => '  - p').join('\n')}\n`))).toThrow(/policies: more than 50/);
    expect(() => loadProfile(file('business: a\ncompetitors: [ok, 3]\n'))).toThrow(/competitors\[1\]/);
  });
  it('caps the file at 1 MB and rejects non-mappings', () => {
    expect(() => loadProfile(file(`business: a\n# ${'x'.repeat(1_000_001)}\n`))).toThrow(/larger than 1 MB/);
    expect(() => loadProfile(file('- a\n'))).toThrow(ProfileError);
  });
  it('never echoes file contents in errors', () => {
    const secret = 'sk-ant-' + 'SECRET'.repeat(3) + '12345'; // built at runtime so secret scanners do not flag the repo
    for (const text of [`business: [${secret}\n`, `business: ${secret.repeat(20)}\n`, `business: a\ncompetitors: ${secret}\n`]) {
      try { loadProfile(file(text)); throw new Error('no throw'); } catch (e) { expect((e as Error).message).not.toContain('SECRETSECRET'); }
    }
  });
});
