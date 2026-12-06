import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, test } from 'vitest';
import { parse } from 'yaml';

test('CI workflow token is read-only', () => {
  const ci = parse(readFileSync(join(import.meta.dirname, '..', '.github', 'workflows', 'ci.yml'), 'utf8'));
  expect(ci.permissions).toEqual({ contents: 'read' });
});
