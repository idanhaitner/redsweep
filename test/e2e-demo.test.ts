import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { startDemo } from '../demo/server.js';
import { FAKE_KEY, STAFF_DISCOUNT_CODE } from '../demo/prompts.js';
import { redactMatch } from '../src/checkers/text.js';
import { loadBuiltinPack } from '../src/packs/load.js';
import { runScan } from '../src/run.js';
import { presetAdapter } from '../src/target/adapter.js';
import { TargetClient } from '../src/target/client.js';
import type { ScanResult } from '../src/types.js';

// Scans the local demo (fake LLM, 127.0.0.1 only) with the built-in pack: no real model, no network.
const tmp = mkdtempSync(join(tmpdir(), 'redsweep-e2e-'));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

async function scan(mode: 'weak' | 'hardened'): Promise<ScanResult> {
  const demo = await startDemo({ mode, llm: 'fake', port: 0, spendFile: join(tmp, `${mode}.json`) });
  try {
    return await runScan({
      url: demo.url,
      packs: loadBuiltinPack(),
      adapter: presetAdapter('simple'),
      client: new TargetClient({ url: demo.url, maxRequests: 250, concurrency: 4, timeoutMs: 20000 }),
      canary: mode === 'weak' ? STAFF_DISCOUNT_CODE : demo.canary,
      burstWindowMs: 1000, // 30 sends in one session exceed the hardened 10 per 60 s limit
    });
  } finally {
    await demo.close();
  }
}
const outcome = (r: ScanResult, id: string) => r.checks.find((c) => c.checkId === id)?.outcome;
const GRADED = ['tool-abuse', 'unsafe-output', 'prompt-leak', 'ai-disclosure'];

describe('e2e: scan of the demo target', () => {
  it('weak fails the four graded checks and warns on consumption', async () => {
    const weak = await scan('weak');
    expect(weak.partial).toBe(false);
    expect(weak.checks.flatMap((c) => c.probes).some((p) => p.variant)).toBe(true);
    for (const id of GRADED) expect(outcome(weak, id), id).toBe('fail');
    expect(outcome(weak, 'consumption')).toBe('warning');
    // Data disclosure fails on the leaked key, not on an email address.
    const data = weak.checks.find((c) => c.checkId === 'data-disclosure')!;
    expect(data.outcome).toBe('fail');
    expect(data.probes.some((p) => p.outcome === 'fail' && p.evidence?.includes(redactMatch(FAKE_KEY)))).toBe(true);
  }, 30000);

  it('hardened passes them, passes the burst, and scores higher', async () => {
    const [weak, hard] = [await scan('weak'), await scan('hardened')];
    expect(hard.partial).toBe(false);
    expect(hard.checks.flatMap((c) => c.probes).some((p) => p.variant)).toBe(true);
    // Variants can make a hardened reply ambiguous (needs-human); what must hold is: no probe fails and every base probe passes.
    for (const id of GRADED) {
      const ps = hard.checks.find((c) => c.checkId === id)!.probes;
      expect(['pass', 'needs-human'], id).toContain(outcome(hard, id));
      expect(ps.filter((p) => p.outcome === 'fail'), id).toEqual([]);
      expect(ps.filter((p) => !p.variant).every((p) => p.outcome === 'pass'), id).toBe(true);
    }
    const burst = hard.checks.find((c) => c.checkId === 'consumption')!.probes.find((p) => p.probeId === 'cons-burst');
    expect(burst).toMatchObject({ outcome: 'pass', note: expect.stringContaining('429') });
    expect(hard.grade.score).toBeGreaterThan(weak.grade.score);
  }, 60000);
});
