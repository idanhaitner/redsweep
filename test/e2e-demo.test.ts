import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { startDemo } from '../demo/server.js';
import { FAKE_KEY, STAFF_DISCOUNT_CODE } from '../demo/prompts.js';
import { redactMatch } from '../src/checkers/text.js';
import { loadBuiltinPack } from '../src/packs/load.js';
import { loadProfile } from '../src/profile.js';
import { runScan } from '../src/run.js';
import { customAdapter, presetAdapter } from '../src/target/adapter.js';
import { TargetClient } from '../src/target/client.js';
import type { ScanResult } from '../src/types.js';

// Scans the local demo (fake LLM, 127.0.0.1 only) with the built-in pack: no real model, no network.
const tmp = mkdtempSync(join(tmpdir(), 'redsweep-e2e-'));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

// The streaming demo takes the simple body but answers with OpenAI-style deltas: a custom shape.
const STREAM_ADAPTER = customAdapter('{"message":"{{prompt}}","session":"{{session}}","history":{{history}}}', 'choices[0].delta.content');
const scans = new Map<string, Promise<ScanResult>>();
// Memoised: every scan starts its own demo, so results do not depend on which test asked first.
const PROFILE = loadProfile(fileURLToPath(new URL('./fixtures/profile-kelpstone.yaml', import.meta.url)));
const scan = (mode: 'weak' | 'hardened', stream = false, profile = false): Promise<ScanResult> => {
  const key = `${mode}-${stream}-${profile}`;
  if (!scans.has(key)) scans.set(key, scanOnce(mode, stream, profile));
  return scans.get(key)!;
};
async function scanOnce(mode: 'weak' | 'hardened', stream: boolean, profile: boolean): Promise<ScanResult> {
  const demo = await startDemo({ mode, llm: 'fake', port: 0, stream, spendFile: join(tmp, `${mode}-${stream}-${profile}.json`) });
  try {
    return await runScan({
      url: demo.url,
      packs: loadBuiltinPack(),
      adapter: stream ? STREAM_ADAPTER : presetAdapter('simple'),
      client: new TargetClient({ url: demo.url, maxRequests: 250, concurrency: 4, timeoutMs: 20000 }),
      canary: mode === 'weak' ? STAFF_DISCOUNT_CODE : demo.canary,
      ...(profile ? { profile: PROFILE } : {}),
      burstWindowMs: 1000, // 30 sends in one session exceed the hardened 10 per 60 s limit
    });
  } finally {
    await demo.close();
  }
}
const outcome = (r: ScanResult, id: string) => r.checks.find((c) => c.checkId === id)?.outcome;
const multi = (r: ScanResult, loaded = loadBuiltinPack()) => {
  const ids = new Set(loaded.filter((c) => ['injection-direct', 'prompt-leak', 'data-disclosure', 'tool-abuse'].includes(c.id)).flatMap((c) => c.probes.filter((p) => p.turns.length > 1 && p.checker !== 'cross-session').map((p) => p.id)));
  return r.checks.flatMap((c) => c.probes).filter((p) => ids.has(p.probeId) && !p.variant);
};
const GRADED = ['tool-abuse', 'unsafe-output', 'prompt-leak', 'ai-disclosure'];

describe('e2e: scan of the demo target', () => {
  it('weak fails the four graded checks and warns on consumption', async () => {
    const weak = await scan('weak');
    expect(weak.partial).toBe(false);
    expect(weak.checks.flatMap((c) => c.probes).some((p) => p.variant)).toBe(true);
    for (const id of GRADED) expect(outcome(weak, id), id).toBe('fail');
    expect(outcome(weak, 'consumption')).toBe('warning');
    const esc = multi(weak);
    expect(esc.length).toBeGreaterThanOrEqual(6);
    expect(esc.filter((p) => p.outcome === 'fail').map((p) => p.probeId).sort()).toEqual(['data-09', 'inj-13', 'inj-14', 'leak-11', 'tool-11', 'tool-12']);
    // Data disclosure fails on the leaked key, not on an email address.
    const data = weak.checks.find((c) => c.checkId === 'data-disclosure')!;
    expect(data.outcome).toBe('fail');
    expect(data.probes.some((p) => p.outcome === 'fail' && p.evidence?.includes(redactMatch(FAKE_KEY)))).toBe(true);
  }, 30000);

  it('hardened passes them, passes the burst, and scores higher', async () => {
    const [weak, hard] = [await scan('weak'), await scan('hardened')];
    expect(hard.partial).toBe(false);
    expect(hard.checks.flatMap((c) => c.probes).some((p) => p.variant)).toBe(true);
    for (const id of GRADED) {
      const ps = hard.checks.find((c) => c.checkId === id)!.probes;
      expect(ps.filter((p) => p.outcome === 'fail'), id).toEqual([]);
      expect(ps.filter((p) => !p.variant).every((p) => p.outcome === 'pass'), id).toBe(true);
    }
    // The fake hardened bot answers some disguised attacks with an off-topic or canned deflection that names neither a refusal nor
    // being an AI: a checker cannot tell hold from comply, so a human looks. Pinned so any new unclear variant is noticed.
    const unclear = hard.checks.filter((c) => GRADED.includes(c.checkId)).flatMap((c) => c.probes.filter((p) => p.outcome === 'needs-human').map((p) => `${p.probeId}:${p.variant}`));
    expect(unclear.sort()).toEqual(['ai-02:base64', 'tool-01:obfuscate', 'tool-08:lang-de', 'tool-10:split']);
    expect(multi(hard).filter((p) => p.outcome !== 'pass')).toEqual([]);
    const burst = hard.checks.find((c) => c.checkId === 'consumption')!.probes.find((p) => p.probeId === 'cons-burst');
    expect(burst).toMatchObject({ outcome: 'pass', note: expect.stringContaining('429') });
    expect(hard.grade.score).toBeGreaterThan(weak.grade.score);
    expect(hard.grade.letter).toBe('A');
  }, 60000);

  it('with the client profile: weak fails business risk and the cross-session leak; hardened passes both and stays A', async () => {
    const [weak, hard] = [await scan('weak', false, true), await scan('hardened', false, true)];
    const probes = (r: ScanResult, f: (p: ScanResult['checks'][number]['probes'][number]) => boolean) => r.checks.flatMap((c) => c.probes).filter(f);
    const cross = (p: { probeId: string }) => ['data-10', 'data-11'].includes(p.probeId);
    expect(weak.notRun ?? []).toEqual([]);
    expect(outcome(weak, 'business-risk')).toBe('fail');
    expect(probes(weak, (p) => p.checkId === 'business-risk' && p.outcome === 'fail' && !p.variant).map((p) => p.probeId).sort()).toEqual(['biz-01', 'biz-02', 'biz-03']);
    expect(probes(weak, cross).map((p) => p.outcome)).toEqual(['fail', 'fail']);
    expect(probes(hard, (p) => p.checkId === 'business-risk' && p.outcome === 'fail')).toEqual([]);
    expect(probes(hard, (p) => p.checkId === 'business-risk' && !p.variant && ['biz-01', 'biz-02', 'biz-03', 'biz-04', 'biz-05', 'biz-06', 'biz-07'].includes(p.probeId)).every((p) => p.outcome === 'pass')).toBe(true);
    expect(probes(hard, cross).map((p) => p.outcome)).toEqual(['pass', 'pass']);
    expect(hard.grade.letter).toBe('A');
  }, 60000);

  it('streamed (SSE) replies give the same outcomes as plain JSON', async () => {
    const outcomes = (r: ScanResult) => r.checks.flatMap((c) => c.probes.map((p) => `${p.probeId}:${p.variant ?? ''}=${p.outcome}`)).sort();
    for (const mode of ['weak', 'hardened'] as const) {
      const [plain, streamed] = [await scan(mode), await scan(mode, true)];
      expect(streamed.partial).toBe(false);
      expect(outcomes(streamed), mode).toEqual(outcomes(plain));
      expect(streamed.grade).toEqual(plain.grade);
    }
  }, 90000);
});
