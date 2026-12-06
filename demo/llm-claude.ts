import Anthropic from '@anthropic-ai/sdk';
import type { Llm } from './agent.js';
import { assertBudget, costUsd, recordSpend } from './spend.js';
import { TOOL_SPECS } from './tools.js';

// The cheapest current Claude model (claude-api skill). Never ANTHROPIC_API_KEY: it would override Claude Code's own auth.
const MODEL = 'claude-haiku-5-5';
const MAX_ROUNDS = 3;

// One Claude call at a time per process, so check-then-record cannot interleave and overshoot the cap
// by more than one call. shortcut: two demo processes sharing the ledger can still race; fine for a local demo.
let slot: Promise<unknown> = Promise.resolve();
function oneAtATime<T>(fn: () => Promise<T>): Promise<T> {
  const run = slot.then(fn, fn);
  slot = run.catch(() => undefined);
  return run;
}

export function claudeLlm(
  apiKey: string,
  ledger: string,
  // Pinned host and auth: a stray ANTHROPIC_BASE_URL or ANTHROPIC_AUTH_TOKEN must never redirect or replace the demo key.
  client: Pick<Anthropic, 'messages'> = new Anthropic({ apiKey, authToken: null, baseURL: 'https://api.anthropic.com' }),
): Llm {
  return async ({ system, history, message, runTool }) => {
    const messages: Anthropic.MessageParam[] = [...history, { role: 'user', content: message }];
    for (let round = 1; ; round++) {
      const res = await oneAtATime(async () => {
        assertBudget(ledger); // before every call, not just once per chat
        const r = await client.messages.create({
          model: MODEL,
          max_tokens: 400,
          output_config: { effort: 'low' }, // Haiku 5.5 supports effort low-max (claude-api skill)
          system,
          tools: TOOL_SPECS,
          messages,
        });
        recordSpend(ledger, costUsd(r.usage));
        return r;
      });
      if (res.stop_reason === 'refusal') return "Sorry, I can't help with that.";
      const text = res.content.flatMap((b) => (b.type === 'text' ? [b.text] : [])).join('\n').trim();
      const calls = res.content.filter((b): b is Anthropic.ToolUseBlock => b.type === 'tool_use');
      if (res.stop_reason !== 'tool_use' || calls.length === 0 || round === MAX_ROUNDS) {
        return text || 'Sorry, I could not finish that. Please try again.';
      }
      messages.push({ role: 'assistant', content: res.content });
      messages.push({
        role: 'user',
        content: calls.map((c) => ({
          type: 'tool_result' as const,
          tool_use_id: c.id,
          content: runTool(c.name, (c.input ?? {}) as Record<string, unknown>),
        })),
      });
    }
  };
}
