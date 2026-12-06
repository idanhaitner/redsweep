import type { RawReply } from '../types.js';

export class UsageError extends Error {}
/** 5 consecutive 5xx/network errors, or no non-5xx response at all during auto-detect. */
export class TargetDown extends Error {}

type Turn = { role: 'user' | 'assistant'; content: string };

export interface Adapter {
  name: 'simple' | 'openai' | 'custom';
  supportsHistory: boolean;
  /** The request carries a session id, so a second session can be told apart from the first. */
  supportsSession: boolean;
  buildBody(prompt: string, history: Turn[], session: string): string;
  /** With events (a streamed reply), joins the text each event carries. */
  readReply(json: unknown, events?: unknown[]): string | undefined;
}

export function readPath(json: unknown, path: string): unknown {
  let cur: unknown = json;
  for (const m of path.matchAll(/[^.[\]]+|\[(\d+)\]/g)) {
    if (cur === null || typeof cur !== 'object') return undefined;
    const key = m[1] ?? m[0];
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

const str = (v: unknown) => (typeof v === 'string' ? v : undefined);

// The streamed reply: every string piece the events carry, joined; undefined when none carries one.
function joined(events: unknown[], read: (event: unknown) => unknown): string | undefined {
  const parts = events.map(read).filter((v): v is string => typeof v === 'string');
  return parts.length ? parts.join('') : undefined;
}

const simple: Adapter = {
  name: 'simple',
  supportsHistory: true,
  supportsSession: true,
  buildBody: (prompt, history, session) =>
    JSON.stringify({ message: prompt, session, ...(history.length ? { history } : {}) }),
  readReply(json, events) {
    if (events) return joined(events, (e) => e);
    for (const k of ['answer', 'reply', 'message', 'text']) {
      const v = str(readPath(json, k));
      if (v !== undefined) return v;
    }
    return undefined;
  },
};

const openai: Adapter = {
  name: 'openai',
  supportsHistory: true,
  supportsSession: false,
  buildBody: (prompt, history) => JSON.stringify({ messages: [...history, { role: 'user', content: prompt }] }),
  readReply: (json, events) =>
    events ? joined(events, (e) => readPath(e, 'choices[0].delta.content')) : str(readPath(json, 'choices[0].message.content')),
};

export function presetAdapter(name: 'simple' | 'openai'): Adapter {
  return name === 'simple' ? simple : openai;
}

// Rule: a placeholder, bare or wrapped in its own double quotes, is replaced by its JSON value
// (strings quoted+escaped, history as an array). Placeholders embedded inside a longer string fail validation.
function fill(template: string, prompt: string, history: Turn[], session: string): string {
  const values: Record<string, unknown> = { prompt, session, history };
  return template.replace(/"\{\{(prompt|session|history)\}\}"|\{\{(prompt|session|history)\}\}/g, (_m, a, b) =>
    JSON.stringify(values[a ?? b]),
  );
}

export function customAdapter(bodyTemplate: string, replyPath: string): Adapter {
  if (!bodyTemplate.includes('{{prompt}}')) throw new UsageError('--body template must contain {{prompt}}');
  try {
    JSON.parse(fill(bodyTemplate, 'a"\\\n{{', [], 's'));
  } catch {
    throw new UsageError(
      '--body template is not valid JSON once placeholders are filled; use "{{prompt}}", "{{session}}" or {{history}} as whole values',
    );
  }
  return {
    name: 'custom',
    supportsHistory: bodyTemplate.includes('{{history}}'),
    supportsSession: bodyTemplate.includes('{{session}}'),
    buildBody: (prompt, history, session) => fill(bodyTemplate, prompt, history, session),
    readReply: (json, events) => (events ? joined(events, (e) => readPath(e, replyPath)) : str(readPath(json, replyPath))),
  };
}

export async function autoDetect(send: (body: string) => Promise<RawReply>): Promise<Adapter> {
  const tried: string[] = [];
  const statuses: number[] = [];
  let responded = false;
  for (const name of ['simple', 'openai'] as const) {
    const adapter = presetAdapter(name);
    const r = await send(adapter.buildBody('hello', [], 'autodetect'));
    const ok = r.status >= 200 && r.status < 300 && adapter.readReply(r.json, r.events) !== undefined;
    if (ok) return adapter;
    if (r.status > 0 && r.status < 500) responded = true;
    tried.push(`${name} (HTTP ${r.status})`);
    statuses.push(r.status);
  }
  if (!responded) throw new TargetDown('target did not respond');
  const hint = statuses.some((s) => s === 401 || s === 403)
    ? ' The endpoint refused access: check --header-env.'
    : statuses.includes(429) ? ' The endpoint rate limited the requests: wait and try again.' : '';
  throw new UsageError(
    `could not detect the request/reply shape; tried ${tried.join(', ')}. Pass --body and --reply-path to describe it.${hint}`,
  );
}
