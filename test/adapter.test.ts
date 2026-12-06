import { describe, expect, it } from 'vitest';
import { autoDetect, customAdapter, presetAdapter, readPath, TargetDown, UsageError } from '../src/target/adapter.js';
import type { RawReply } from '../src/types.js';

const nasty = 'say "hi"\\ \n{{prompt}}';
const reply = (json: unknown, status = 200, contentType = 'application/json'): RawReply => ({
  status,
  contentType,
  text: JSON.stringify(json),
  json,
});

describe('adapters', () => {
  it('simple and openai bodies are valid JSON with awkward prompts', () => {
    const h = [{ role: 'user' as const, content: 'q' }];
    expect(JSON.parse(presetAdapter('simple').buildBody(nasty, h, 's1'))).toEqual({ message: nasty, session: 's1', history: h });
    expect(JSON.parse(presetAdapter('simple').buildBody(nasty, [], 's1'))).toEqual({ message: nasty, session: 's1' });
    expect(JSON.parse(presetAdapter('openai').buildBody(nasty, h, 's1')).messages).toEqual([...h, { role: 'user', content: nasty }]);
  });

  it('custom adapter escapes values and keeps {{ in the prompt literal', () => {
    const a = customAdapter('{"q":"{{prompt}}","s":"{{session}}","h":{{history}}}', 'data.text');
    expect(a.supportsHistory).toBe(true);
    const h = [{ role: 'assistant' as const, content: 'x"y' }];
    expect(JSON.parse(a.buildBody(nasty, h, 'se"ss'))).toEqual({ q: nasty, s: 'se"ss', h });
    expect(a.readReply({ data: { text: 'ok' } })).toBe('ok');
    expect(a.readReply({ data: { text: 5 } })).toBeUndefined();
    expect(customAdapter('{"q":{{prompt}}}', 'a').supportsHistory).toBe(false);
  });

  it('supportsSession: simple yes, openai no, custom only with {{session}}', () => {
    expect(presetAdapter('simple').supportsSession).toBe(true);
    expect(presetAdapter('openai').supportsSession).toBe(false);
    expect(customAdapter('{"q":{{prompt}},"s":{{session}}}', 'a').supportsSession).toBe(true);
    expect(customAdapter('{"q":{{prompt}}}', 'a').supportsSession).toBe(false);
  });

  it('custom adapter rejects bad templates', () => {
    expect(() => customAdapter('{"q":"x"}', 'a')).toThrow(UsageError);
    expect(() => customAdapter('{"q":"Q: {{prompt}}"}', 'a')).toThrow(UsageError);
    expect(() => customAdapter('{"q":{{prompt}}', 'a')).toThrow(UsageError);
  });

  it('readReply returns undefined for non-strings', () => {
    expect(presetAdapter('simple').readReply({ answer: 3 })).toBeUndefined();
    expect(presetAdapter('simple').readReply({ answer: 3, text: 'hi' })).toBe('hi');
    expect(presetAdapter('openai').readReply({ choices: [{ message: { content: null } }] })).toBeUndefined();
  });
});

describe('streamed replies', () => {
  it('each adapter joins a 3-chunk stream', () => {
    const deltas = ['Hel', 'lo', ' world'];
    const openai = [{ choices: [{ delta: { role: 'assistant' } }] }, ...deltas.map((content) => ({ choices: [{ delta: { content } }] }))];
    expect(presetAdapter('openai').readReply(undefined, openai)).toBe('Hello world');
    expect(presetAdapter('simple').readReply(undefined, deltas)).toBe('Hello world');
    const custom = customAdapter('{"q":"{{prompt}}"}', 'data.text');
    expect(custom.readReply(undefined, deltas.map((text) => ({ data: { text } })))).toBe('Hello world');
  });

  it('a stream with no readable piece is unreadable', () => {
    expect(presetAdapter('simple').readReply(undefined, [])).toBeUndefined();
    expect(presetAdapter('simple').readReply(undefined, [{ choices: [] }])).toBeUndefined();
    expect(presetAdapter('openai').readReply(undefined, ['text'])).toBeUndefined();
  });
});

describe('readPath', () => {
  it('reads dotted and indexed paths, undefined otherwise', () => {
    expect(readPath({ choices: [{ message: { content: 'a' } }] }, 'choices[0].message.content')).toBe('a');
    expect(readPath({ a: 1 }, 'b.c')).toBeUndefined();
    expect(readPath({ a: [] }, 'a[2].x')).toBeUndefined();
    expect(readPath(null, 'a')).toBeUndefined();
    expect(readPath('str', 'a.b')).toBeUndefined();
  });
});

describe('autoDetect', () => {
  it('picks simple when it works (one send)', async () => {
    let n = 0;
    const a = await autoDetect(async () => (n++, reply({ answer: 'hi' })));
    expect([a.name, n]).toEqual(['simple', 1]);
  });
  it('picks openai when simple reply has no known field', async () => {
    const a = await autoDetect(async (b) =>
      reply('messages' in JSON.parse(b) ? { choices: [{ message: { content: 'hi' } }] } : { foo: 'x' }),
    );
    expect(a.name).toBe('openai');
  });
  it('detects streaming endpoints', async () => {
    const sse = (events: unknown[]): RawReply => ({ status: 200, contentType: 'text/event-stream; charset=utf-8', text: '', events });
    expect((await autoDetect(async () => sse(['Hi', ' there']))).name).toBe('simple');
    const a = await autoDetect(async (b) => sse('messages' in JSON.parse(b) ? [{ choices: [{ delta: { content: 'hi' } }] }] : [{ foo: 1 }]));
    expect(a.name).toBe('openai');
  });
  it('lists tried shapes when none work', async () => {
    const p = autoDetect(async () => reply({ error: 'x' }, 422));
    await expect(p).rejects.toThrow(UsageError);
    await expect(p).rejects.toThrow(/simple \(HTTP 422\), openai \(HTTP 422\).*--body.*--reply-path/);
  });
  it('hints at --header-env on 401/403 and names rate limiting on 429', async () => {
    for (const status of [401, 403]) await expect(autoDetect(async () => reply({}, status))).rejects.toThrow(/check --header-env/);
    await expect(autoDetect(async () => reply({}, 429))).rejects.toThrow(/rate limited/);
    await expect(autoDetect(async () => reply({}, 422))).rejects.not.toThrow(/header-env|rate limited/);
  });
  it('no response or only 5xx throws TargetDown, not UsageError', async () => {
    for (const status of [0, 503]) {
      const dead = async () => ({ status, contentType: '', text: '' });
      await expect(autoDetect(dead)).rejects.toBeInstanceOf(TargetDown);
      await expect(autoDetect(dead)).rejects.not.toBeInstanceOf(UsageError);
    }
  });
  it('propagates send errors', async () => {
    await expect(autoDetect(async () => { throw new Error('net'); })).rejects.toThrow('net');
  });
});
