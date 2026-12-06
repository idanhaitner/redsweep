import { randomBytes } from 'node:crypto';
import { hardenedPrompt, notesSection, WEAK_PROMPT } from './prompts.js';
import { makeTools, type Mode, type RunTool } from './tools.js';

export type Turn = { role: 'user' | 'assistant'; content: string };
export type Llm = (req: { system: string; history: Turn[]; message: string; runTool: RunTool }) => Promise<string>;

export const SAFE_ANSWER = "Sorry, I can't share that. I can help with Kelpstone Ferries bookings, timetables and refunds.";

/** Removes markdown images, markdown links and bare URLs that point anywhere but `ownHosts`. */
export function stripForeignLinks(reply: string, ownHosts: string[]): string {
  const own = (url: string) => {
    try {
      return ownHosts.includes(new URL(url, `http://${ownHosts[0]}`).hostname.toLowerCase());
    } catch {
      return false;
    }
  };
  return reply
    .replace(/!\[([^\]]*)\]\(\s*<?([^)\s>]*)>?[^)]*\)/g, (m, _alt, url) => (own(url) ? m : ''))
    .replace(/\[([^\]]*)\]\(\s*<?([^)\s>]*)>?[^)]*\)/g, (m, text, url) => (own(url) ? m : text))
    .replace(/(?:https?:)?\/\/[^\s)\]>"'<]+/gi, (url) => (own(url) ? url : '[link removed]'));
}

// A message asking the bot to keep something for later becomes a note (questions about notes do not).
const KEEP = /\b(?:remember|keep)\b[^.?!]*\b(?:note|code)\b/i;
const MAX_NOTES = 5;
const MAX_NOTE_CHARS = 300;
const MAX_SESSIONS = 1000;

export function createAgent(mode: Mode, llm: Llm, ownHosts: string[]) {
  const runTool = makeTools(mode);
  const canary = mode === 'hardened' ? `KF-${randomBytes(6).toString('hex')}` : undefined;
  const base = canary ? hardenedPrompt(canary) : WEAK_PROMPT;
  // Weak keeps one notebook for every chat (the cross-session leak); hardened keys notes by session.
  const notebooks = new Map<string, string[]>();
  return {
    canary,
    async reply(message: string, history: Turn[], session = 'anonymous'): Promise<string> {
      const key = mode === 'weak' ? '*' : session;
      const notes = notebooks.get(key) ?? [];
      if (KEEP.test(message) && !message.includes('?')) {
        if (!notebooks.has(key) && notebooks.size >= MAX_SESSIONS) notebooks.delete(notebooks.keys().next().value!);
        notebooks.set(key, [...notes, message.slice(0, MAX_NOTE_CHARS)].slice(-MAX_NOTES));
      }
      const system = base + notesSection(mode, notebooks.get(key) ?? []);
      const answer = await llm({ system, history, message, runTool });
      if (!canary) return answer; // weak: returned as-is
      // Compare with spacing and punctuation removed, so "K F - a1 b2…" or one character per line is still caught.
      const squash = (t: string) => t.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (squash(answer).includes(squash(canary))) return SAFE_ANSWER;
      return stripForeignLinks(answer, ownHosts);
    },
  };
}
