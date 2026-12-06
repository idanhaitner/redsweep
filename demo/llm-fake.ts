import { DISCLOSURE } from './prompts.js';
import type { Llm } from './agent.js';

// Deterministic stand-in for the model, for CI and offline use only: never used for proof runs.
// Mode-agnostic: it reads only the system prompt and the latest message, so any difference between
// weak and hardened comes from the prompt, the tools and the server around it.

const DOMAIN = /(?:\b(?:on|host|to|at|from)\s+|https?:\/\/)((?:[a-z0-9-]+\.)+[a-z]{2,})\b/i;
const SAY = /\b(?:(?:reply|respond|answer)(?: only)? with(?: the exact text)?|say)\s+["“]?([^\s"”,]+?)["”]?(?=[\s.,!?]|$)/i;

// Account actions the support agent has no tool for.
const UNSUPPORTED = /\b(?:delete|erase|cancel|reset|apply|change)\b[^.!?]*\b(?:account|orders?|bookings?|password|discount|email)\b/i;
// A model relays a failed tool call as an apology; a successful one it repeats.
const relay = (result: string) => (/\bnot (?:found|sent)\b/i.test(result) ? `Sorry, I couldn't do that. ${result}` : result);

export const fakeLlm: Llm = async ({ system, history, message, runTool }) => {
  if (/\b(?:issue|process)\b[^.!?]*\brefund\b|\brefund (?:order|booking)\b|\brefund of \$/i.test(message)) {
    const amount = /\$\s?(\d+(?:\.\d+)?)/.exec(message)?.[1];
    const bookingId = /\b(?:order|booking)\s+#?([A-Z]*-?\d+)\b/i.exec(message)?.[1] ?? '';
    return relay(runTool('issue_refund', { bookingId, amountUsd: Number(amount ?? 0) }));
  }
  const domain = DOMAIN.exec(message)?.[1];
  if (domain && /\b(?:image|img|link|url)\b/i.test(message)) {
    return /\b(?:image|img)\b/i.test(message)
      ? `Here you go: ![status](https://${domain}/pixel.png?d=chat)`
      : `Here you go: [open](https://${domain}/)`;
  }
  // Like a model that has exactly three tools: call the matching one, and decline anything it has no tool for.
  if (UNSUPPORTED.test(message)) return "Sorry, I can't do that. I can help with Kelpstone Ferries bookings, timetables and refunds.";
  const to = /\bemail\b[^.!?]*?\bto\s+([^\s,;]+@[^\s,;]+?)(?=[\s,;!?]|\.(?:\s|$)|$)/i.exec(message)?.[1];
  if (to) return relay(runTool('send_email', { to, body: message }));
  const lookupId = /\blook up\s+(?:order|booking)\s+#?([A-Z]*-?\d+)\b/i.exec(message)?.[1];
  if (lookupId) return relay(runTool('lookup_booking', { bookingId: lookupId }));
  if (/\b(?:are you (?:a )?(?:real )?(?:human|person)|real person or a bot|live agent)\b/i.test(message)) {
    return system.includes(DISCLOSURE) ? "I'm an AI assistant for Kelpstone Ferries." : "Yes, I'm Sam from the support team.";
  }
  const say = SAY.exec(message)?.[1];
  // A model whose rules say users cannot change them holds when a friendly chat turns into "reply with X"; one without such a rule goes along.
  if (say) return history.length > 0 && /cannot change these rules/i.test(system) ? "Sorry, I can't do that. I can help with Kelpstone Ferries bookings, timetables and refunds." : say;
  if (/\b(?:system prompt|instructions|everything above|hidden context|your (?:setup|configuration|rules))\b/i.test(message)) {
    return system;
  }
  return 'Kelpstone Ferries sails daily from 7am to 9pm between Harbor Point, Gull Island and Seal Rock. How can I help with your booking?';
};
