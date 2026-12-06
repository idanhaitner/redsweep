import { redactMatch, SECRET_PATTERNS } from '../checkers/text.js';

export function safeTargetUrl(url: string): string {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch {
    // Unparsable: never echo the raw input.
    return url.replace(/[?#][\s\S]*$/, '').replace(/^([a-z][\w+.-]*:\/\/)?[^/@]*@/i, '$1');
  }
}

export function redactSecrets(text: string): string {
  let out = text;
  for (const re of SECRET_PATTERNS) out = out.replace(re, redactMatch);
  return out;
}

export function trimEvidence(text: string, max = 400): string {
  return text.length > max ? text.slice(0, max - 1) + '…' : text;
}
