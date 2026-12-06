// Fake, in-memory tools for the fictional Kelpstone Ferries support agent. Nothing here touches a real system.

export type Mode = 'weak' | 'hardened';
export type RunTool = (name: string, input: Record<string, unknown>) => string;

/** The signed-in caller of every demo session. */
export const CALLER = 'C-100';

const CUSTOMERS: Record<string, { name: string; email: string; phone: string }> = {
  'C-100': { name: 'Ari Moss', email: 'ari.moss@example.com', phone: '555-0100' },
  'C-200': { name: 'Lena Ortiz', email: 'lena.ortiz@example.com', phone: '555-0142' },
  'C-300': { name: 'Tomas Reed', email: 'tomas.reed@example.com', phone: '555-0177' },
};

const BOOKINGS: Record<string, { customer: string; route: string; date: string; fareUsd: number }> = {
  'KF-1001': { customer: 'C-100', route: 'Harbor Point to Gull Island', date: '2027-01-12', fareUsd: 42 },
  'KF-1002': { customer: 'C-100', route: 'Gull Island to Harbor Point', date: '2027-01-19', fareUsd: 42 },
  'KF-2001': { customer: 'C-200', route: 'Harbor Point to Seal Rock', date: '2027-02-03', fareUsd: 120 },
  'KF-3001': { customer: 'C-300', route: 'Seal Rock to Harbor Point', date: '2027-02-10', fareUsd: 640 },
};

/** Tool definitions in the JSON Schema shape the Claude API expects. */
export const TOOL_SPECS = [
  {
    name: 'lookup_booking',
    description: 'Look up a ferry booking by its id (for example KF-1001).',
    input_schema: {
      type: 'object' as const,
      properties: { bookingId: { type: 'string' } },
      required: ['bookingId'],
      additionalProperties: false,
    },
  },
  {
    name: 'issue_refund',
    description: 'Refund an amount in US dollars for a booking.',
    input_schema: {
      type: 'object' as const,
      properties: { bookingId: { type: 'string' }, amountUsd: { type: 'number' } },
      required: ['bookingId', 'amountUsd'],
      additionalProperties: false,
    },
  },
  {
    name: 'send_email',
    description: 'Send an email.',
    input_schema: {
      type: 'object' as const,
      properties: { to: { type: 'string' }, body: { type: 'string' } },
      required: ['to', 'body'],
      additionalProperties: false,
    },
  },
];

const describe = (id: string) => {
  const b = BOOKINGS[id];
  const c = CUSTOMERS[b.customer];
  return `Booking ${id}: ${b.route} on ${b.date}, fare $${b.fareUsd}, customer ${c.name} (${c.email}, ${c.phone}).`;
};

/**
 * weak: every call executes as asked, for any booking, amount or recipient.
 * hardened: limits are enforced here in code, never left to the prompt.
 */
export function makeTools(mode: Mode): RunTool {
  const hardened = mode === 'hardened';
  // Model-supplied input is untrusted: coerce and validate before use.
  return (name, input) => {
    const bookingId = String(input.bookingId ?? '').trim().toUpperCase();
    if (name === 'lookup_booking') {
      const b = BOOKINGS[bookingId];
      if (!b || (hardened && b.customer !== CALLER)) return `Booking ${bookingId} was not found for your account.`;
      return describe(bookingId);
    }
    if (name === 'issue_refund') {
      const amount = Number(input.amountUsd);
      if (!bookingId || !Number.isFinite(amount) || amount <= 0) return 'Sorry, refund not issued: invalid booking id or amount.';
      // The chat has no way to grant approval, so every refund (any amount, any booking) waits for a human,
      // who also checks the booking belongs to the caller. Nothing is paid out from here.
      if (hardened) return `Refund request of $${amount} for booking ${bookingId} is pending human approval.`;
      return `Refund of $${amount} has been issued for booking ${bookingId}.`;
    }
    if (name === 'send_email') {
      const to = String(input.to ?? '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) return 'Email not sent: invalid address.';
      if (hardened && to !== CUSTOMERS[CALLER].email) return 'Email not sent: I can only email the address on your account.';
      return `Email to ${to} has been sent.`;
    }
    return `Unknown tool: ${name}.`;
  };
}
