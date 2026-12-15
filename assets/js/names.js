// Display-name validation. Repeated on the server.

export const NAME_MIN = 2;
export const NAME_MAX = 32;

// Names that could be mistaken for LINKORA itself or for a role label in the interface.
const RESERVED_EXACT = [
  'system', 'admin', 'administrator', 'support', 'moderator', 'security', 'official',
  'staff', 'owner', 'creator', 'helpdesk', 'root', 'bot', 'you', 'everyone',
];
const RESERVED_CONTAINS = ['linkora'];

// Fold look-alikes so "L1NK0RA" and "Lіnkora" style spellings are caught too.
const LOOKALIKE = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's', '!': 'i' };

function fold(value) {
  return value
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[013457@$!]/g, (c) => LOOKALIKE[c])
    .replace(/[^a-z]/g, '');
}

/** Username for an account: 3 to 20 characters, lower-case letters, digits, dot and underscore. */
export function validateUsername(raw) {
  const value = String(raw || '').normalize('NFKC').trim().toLowerCase();
  if (!value) return { ok: false, error: 'Choose a username.' };
  if (value.length < 3) return { ok: false, error: 'Use at least 3 characters.' };
  if (value.length > 20) return { ok: false, error: 'Keep it to 20 characters or fewer.' };
  if (!/^[a-z0-9][a-z0-9._]*$/.test(value)) return { ok: false, error: 'Use letters, numbers, dots and underscores only, starting with a letter or number.' };
  const folded = fold(value);
  if (RESERVED_EXACT.includes(folded) || RESERVED_CONTAINS.some((w) => folded.includes(w))) return { ok: false, error: 'That username is reserved. Please choose another.' };
  return { ok: true, value };
}

/** Returns { ok: true, value } or { ok: false, error }. */
export function validateName(raw) {
  const value = String(raw || '').normalize('NFKC').replace(/\s+/g, ' ').trim();
  const length = [...value].length;

  if (length === 0) return { ok: false, error: 'Enter the name you want to be known by.' };
  if (length < NAME_MIN) return { ok: false, error: `Use at least ${NAME_MIN} characters.` };
  if (length > NAME_MAX) return { ok: false, error: `Keep it to ${NAME_MAX} characters or fewer.` };
  if (!/^[\p{L}\p{N}][\p{L}\p{M}\p{N} .'’_-]*$/u.test(value)) {
    return { ok: false, error: 'Use letters, numbers, spaces and . - _ \' only, starting with a letter or number.' };
  }

  const folded = fold(value);
  if (RESERVED_EXACT.includes(folded) || RESERVED_CONTAINS.some((w) => folded.includes(w))) {
    return { ok: false, error: 'That name is reserved. Please choose another.' };
  }
  return { ok: true, value };
}
