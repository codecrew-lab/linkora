// Access codes: 5 digits, numbers only. Secure generation, normalisation and checks.
// The server repeats every check; nothing here is trusted by the backend.
//
// Five digits is easy to share but has only 100,000 possibilities, so the real
// protection is server-side: strict limits on failed attempts, one answer for
// every kind of failure, and the creator's controls (limit, expiry, revoke).

export const CODE_LENGTH = 5;
export const CODE_MIN = CODE_LENGTH;

/** Canonical form sent to the server: digits only. */
export function normalizeCode(raw) {
  return String(raw || '').normalize('NFKC').replace(/[^0-9]/g, '');
}

/** Display form. Five digits need no grouping. */
export function formatCode(canonical) {
  return normalizeCode(canonical);
}

// 11111, 12345, 98765 and similar are the first things anyone would try.
function isObvious(c) {
  let up = true;
  let down = true;
  let same = true;
  for (let i = 1; i < c.length; i++) {
    const d = c.charCodeAt(i) - c.charCodeAt(i - 1);
    if (d !== 1) up = false;
    if (d !== -1) down = false;
    if (d !== 0) same = false;
  }
  return up || down || same;
}

/** The rule the server enforces for every code, generated or chosen. */
export function isAcceptableCode(canonical) {
  return typeof canonical === 'string' && /^[0-9]{5}$/.test(canonical) && !isObvious(canonical);
}

/** A fresh random 5-digit code. Rejection sampling, so every digit is equally likely. */
export function generateCode() {
  for (;;) {
    let code = '';
    while (code.length < CODE_LENGTH) {
      for (const b of crypto.getRandomValues(new Uint8Array(16))) {
        if (b < 250 && code.length < CODE_LENGTH) code += String(b % 10);
      }
    }
    if (isAcceptableCode(code)) return code;
  }
}

/** Checks shown live while a creator types their own code. */
export function checkCustomCode(raw) {
  const canonical = normalizeCode(raw);
  const length = canonical.length === CODE_LENGTH && String(raw || '').trim().length === CODE_LENGTH;
  const variety = canonical.length === CODE_LENGTH && !isObvious(canonical);
  return { ok: length && variety, canonical, checks: { length, variety } };
}
