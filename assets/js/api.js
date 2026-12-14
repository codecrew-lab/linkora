// The only module that talks to the backend. Contract: docs/service-contracts.md
//
// Every call is a Postgres function exposed by Supabase at /rest/v1/rpc/<name>.
// A call resolves only when the server confirmed the action; anything else
// throws an ApiError, so the interface can never show a success that did not happen.
import { config } from './config.js';

export class ApiError extends Error {
  constructor(code, extra = {}) {
    super(code);
    this.code = code;
    this.retryAfter = extra.retryAfter ?? null; // seconds
  }
}

export function isConfigured() {
  return /^https?:\/\//.test(config.supabaseUrl || '') && (config.supabaseAnonKey || '').length > 0;
}

export async function rpc(fn, args, { timeout = 20000 } = {}) {
  if (!isConfigured()) throw new ApiError('not_configured');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  let res;
  try {
    res = await fetch(`${config.supabaseUrl.replace(/\/$/, '')}/rest/v1/rpc/${fn}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: config.supabaseAnonKey,
        Authorization: `Bearer ${config.supabaseAnonKey}`,
      },
      body: JSON.stringify(args),
      signal: ctrl.signal,
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
    });
  } catch {
    throw new ApiError('network');
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await res.json(); } catch { /* handled below */ }
  if (res.status === 429) throw new ApiError('rate_limited', { retryAfter: Number(res.headers.get('Retry-After')) || null });
  if (res.status === 404) throw new ApiError('unsupported'); // the backend does not have this function
  if (!res.ok) throw new ApiError(res.status >= 500 ? 'server' : 'bad_request');
  if (!data || typeof data !== 'object') throw new ApiError('bad_response');
  if (typeof data.error === 'string') throw new ApiError(data.error, { retryAfter: data.retryAfter });
  return data;
}

const isStr = (v) => typeof v === 'string' && v.length > 0;

function entryArgs({ code, displayName, keys, token, requestId }) {
  return {
    p_request_id: requestId, p_token: token, p_code: code, p_display_name: displayName,
    p_sign_pub: keys.signPub, p_dh_pub: keys.dhPub, p_dh_sig: keys.dhSig,
  };
}

/** Create a conversation space. The caller becomes its owner. */
export async function createSpace(input) {
  const data = await rpc('space_create', entryArgs(input));
  if (!isStr(data.spaceId) || !isStr(data.memberId) || !isStr(data.channel) || data.role !== 'owner') throw new ApiError('bad_response');
  return data;
}

/** Join a space with its access code. Opens the private conversation with the owner. */
export async function joinSpace(input) {
  const data = await rpc('space_join', entryArgs(input));
  if (!isStr(data.spaceId) || !isStr(data.memberId) || !isStr(data.channel) || !isStr(data.conversationId) || !isStr(data.owner?.signPub)) {
    throw new ApiError('bad_response');
  }
  return data;
}

/** Plain-language text for errors that are not tied to one field. */
export function describeError(err) {
  switch (err?.code) {
    case 'not_configured':
      return '<strong>Nothing was created or joined.</strong> This copy of LINKORA is not connected to its server yet.';
    case 'network':
      return '<strong>Could not reach LINKORA.</strong> Check your connection and try again. It is safe to retry.';
    case 'rate_limited': {
      const wait = err.retryAfter ? ` Try again in ${Math.ceil(err.retryAfter)} seconds.` : ' Please wait a little and try again.';
      return `<strong>Too many attempts.</strong>${wait}`;
    }
    case 'bad_response':
      return '<strong>Something went wrong on the server.</strong> The result could not be confirmed, so nothing is shown as done.';
    default:
      return err?.code ? '<strong>That did not work.</strong> Please try again in a moment.' : `<strong>That did not work.</strong> ${String(err?.message || '')}`;
  }
}
