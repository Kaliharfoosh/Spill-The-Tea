// The one way the React app talks to the API.
//
// - Every request adds `X-Requested-With: spill-the-tea`. The API refuses writes without it (CSRF
//   defence, WP 2.5, backend/csrf.js): a form on another site can't add custom headers.
// - `credentials: 'same-origin'` sends the session cookie only to our own site.
// - Errors come back as { error, requestId } and never contain details, so we show them as they are.

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error || `HTTP ${status}`);
    this.status = status;
    this.requestId = body?.requestId;
  }
}

export async function api(path, { method = 'GET', body, mfaCode } = {}) {
  const headers = { 'X-Requested-With': 'spill-the-tea' };
  if (mfaCode) headers['X-MFA-Code'] = mfaCode;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

// Step-up (sensitive changes need a fresh TOTP code, checked on the server by requireFreshMfa).
// Returns the code, or null if the person pressed Cancel.
export function askFreshMfaCode() {
  const code = window.prompt('Enter a new 6-digit code from your authenticator app.');
  if (code === null) return null;
  if (!/^[0-9]{6}$/.test(code.trim())) throw new Error('Enter a 6-digit authenticator code.');
  return code.trim();
}

export async function apiWithFreshMfa(path, options) {
  const code = askFreshMfaCode();
  if (code === null) return false;
  await api(path, { ...options, mfaCode: code });
  return true;
}
