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

// Step-up: sensitive changes need a fresh TOTP code in X-MFA-Code, checked on the server by
// requireFreshMfa. The code is typed into the StepUpDialog (views/StepUpDialog.jsx), which runs the
// request itself so a wrong code can be retried in place.
//
//   const result = await apiWithFreshMfa(path, { method: 'POST' }, { title: 'Disable tea_1a2b?' });
//   if (!result) return;   // false = cancelled, nothing was sent
//
// Returns false if cancelled, otherwise the response body (or true for a 204 with no body).
let openStepUp = null;
export function setStepUpOpener(fn) {
  openStepUp = fn;
}

export async function apiWithFreshMfa(path, options = {}, { title = 'Confirm this change', detail, confirmLabel, danger = false } = {}) {
  const run = async (mfaCode) => (await api(path, { ...options, mfaCode })) ?? true;
  if (openStepUp) return openStepUp({ title, detail, confirmLabel, danger, run });

  // Fallback if the dialog isn't on the page (it always is in App.jsx).
  const code = window.prompt('Enter a new 6-digit code from your authenticator app.');
  if (code === null) return false;
  if (!/^[0-9]{6}$/.test(code.trim())) throw new Error('Enter a 6-digit authenticator code.');
  return run(code.trim());
}
