// The one way the React app talks to the API.
//
// - Every request adds `X-Requested-With: spill-the-tea`. The API refuses writes without it (CSRF
//   defence, WP 2.5, backend/csrf.js): a form on another site can't add custom headers.
// - `credentials: 'same-origin'` sends the session cookie only to our own site.
// - Errors come back as { error, requestId } and never contain details, so we show them as they are.

export class ApiError extends Error {
  constructor(status, body, stepUpRequired = false) {
    super(body?.error || `HTTP ${status}`);
    this.status = status;
    this.requestId = body?.requestId;
    this.stepUpRequired = stepUpRequired; // the server said a fresh authenticator code would fix this
  }
}

// ---------- step-up grace window ("Verified for 5 minutes") ----------
// The server decides (requireRecentMfa in backend/routes/mfa.js) and tells us how long is left in
// the X-Step-Up-Seconds header and in /api/me. We keep that only to skip the code dialog and to show
// the "Verified" chip; if we are wrong, the server answers 403 + X-Step-Up and we ask after all.
let stepUpUntil = 0;
const stepUpListeners = new Set();
export function setStepUpSeconds(seconds) {
  stepUpUntil = seconds > 0 ? Date.now() + seconds * 1000 : 0;
  stepUpListeners.forEach((listener) => listener(stepUpUntil));
}
export const stepUpEndsAt = () => stepUpUntil;
export function onStepUpChange(listener) {
  stepUpListeners.add(listener);
  return () => stepUpListeners.delete(listener);
}
// "Lock now": end the window on the server, so the next account action asks for a code again.
export async function lockStepUp() {
  await api('/mfa/lock', { method: 'POST' });
  setStepUpSeconds(0);
}

export async function api(path, { method = 'GET', body, mfaCode, mfaRemember } = {}) {
  const headers = { 'X-Requested-With': 'spill-the-tea' };
  if (mfaCode) headers['X-MFA-Code'] = mfaCode;
  if (mfaCode && mfaRemember !== undefined) headers['X-MFA-Remember'] = mfaRemember ? '1' : '0';
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const left = res.headers.get('X-Step-Up-Seconds');
  if (left !== null) setStepUpSeconds(Number(left));

  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data, res.headers.get('X-Step-Up') === 'required');
  return data;
}

// Step-up: sensitive changes need an authenticator code in X-MFA-Code, checked on the server.
// The code is typed into the StepUpDialog (views/StepUpDialog.jsx), which runs the request itself so a
// wrong code can be retried in place.
//
//   const result = await apiWithFreshMfa(path, { method: 'POST' }, { title: 'Disable tea_1a2b?' });
//   if (!result) return;   // false = cancelled, nothing was sent
//
// Inside the 5-minute window the request is sent straight away, without the dialog. alwaysAsk: true
// is for credential changes (password), which the server always wants a new code for.
// Returns false if cancelled, otherwise the response body (or true for a 204 with no body).
let openStepUp = null;
export function setStepUpOpener(fn) {
  openStepUp = fn;
}

export async function apiWithFreshMfa(path, options = {}, {
  title = 'Confirm this change', detail, confirmLabel, danger = false, alwaysAsk = false,
} = {}) {
  if (!alwaysAsk && Date.now() < stepUpUntil) {
    try {
      return (await api(path, options)) ?? true;
    } catch (e) {
      if (!e.stepUpRequired) throw e;
      setStepUpSeconds(0); // the window had ended on the server: ask for a code below
    }
  }
  const run = async (mfaCode, mfaRemember) => (await api(path, { ...options, mfaCode, mfaRemember })) ?? true;
  if (openStepUp) return openStepUp({ title, detail, confirmLabel, danger, alwaysAsk, run });

  // Fallback if the dialog isn't on the page (it always is in App.jsx).
  const code = window.prompt('Enter a new 6-digit code from your authenticator app.');
  if (code === null) return false;
  if (!/^[0-9]{6}$/.test(code.trim())) throw new Error('Enter a 6-digit authenticator code.');
  return run(code.trim());
}
