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

export async function api(path, { method = 'GET', body } = {}) {
  const headers = { 'X-Requested-With': 'spill-the-tea' };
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
