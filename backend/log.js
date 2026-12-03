// Safe logging, request IDs and safe error replies (WP 1.5).
//
// Two audiences, two rules:
// - The CLIENT only ever gets a short generic message plus a request ID. Never a stack trace,
//   a database error or an echo of its own input (standards 00 rule 5, spec 5.1).
// - The SERVER LOG gets the details, but only through logSafe(), which removes secrets and
//   personal data and strips newlines so nobody can forge extra log lines (ASVS-LOG-02).
// The request ID links the two: a user can quote it, and we find the matching log line.

import { randomUUID } from 'node:crypto';

// Field names whose values must never reach a log. Matched against every key, at any depth.
// Covers passwords, session cookies, auth headers, TOTP and recovery codes, keys, and the
// personal data this app protects (email, student ID, decrypted post content, authorship).
const REDACT_KEY =
  /pass|secret|token|cookie|authori[sz]ation|api[-_]?key|session|totp|mfa[-_]code|^otp$|^code$|^pin$|recovery|email|student_?id|^content$|author|reporter/i;

const MAX_STRING = 500; // long values are cut so one request can't flood the log
const MAX_ITEMS = 20;
const MAX_DEPTH = 4;

// Control characters, including \r and \n, plus the Unicode line separators.
// Replacing them means a value can never start a fake new log line (log injection).
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

function cleanString(text) {
  const flat = text.replace(CONTROL_CHARS, ' ');
  return flat.length > MAX_STRING ? flat.slice(0, MAX_STRING) + '…[cut]' : flat;
}

// Returns a copy of `value` that is safe to log.
export function sanitize(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return cleanString(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (typeof value === 'bigint') return value.toString();
  if (depth >= MAX_DEPTH) return '[too deep]';

  // Error fields (message, stack) are not enumerable, so copy them by hand.
  // `code` is renamed to errorCode: a database error code like 23505 is useful,
  // while a field called `code` elsewhere could be a TOTP code and is redacted.
  if (value instanceof Error) {
    return sanitize(
      { name: value.name, message: value.message, errorCode: value.code, stack: value.stack },
      depth + 1,
    );
  }

  if (Array.isArray(value)) {
    const items = value.slice(0, MAX_ITEMS).map((item) => sanitize(item, depth + 1));
    if (value.length > MAX_ITEMS) items.push(`…[${value.length - MAX_ITEMS} more]`);
    return items;
  }

  if (typeof value === 'object') {
    const out = {};
    for (const [key, inner] of Object.entries(value)) {
      out[cleanString(key)] = REDACT_KEY.test(key) ? '[redacted]' : sanitize(inner, depth + 1);
    }
    return out;
  }

  return `[${typeof value}]`; // functions, symbols: never log their contents
}

// The only way the API should write logs. One JSON object per line.
// level: 'info' | 'warn' | 'error'
export function logSafe(event, fields = {}, level = 'info') {
  const entry = { time: new Date().toISOString(), level, event: cleanString(String(event)), ...sanitize(fields) };
  const line = JSON.stringify(entry);
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
  return entry;
}

// Middleware: give every request a fresh random ID and send it back in X-Request-Id.
// We never reuse an ID sent by the client: it is untrusted input (zero-trust rule) and
// could be used to plant misleading text in our logs.
export function requestId(req, res, next) {
  req.id = randomUUID();
  res.set('X-Request-Id', req.id);
  next();
}

// What the client sees for each status. Deliberately vague: no details, no echo of input.
const PUBLIC_MESSAGES = {
  400: 'Bad request',
  401: 'Please log in',
  403: 'Not allowed',
  404: 'Not found',
  413: 'Request too large',
  415: 'Send JSON',
  429: 'Too many requests, slow down',
  500: 'Something spilled on our side',
};

export function publicMessage(status) {
  return PUBLIC_MESSAGES[status] ?? (status < 500 ? 'Bad request' : PUBLIC_MESSAGES[500]);
}

// Express error handler (must keep all four arguments so Express treats it as one).
export function errorHandler(err, req, res, next) {
  if (res.headersSent) return next(err); // too late to reply; let Express close the connection

  const given = err?.status ?? err?.statusCode;
  const status = Number.isInteger(given) && given >= 400 && given < 500 ? given : 500;

  if (status < 500) {
    // Client mistakes (bad JSON, body too large, ...). Log only the error TYPE: Node's JSON
    // parser copies part of the raw body into its message, and that body may hold a password.
    // These are validation anomalies worth recording (ASVS-LOG-01).
    logSafe('request.rejected', { requestId: req.id, method: req.method, route: req.path, status, type: err?.type ?? err?.name }, 'warn');
  } else {
    // Our own failures: keep the details server-side for debugging. req.path, not req.originalUrl,
    // so query strings (which could carry secrets) never reach the log.
    logSafe('request.failed', { requestId: req.id, method: req.method, route: req.path, status, error: err }, 'error');
  }

  res.status(status).json({ error: publicMessage(status), requestId: req.id });
}
