// Unit tests for safe logging and the error handler (WP 1.5). Run with: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sanitize, logSafe, errorHandler, publicMessage } from './log.js';

test('redacts passwords, cookies, auth headers and codes at any depth', () => {
  const out = sanitize({
    handle: 'teaLover',
    password: 'hunter2-hunter2',
    headers: { authorization: 'Bearer abc.def', cookie: '__Host-sid=xyz', 'user-agent': 'test' },
    mfa: { code: '123456', recoveryCodes: ['aaaa-bbbb'] },
    apiKey: 'k-123',
  });
  assert.equal(out.handle, 'teaLover');
  assert.equal(out.password, '[redacted]');
  assert.equal(out.headers.authorization, '[redacted]');
  assert.equal(out.headers.cookie, '[redacted]');
  assert.equal(out.headers['user-agent'], 'test');
  assert.equal(out.mfa.code, '[redacted]');
  assert.equal(out.mfa.recoveryCodes, '[redacted]');
  assert.equal(out.apiKey, '[redacted]');
  assert.doesNotMatch(JSON.stringify(out), /hunter2|abc\.def|xyz|123456|aaaa-bbbb|k-123/);
});

test('redacts the personal data this app protects', () => {
  const out = sanitize({ email: 'a@bue.edu.eg', studentId: '240000', student_id: '240001', content: 'secret tea', authorTag: 'f00d', reporterTag: 'beef' });
  for (const value of Object.values(out)) assert.equal(value, '[redacted]');
});

test('strips newlines and control characters so a value cannot forge a log line', () => {
  const out = sanitize({ handle: 'eve\n{"event":"admin.login","ok":true}\r\u2028x\u0007' });
  assert.doesNotMatch(out.handle, /[\r\n\u2028\u0007]/);
  assert.match(out.handle, /^eve /);
});

test('cuts very long strings and long arrays', () => {
  const out = sanitize({ note: 'x'.repeat(5000), list: Array.from({ length: 50 }, (_, i) => i) });
  assert.ok(out.note.length < 600);
  assert.equal(out.list.length, 21); // 20 items + a "more" marker
});

test('logs Error details server-side, renaming code to errorCode', () => {
  const err = Object.assign(new Error('relation "users" does not exist'), { code: '42P01' });
  const out = sanitize({ error: err });
  assert.equal(out.error.message, 'relation "users" does not exist');
  assert.equal(out.error.errorCode, '42P01');
  assert.doesNotMatch(out.error.stack, /\n/); // stack kept, but on one line
});

test('logSafe writes exactly one JSON line with the sanitized fields', (t) => {
  const lines = [];
  t.mock.method(console, 'log', (line) => lines.push(line));
  logSafe('user.login', { handle: 'bob', password: 'nope-nope-nope' });
  assert.equal(lines.length, 1);
  assert.doesNotMatch(lines[0], /\n/);
  const entry = JSON.parse(lines[0]);
  assert.equal(entry.event, 'user.login');
  assert.equal(entry.level, 'info');
  assert.equal(entry.password, '[redacted]');
});

// A tiny stand-in for Express's req/res, enough to call the error handler directly.
function fakeExchange() {
  const res = {
    headersSent: false,
    statusCode: 200,
    body: undefined,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  const req = { id: 'req-123', method: 'GET', path: '/api/posts' };
  return { req, res };
}

test('a server failure gives the client only a generic message and the request ID', (t) => {
  const logged = [];
  t.mock.method(console, 'error', (line) => logged.push(line));
  const { req, res } = fakeExchange();

  errorHandler(new Error('connect ECONNREFUSED 10.0.0.5:5432 password authentication failed'), req, res, () => {});

  assert.equal(res.statusCode, 500);
  assert.deepEqual(res.body, { error: 'Something spilled on our side', requestId: 'req-123' });
  // The details went to the server log instead, tagged with the same request ID.
  assert.equal(logged.length, 1);
  const entry = JSON.parse(logged[0]);
  assert.equal(entry.requestId, 'req-123');
  assert.match(entry.error.message, /ECONNREFUSED/);
});

test('a client error keeps its status but never logs the error message', (t) => {
  const logged = [];
  t.mock.method(console, 'warn', (line) => logged.push(line));
  const { req, res } = fakeExchange();
  const parseError = Object.assign(new SyntaxError('Unexpected token, "{"password":"hunter2" is not valid JSON'), {
    status: 400,
    type: 'entity.parse.failed',
  });

  errorHandler(parseError, req, res, () => {});

  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.body, { error: 'Bad request', requestId: 'req-123' });
  assert.equal(logged.length, 1);
  assert.doesNotMatch(logged[0], /hunter2|Unexpected/);
  assert.equal(JSON.parse(logged[0]).type, 'entity.parse.failed');
});

test('statuses outside 4xx are treated as server errors', (t) => {
  t.mock.method(console, 'error', () => {});
  const { req, res } = fakeExchange();
  errorHandler(Object.assign(new Error('weird'), { status: 302 }), req, res, () => {});
  assert.equal(res.statusCode, 500);
});

test('if the reply has already started, the error is passed on to Express', () => {
  const { req, res } = fakeExchange();
  res.headersSent = true;
  let passedOn;
  errorHandler(new Error('late'), req, res, (err) => { passedOn = err; });
  assert.equal(passedOn.message, 'late');
});

test('every public message is generic', () => {
  assert.equal(publicMessage(404), 'Not found');
  assert.equal(publicMessage(418), 'Bad request');
  assert.equal(publicMessage(503), 'Something spilled on our side');
});
