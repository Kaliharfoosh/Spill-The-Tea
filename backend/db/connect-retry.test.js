// getDb() must not remember a failed start (incident 3 Dec 2026: after the v8 migration had finished,
// Vercel instances that had failed the schema check once kept answering 500 for ~90 s).
//
// The database URL points at a port where nothing listens, so every connection attempt fails fast.
// It never touches Neon or ./.pglite. node --test runs each test file in its own process, so changing
// DATABASE_URL here can't affect any other test.
import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.DATABASE_URL = 'postgres://nobody:nothing@127.0.0.1:1/none';
const { getDb } = await import('./connection.js');

test('calls made while a connection is starting share that one attempt', async () => {
  const first = getDb();
  const second = getDb();
  assert.equal(first, second); // no stampede of parallel connection attempts
  await assert.rejects(first);
});

test('after a failed start, the next call tries again instead of repeating the old error', async () => {
  let firstError;
  await assert.rejects(getDb(), (err) => { firstError = err; return true; });

  let secondError;
  await assert.rejects(getDb(), (err) => { secondError = err; return true; });

  // Before the fix, getDb() handed back the same rejected promise, so this was the very same error
  // object forever. A different object proves connect() really ran again.
  assert.notEqual(secondError, firstError);
});
