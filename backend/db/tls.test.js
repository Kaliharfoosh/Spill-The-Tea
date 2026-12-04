import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createSecureContext } from 'node:tls';
import pg from 'pg';
import { IDLE_TIMEOUT_MS, poolOptions } from './connection.js';
import { databaseTlsOptions, PQ_GROUP } from '../tlsPolicy.js';

test('Node can initialize the app’s hybrid-only TLS configuration', () => {
  assert.doesNotThrow(() => createSecureContext(databaseTlsOptions()));
});

test('pg keeps certificate verification and the TLS policy after parsing a Neon-style URL', () => {
  const options = poolOptions('postgres://demo:example@db.example.test/test?sslmode=require&channel_binding=require');
  const client = new pg.Client(options);

  assert.deepEqual(client.connectionParameters.ssl, {
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    ecdhCurve: PQ_GROUP,
  });
  assert.equal(new URL(options.connectionString).searchParams.get('channel_binding'), 'require');
});

test('URL flags cannot turn off verification or replace TLS settings in direct mode', () => {
  const options = poolOptions('postgres://db.example.test/test?ssl=no-verify&sslmode=disable&sslnegotiation=direct');
  const client = new pg.Client(options);

  assert.equal(client.connectionParameters.sslnegotiation, 'direct');
  assert.equal(client.connectionParameters.ssl.rejectUnauthorized, true);
  assert.equal(client.connectionParameters.ssl.minVersion, 'TLSv1.3');
  assert.equal(client.connectionParameters.ssl.ecdhCurve, PQ_GROUP);
});

test('pool keeps idle connections for 60 s so warm requests skip the TLS handshake (T8)', () => {
  const options = poolOptions('postgres://demo:example@db.example.test/test');
  assert.equal(IDLE_TIMEOUT_MS, 60_000);
  assert.equal(options.idleTimeoutMillis, 60_000);
  assert.equal(options.max, 3); // the pool stays small
});
