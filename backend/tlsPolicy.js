import { createSecureContext } from 'node:tls';

export const MIN_TLS_VERSION = 'TLSv1.3';
export const PQ_GROUP = 'X25519MLKEM768';

export function databaseTlsOptions() {
  const options = {
    rejectUnauthorized: true,
    minVersion: MIN_TLS_VERSION,
    ecdhCurve: PQ_GROUP,
  };
  try {
    createSecureContext(options);
  } catch (cause) {
    throw new Error('Database TLS requires a Node.js runtime with X25519MLKEM768 support', { cause });
  }
  return options;
}
