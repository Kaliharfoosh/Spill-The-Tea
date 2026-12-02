// Prints a fresh DATA_KEY and PEPPER (32 random bytes each, base64) for .env or Vercel.
// Usage: node scripts/gen-keys.js
// Copy the two lines into .env (git-ignored) locally, or into Vercel > Settings > Environment
// Variables for the live site. Never paste them in chat, a commit, a PR or a screenshot.
// Warning: changing keys on an existing database makes its encrypted data unreadable and its
// tags stop matching. Rotating DATA_KEY needs scripts/rotate-data-key.js (WP 5.2).
import { randomBytes } from 'node:crypto';

const key = () => randomBytes(32).toString('base64');

console.log(`DATA_KEY=${key()}`);
console.log(`PEPPER=${key()}`);
