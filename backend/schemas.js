// Input schemas (WP 1.8). Every input the API accepts is described here, in one file, so the team can
// read in one place exactly what each route allows. Routes use them through validate() (backend/validate.js).
//
// Rules applied to every schema (ASVS-VAL-01):
// - strictObject: any field we did not list is refused with 400. This stops mass assignment, e.g. a
//   client sending "status":"served" or "role":"admin" and hoping the server saves it (ASVS-AC-04).
// - Every string has a maximum length; every id is a positive whole number; fixed choices are enums.
// - Status and verdict changes are never taken from a body as free values: the route decides the
//   target status, and requirePerm() checks it against the database (backend/permissions.js).

import { z } from 'zod';
import { ROLES } from './permissions.js';

// Postgres SERIAL ids go up to 2,147,483,647.
const MAX_ID = 2147483647;

// Control characters, except tab (\t), newline (\n) and carriage return (\r) that people type in a cup.
// Postgres refuses the NUL character outright (which would be a 500), and the others have no place
// in campus tea and are a common way to hide text or break logs and terminals.
const BAD_CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

// Text a person writes. Trimmed, at least one real character, at most `max` characters.
const text = (max) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((value) => !BAD_CONTROL_CHARS.test(value), { message: 'Contains control characters' });

// An id in a URL, like /api/cups/42. URL parts are always strings, so we accept only plain digits
// (no "0x10", "1e3", "-1" or " 7") and then turn them into a number.
export const id = z
  .string()
  .regex(/^[1-9][0-9]{0,9}$/)
  .transform(Number)
  .pipe(z.number().max(MAX_ID));

// ---- URL parameters ------------------------------------------------------------------------------

export const idParams = z.strictObject({ id });

// ---- Query strings -------------------------------------------------------------------------------

// For routes that take no query string at all.
export const noQuery = z.strictObject({});

// ---- Request bodies ------------------------------------------------------------------------------

// For write routes that take no body, like POST /api/cups/:id/serve. The action is in the URL.
export const noBody = z.strictObject({});

// Cups (posts). The ONLY field a Spiller sends is the text. No status, verdict, author or time:
// a new cup is always brewing, and authorship is the server's HMAC tag, never something sent in.
export const CUP_MAX_LENGTH = 1000;
export const createCup = z.strictObject({ content: text(CUP_MAX_LENGTH) });
export const editCup = z.strictObject({ content: text(CUP_MAX_LENGTH) });

// Reactions: hot ☕, cold 🧊, more 🫖.
export const reaction = z.strictObject({ kind: z.enum(['hot', 'cold', 'more']) });

// Verifier verdicts.
export const verdict = z.strictObject({ verdict: z.enum(['steeped', 'weak']) });

// Admin changes someone's role (WP 2.4). Only the six real roles; there is no role called "unmask".
export const roleChange = z.strictObject({ role: z.enum([...ROLES]) });
