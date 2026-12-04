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

// Invisible direction OVERRIDES and isolates (U+202A-202E, U+2066-2069). Arabic and mixed
// Arabic/English text never needs them: the browser lays out each line by itself (dir="auto" in the
// app). They can make a cup SHOW different words from what is stored, e.g. reversed letters to slip a
// name or slur past a Moderator ("Trojan Source" style spoofing). The ordinary marks a keyboard may add
// (U+200E LRM, U+200F RLM, U+061C ALM) are allowed.
const BIDI_OVERRIDES = /[‪-‮⁦-⁩]/;

// Text a person writes. Trimmed, at least one real character, at most `max` characters. Any script
// is fine (Arabic, English, emoji ...).
const text = (max) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((value) => !BAD_CONTROL_CHARS.test(value), { message: 'Contains control characters' })
    .refine((value) => !BIDI_OVERRIDES.test(value), { message: 'Contains hidden direction characters' });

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
// A new cup publishes immediately. The server supplies its status, ownership tag and pseudonym.
export const CUP_MAX_LENGTH = 1000;
export const createCup = z.strictObject({ content: text(CUP_MAX_LENGTH) });
export const editCup = z.strictObject({ content: text(CUP_MAX_LENGTH) });

// Reactions: hot ☕, cold 🧊, more 🫖.
export const reaction = z.strictObject({ kind: z.enum(['hot', 'cold', 'more']) });

// Verifier verdicts.
export const verdict = z.strictObject({ verdict: z.enum(['steeped', 'weak']) });

// Admin changes someone's role (WP 2.4). Only the six real roles; there is no role called "unmask".
export const roleChange = z.strictObject({ role: z.enum([...ROLES]) });

// ---- Accounts (WP 2.1) ---------------------------------------------------------------------------

// Admin login. Passwords are NOT trimmed (a space can be part of a passphrase) and are capped at 256
// characters here only to stop huge bodies; the real 12-64 character rule is in backend/passwords.js.
const password = z.string().min(1).max(256);
export const adminLogin = z.strictObject({
  username: z.string().trim().toLowerCase().min(1).max(32),
  password,
});

// Admin changes their own password: the current one proves it is really them.
export const passwordChange = z.strictObject({ currentPassword: password, newPassword: password });

// What Google sends back to /api/auth/google/callback. Google adds a few extra fields of its own
// (scope, authuser, prompt, hd, iss), so they are listed; anything else is still refused.
const short = (max) => z.string().max(max).optional();
export const googleCallback = z.strictObject({
  code: short(2048),
  state: short(256),
  error: short(64),
  scope: short(512),
  authuser: short(8),
  prompt: short(32),
  hd: short(255),
  iss: short(128),
});

// "About you" (WP 2.1, Law 151/2020). Birth year is required, only to enforce the 18+ rule.
// Faculty, year and gender are asked ONLY if the student ticks the (unticked by default) box to be
// included in anonymised campus stats, and must be absent otherwise. Moaaz may regroup these lists
// for k-anonymity (WP 4.1); the stored values never leave the database un-anonymised.
export const FACULTIES = [
  'engineering', 'computer-science', 'business', 'economics-political-science', 'mass-communication',
  'pharmacy', 'dentistry', 'nursing', 'arts-humanities', 'law', 'other',
];
export const STUDY_YEARS = ['foundation', 'y1', 'y2', 'y3', 'y4', 'y5'];
export const GENDERS = ['female', 'male', 'prefer-not-to-say'];

const statsFields = {
  faculty: z.enum(FACULTIES).optional(),
  studyYear: z.enum(STUDY_YEARS).optional(),
  gender: z.enum(GENDERS).optional(),
};
// With consent all three are needed; without it none may be sent (we don't keep what we don't need).
const consentRule = (value, ctx) => {
  const given = ['faculty', 'studyYear', 'gender'].filter((f) => value[f] !== undefined);
  if (value.statsConsent ? given.length !== 3 : given.length !== 0) {
    ctx.addIssue({ code: 'custom', path: ['statsConsent'], message: 'Stats fields only with consent, and then all three' });
  }
};

export const aboutYou = z
  .strictObject({
    birthYear: z.number().int().min(1900).max(new Date().getFullYear()),
    statsConsent: z.boolean(),
    ...statsFields,
  })
  .superRefine(consentRule);

// Settings: opt in later, or withdraw (which erases the three fields).
export const statsChoice = z.strictObject({ statsConsent: z.boolean(), ...statsFields }).superRefine(consentRule);

// A Moderator promotes a Sipper to Witness by their handle (WP 2.2). Handles are the random or chosen
// usernames shown in the app; never an email or a Google id.
export const handle = z.string().trim().toLowerCase().regex(/^[a-z0-9_]{3,32}$/);
export const roleTarget = z.strictObject({ handle });

// ---- Admin (WP 2.4) ------------------------------------------------------------------------------

// A role in a URL, for role-wide runbook tools like /api/admin/roles/moderator/revoke-sessions (WP 5.2).
export const roleParams = z.strictObject({ role: z.enum([...ROLES]) });

// The audit log page: GET /api/admin/audit?action=role.changed&before=120&limit=50. Query strings are
// always text. The action must also be on the list in backend/audit.js (checked by the route).
export const auditQuery = z.strictObject({
  action: z.string().max(64).regex(/^[a-z]+(\.[a-z]+)*$/).optional(),
  before: id.optional(),
  limit: z.string().regex(/^[1-9][0-9]{0,2}$/).transform(Number).pipe(z.number().max(200)).optional(),
});

// ---- MFA (WP 3.1) --------------------------------------------------------------------------------

// A TOTP code: exactly 6 digits. Kept as text, so a leading 0 is never lost.
export const mfaCode = z.strictObject({ code: z.string().regex(/^[0-9]{6}$/) });

export const mfaLoginCode = z.strictObject({ code: z.string().regex(/^(?:[0-9]{6}|[a-fA-F0-9]{32})$/) });
