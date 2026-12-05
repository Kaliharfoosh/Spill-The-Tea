// Doxxing guard: a cup may talk about people, but never carry their contact details or ids.
// Spill The Tea's community rules say "No doxxing or personal info about anyone"; this enforces it on
// the server, before anything is encrypted or stored, for new cups and for edits.
//
// It looks for things that point to one real person on their own:
//   phone numbers (Egyptian mobiles and landlines, and any international number),
//   email addresses, Egyptian national ID numbers (14 digits), BUE-style student IDs (6 digits from 2),
//   social media handles (@name) and links to social media profiles.
//
// Rules for this check:
// - The text is normalised first, so Arabic-Indic digits (٠١٢…) and numbers split by spaces, dots,
//   dashes or brackets ("010 1234 5678") are still caught.
// - The refusal names the KIND of detail found, never the value, and the log line holds only the kinds
//   and the request id: the cup text itself is never logged (threat I3).
// - It's a pattern check, not a guarantee. A determined writer can spell a number out in words or
//   describe someone without any id; reports and Moderators (drain) handle what this can't.

import { logSafe } from './log.js';

const ARABIC_DIGITS = /[٠-٩۰-۹]/g;
const toAsciiDigits = (text) =>
  text.replace(ARABIC_DIGITS, (d) => String((d.charCodeAt(0) & 0xf) % 10));

const EMAIL = /[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/gi;
const PROFILE_LINK = /\b(?:instagram\.com|facebook\.com|fb\.com|tiktok\.com|twitter\.com|x\.com|snapchat\.com|linkedin\.com|t\.me|wa\.me)\/[^\s]+/gi;
const HANDLE = /(?:^|[^\w@])@([a-z0-9._]{3,30})\b/gi;
// A run of digits that may be broken up by spaces, dots, dashes or brackets, with an optional "+".
const DIGIT_RUN = /\+?\(?\d[\d\s\-.()]*\d/g;

// What each run of digits looks like once the separators are gone.
function classifyDigits(run) {
  const plus = run.trim().startsWith('+');
  const digits = run.replace(/\D/g, '');
  if (/^(?:20|0020)?0?1[0125]\d{8}$/.test(digits)) return 'phone number'; // Egyptian mobile
  if (/^(?:20|0020)?0?[2-9]\d{7,8}$/.test(digits) && /^(?:0|20|0020)/.test(digits)) return 'phone number'; // landline
  if (plus && digits.length >= 8 && digits.length <= 15) return 'phone number'; // international
  if (/^[23]\d{13}$/.test(digits)) return 'national ID number';
  if (/^2\d{5}$/.test(digits)) return 'student ID';
  return null;
}

// The kinds of personal detail found in the text, in a fixed order, without repeats. Empty = fine.
export function findPersonalData(text) {
  const found = new Set();
  let rest = toAsciiDigits(String(text ?? ''));

  if (rest.search(EMAIL) !== -1) found.add('email address');
  rest = rest.replace(EMAIL, ' '); // so an email's "@" and digits aren't counted again below
  if (rest.search(PROFILE_LINK) !== -1) found.add('social media profile link');
  rest = rest.replace(PROFILE_LINK, ' ');
  for (const m of rest.matchAll(HANDLE)) if (!/^\d+$/.test(m[1])) found.add('social media handle');
  for (const m of rest.matchAll(DIGIT_RUN)) {
    const kind = classifyDigits(m[0]);
    if (kind) found.add(kind);
  }

  const ORDER = ['phone number', 'email address', 'national ID number', 'student ID', 'social media handle', 'social media profile link'];
  return ORDER.filter((k) => found.has(k));
}

// "a phone number and an email address"
function describe(kinds) {
  const withArticle = kinds.map((k) => `${/^[aeiou]/.test(k) ? 'an' : 'a'} ${k}`);
  return withArticle.length === 1 ? withArticle[0] : `${withArticle.slice(0, -1).join(', ')} and ${withArticle.at(-1)}`;
}

// Middleware for the cup routes, after validate(): refuses the request with 400 if the cup text holds
// personal details. Nothing is encrypted, stored or echoed back.
export function blockPersonalData(req, res, next) {
  const kinds = findPersonalData(req.valid?.body?.content);
  if (kinds.length === 0) return next();
  logSafe('cup.personal-data-blocked', { requestId: req.id, kinds }, 'warn');
  res.status(400).json({
    error: `This cup looks like it contains ${describe(kinds)}. Spill The Tea doesn't allow anyone's personal details (doxxing): remove them and try again.`,
    requestId: req.id,
  });
}
