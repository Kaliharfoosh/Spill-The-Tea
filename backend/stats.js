// Campus stats (WP 4.2): load the anonymised CSV into campus_stats, and read it back for the page.
//
// The pipeline (docs/security-architecture.svg, steps 4-5):
//   Admin export (WP 4.4, real data, git-ignored)
//     -> python analytics/k_anonymity.py export.csv --k 5 --out stats_anonymised.csv   (WP 4.1)
//     -> npm run load-stats                                                           (this file)
//     -> campus_stats -> GET /api/stats -> Campus stats page
//
// This loader does NOT trust the Python step. It checks the file again and refuses all of it if:
// - the columns are not exactly age, faculty, year, gender, role (an extra column could be an email);
// - a value is not already generalised (a raw age like "19" or year "y3" means the transform didn't run);
// - any group of the same age band, faculty, year band and gender has fewer than k students.
// Nothing is loaded unless every check passes, and the old rows are replaced in one transaction.

import { query } from './db/connection.js';

export const DEFAULT_K = 5;
export const COLUMNS = ['age', 'faculty', 'year', 'gender', 'role'];
export const QUASI = ['age', 'faculty', 'year', 'gender'];
const AGE_BANDS = new Set(['18-20', '21-23', '24+']);
const YEAR_BANDS = new Set(['Y1-2', 'Y3-4', 'Y5+']);
// Faculty and gender are copied as the export writes them ("Computer Science", "engineering", "Other"),
// so they are checked as short plain words, not against one list. Anything that looks like an email,
// a number or free text is refused: those columns must only ever hold a category.
const CATEGORY = /^[A-Za-z][A-Za-z &'-]{0,39}$/;
const STUDENT_ROLES = new Set(['sipper', 'spiller', 'witness', 'verifier', 'moderator']); // never admin
const MAX_ROWS = 100_000;

export class StatsFileError extends Error {}

// A small CSV reader for the file k_anonymity.py writes: no quotes, no commas inside values.
// Error messages give the line number, never the value (it could be personal data).
export function parseStatsCsv(text) {
  const lines = String(text).replace(/^﻿/, '').split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length === 0) throw new StatsFileError('the file is empty');
  const header = lines[0].split(',').map((h) => h.trim());
  if (header.join(',') !== COLUMNS.join(',')) {
    throw new StatsFileError(`the columns must be exactly ${COLUMNS.join(', ')}`);
  }
  if (lines.length - 1 > MAX_ROWS) throw new StatsFileError('too many rows');

  return lines.slice(1).map((line, i) => {
    const n = i + 2;
    const cells = line.split(',').map((c) => c.trim());
    if (cells.length !== COLUMNS.length) throw new StatsFileError(`line ${n}: expected ${COLUMNS.length} values`);
    const [age, faculty, year, gender, role] = cells;
    if (!AGE_BANDS.has(age)) throw new StatsFileError(`line ${n}: age must be a band (18-20, 21-23, 24+); was the file anonymised?`);
    if (!CATEGORY.test(faculty)) throw new StatsFileError(`line ${n}: faculty must be a short category name`);
    if (!YEAR_BANDS.has(year)) throw new StatsFileError(`line ${n}: year must be a band (Y1-2, Y3-4, Y5+); was the file anonymised?`);
    if (!CATEGORY.test(gender)) throw new StatsFileError(`line ${n}: gender must be a short category name`);
    if (!STUDENT_ROLES.has(role)) throw new StatsFileError(`line ${n}: role must be a student role (Admins are never exported)`);
    return { age, faculty, year, gender, role };
  });
}

const groupKey = (row) => QUASI.map((q) => row[q]).join('|');

// The k-anonymity numbers for a set of rows: smallest group, how many groups, and groups under k.
export function checkK(rows, k = DEFAULT_K) {
  const sizes = new Map();
  for (const row of rows) sizes.set(groupKey(row), (sizes.get(groupKey(row)) ?? 0) + 1);
  const values = [...sizes.values()];
  return {
    rows: rows.length,
    groups: sizes.size,
    k: values.length ? Math.min(...values) : 0,
    groupsUnderK: values.filter((v) => v < k).length,
  };
}

// Groups where every student has the same role: the role leaks even with k >= 5 (homogeneity attack).
// Reported, not refused: with most students on the default Spiller role this is common, and the
// report discusses l-diversity as the fix (WP 4.1 README, "Limits").
export function homogeneousGroups(rows) {
  const roles = new Map();
  for (const row of rows) {
    const key = groupKey(row);
    if (!roles.has(key)) roles.set(key, new Set());
    roles.get(key).add(row.role);
  }
  return [...roles.values()].filter((set) => set.size === 1).length;
}

// One campus_stats row per (age, faculty, year, gender, role) with a student count.
export function aggregate(rows) {
  const counts = new Map();
  for (const row of rows) {
    const key = COLUMNS.map((c) => row[c]).join('|');
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()].map(([key, students]) => {
    const [age, faculty, year, gender, role] = key.split('|');
    return { age, faculty, year, gender, role, students };
  });
}

// Checks, then replaces campus_stats in one transaction. Throws StatsFileError and loads nothing if
// any check fails. `db` must support BEGIN/COMMIT on one connection (PGlite, or a pg client).
export async function loadStats(text, { k = DEFAULT_K, db } = {}) {
  if (!Number.isInteger(k) || k < 2) throw new StatsFileError('k must be a whole number of at least 2');
  const rows = parseStatsCsv(text);
  if (rows.length === 0) throw new StatsFileError('no rows: nothing safe to publish');
  const result = checkK(rows, k);
  if (result.groupsUnderK > 0) {
    throw new StatsFileError(`${result.groupsUnderK} group(s) have fewer than k = ${k} students; run the anonymiser again`);
  }
  const groups = aggregate(rows);

  await db.query('BEGIN');
  try {
    await db.query('DELETE FROM campus_stats');
    for (const g of groups) {
      await db.query(
        'INSERT INTO campus_stats (age_band, faculty, study_year, gender, role, students) VALUES ($1, $2, $3, $4, $5, $6)',
        [g.age, g.faculty, g.year, g.gender, g.role, g.students],
      );
    }
    await db.query('COMMIT');
  } catch (err) {
    await db.query('ROLLBACK');
    throw err;
  }
  return { ...result, kTarget: k, homogeneous: homogeneousGroups(rows), rowsLoaded: groups.length };
}

// For the page: one entry per k-anonymous group with its role mix. Groups whose students would add
// up to fewer than k are left out, in case the table was ever filled some other way.
export async function readStats({ k = DEFAULT_K, db = { query } } = {}) {
  const { rows } = await db.query(
    `SELECT age_band, faculty, study_year, gender, role, students FROM campus_stats
      ORDER BY age_band, faculty, study_year, gender, role`,
  );
  const groups = new Map();
  for (const r of rows) {
    const key = [r.age_band, r.faculty, r.study_year, r.gender].join('|');
    if (!groups.has(key)) {
      groups.set(key, { age: r.age_band, faculty: r.faculty, year: r.study_year, gender: r.gender, students: 0, roles: {} });
    }
    const g = groups.get(key);
    g.students += r.students;
    g.roles[r.role] = (g.roles[r.role] ?? 0) + r.students;
  }
  const list = [...groups.values()].filter((g) => g.students >= k);
  return { k, students: list.reduce((n, g) => n + g.students, 0), groups: list };
}
