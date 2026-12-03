// Cup retention: cups are deleted 3 days after they were posted (storage limitation, Law 151/2020;
// the same idea as GDPR Art. 5(1)(e)). Old cups can't later be dug up and used to work out who wrote
// them, and the database only keeps what the board actually shows.
//
// Run once a day by the clean-up cron (backend/routes/cron.js). Deleting a cup also deletes its
// reactions, reaction marks, witness marks and reports (ON DELETE CASCADE in backend/db/schema.js).
//
// One exception: a cup with an OPEN report is kept until a Moderator deals with it. The Moderator
// needs the cup (and its public pseudonym) to decide whether to drain it or suspend the writer, so
// a report must not disappear just because nobody got to it in time. Draining or resolving closes
// the reports, and the next run deletes the cup.
//
// Times: created_at is rounded down to the hour and the cron runs daily at 03:00 UTC, so a cup
// stays between 3 and about 4 days.

import { query } from './db/connection.js';

export const CUP_RETENTION_DAYS = 3;

// Returns how many cups were deleted (a number only: never which cups or whose).
export async function pruneCups() {
  const { rows } = await query(
    `DELETE FROM posts
     WHERE created_at < now() - make_interval(days => $1)
       AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.post_id = posts.id AND NOT r.resolved)
     RETURNING id`,
    [CUP_RETENTION_DAYS],
  );
  return rows.length;
}
