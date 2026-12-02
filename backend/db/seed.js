// Demo data so the feed isn't empty. Only inserted into an empty database.

const POSTS = [
  { content: 'Whoever keeps microwaving fish in the IT building kitchen at 9am: we know it is you. We just do not know who you are.', status: 'served', verdict: 'steeped', hours: 3, hot: 42, cold: 2, more: 17 },
  { content: 'Rumour says the library is getting 24/7 opening hours before finals. My sources are a very confident group chat.', status: 'served', verdict: 'weak', hours: 9, hot: 12, cold: 30, more: 8 },
  { content: 'Confession: I have been pretending to understand pointers since first year and it has been going great.', status: 'served', verdict: null, hours: 20, hot: 88, cold: 1, more: 5 },
  { content: 'The vending machine on the ground floor gives two drinks if you press B4 twice. You did not hear it here.', status: 'served', verdict: 'steeped', hours: 30, hot: 64, cold: 4, more: 22 },
  { content: 'Someone in my lab group submitted the report at 11:59:58 and then wrote "sorry for the late reply" in the group chat.', status: 'served', verdict: null, hours: 52, hot: 35, cold: 0, more: 11 },
  { content: 'This post is still brewing and should NOT appear in the public feed.', status: 'brewing', verdict: null, hours: 1, hot: 0, cold: 0, more: 0 },
];

// No demo users (WP 1.3). Students sign in with Google, so in the demo the student roles are our own
// Google accounts given roles by the Admin. The one seeded Admin needs a bcrypt hash of DEMO_PASSWORD,
// which arrives with login in WP 2.1. Test users for the attack suite will come from scripts/test-sessions.js (WP 2.3).
// Seed cups have no author_tag: nobody wrote them, so nobody can edit or delete them.

export async function seed(db) {
  const { rows } = await db.query('SELECT count(*)::int AS n FROM posts');
  if (rows[0].n > 0) return false;

  for (const p of POSTS) {
    // Seed cups go through the same moderation steps as real ones, because the posts_guard trigger
    // (WP 1.10) refuses a cup that skips them: insert as brewing, serve it, then give the verdict.
    const { rows: [post] } = await db.query(
      `INSERT INTO posts (content, created_at) VALUES ($1, now() - make_interval(hours => $2)) RETURNING id`,
      [p.content, p.hours],
    );
    if (p.status !== 'brewing') await db.query('UPDATE posts SET status = $1 WHERE id = $2', [p.status, post.id]);
    if (p.verdict) await db.query('UPDATE posts SET verdict = $1 WHERE id = $2', [p.verdict, post.id]);
    for (const kind of ['hot', 'cold', 'more']) {
      await db.query('INSERT INTO reactions (post_id, kind, count) VALUES ($1, $2, $3)', [post.id, kind, p[kind]]);
    }
  }
  return true;
}
