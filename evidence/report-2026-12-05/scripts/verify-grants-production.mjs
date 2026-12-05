// Read-only check of every Moderator/Admin role grant in the production database, using the app's own
// checkGrant() (the same check loadSession() runs on every privileged request). Prints account ids and
// roles only: no handles, emails or key material. Run: VERCEL_ENV=production node --env-file=.env <this file>
import { openScriptDb } from '../../../scripts/script-db.js';
import { checkGrant } from '../../../backend/roleGrants.js';

const { db, close } = await openScriptDb();
try {
  await db.transaction(async (tx) => {
    await tx.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY');
    const { rows: users } = await tx.query(
      "SELECT id, role, role_version FROM users WHERE role IN ('moderator','admin') ORDER BY id");
    const { rows: [counts] } = await tx.query(
      'SELECT count(*)::int AS grants, count(DISTINCT user_id)::int AS users, max(pg_column_size(artifact))::int AS max_bytes FROM role_grants');
    console.log(`role_grants: ${counts.grants} signed grant(s) for ${counts.users} account(s); largest stored artifact ${counts.max_bytes} B`);
    console.log('Privileged accounts and their newest grant, checked with backend/roleGrants.js checkGrant():');
    for (const u of users) {
      const r = await checkGrant(tx, { id: u.id, role: u.role, roleVersion: u.role_version });
      console.log(`  user:${String(u.id).padEnd(4)} ${u.role.padEnd(10)} v${u.role_version}  ${r.ok ? 'VALID (ML-DSA-65 + SLH-DSA both verify; role and version match)' : 'INVALID: ' + r.reasons.join('; ')}`);
    }
  });
} finally { await close(); }
