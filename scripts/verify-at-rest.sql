-- Verification suite, part 3: storage checks on the real database (checklist V-DB-01..05,
-- docs/verification-checklist.md). READ-ONLY: only SELECTs, changes nothing.
--
-- Run in the Neon SQL Editor (Console -> SQL Editor), or with psql from a machine that has it:
--   psql "<connection string from the Neon console>" -f scripts/verify-at-rest.sql
-- Never paste the connection string into a file, a commit or the report.
-- Each query says what a PASS looks like.

-- V-DB-01  This connection is encrypted with TLS 1.3.
-- PASS: ssl = true, version = TLSv1.3.  (pg_stat_ssl cannot show the key-exchange group; the hybrid
-- group is proven by the client side: npm run tls-check and the db.tls.hybrid-verified log event.)
SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid();

-- V-DB-02  Every sensitive value is stored as AES-256-GCM ciphertext "v<key>:<iv>:<tag>:<ciphertext>".
-- PASS: not_encrypted = 0 on every row. (NULL means the field was never filled in, which is fine.)
SELECT 'users.email_enc' AS field, count(*) FILTER (WHERE email_enc IS NOT NULL) AS filled,
       count(*) FILTER (WHERE email_enc IS NOT NULL AND email_enc !~ '^v[0-9]+:[A-Za-z0-9+/=]{16}:[A-Za-z0-9+/=]{24}:[A-Za-z0-9+/=]+$') AS not_encrypted FROM users
UNION ALL SELECT 'users.student_id_enc', count(student_id_enc),
       count(*) FILTER (WHERE student_id_enc IS NOT NULL AND student_id_enc !~ '^v[0-9]+:[A-Za-z0-9+/=]{16}:[A-Za-z0-9+/=]{24}:[A-Za-z0-9+/=]+$') FROM users
UNION ALL SELECT 'users.totp_secret_enc', count(totp_secret_enc),
       count(*) FILTER (WHERE totp_secret_enc IS NOT NULL AND totp_secret_enc !~ '^v[0-9]+:[A-Za-z0-9+/=]{16}:[A-Za-z0-9+/=]{24}:[A-Za-z0-9+/=]+$') FROM users
UNION ALL SELECT 'posts.content_enc', count(content_enc),
       count(*) FILTER (WHERE content_enc IS NOT NULL AND content_enc !~ '^v[0-9]+:[A-Za-z0-9+/=]{16}:[A-Za-z0-9+/=]{24}:[A-Za-z0-9+/=]+$') FROM posts;
-- (16 base64 chars = 12-byte IV, 24 base64 chars = 16-byte GCM tag.)

-- V-DB-03  What an attacker with a database dump sees: ciphertext only. Screenshot this for the report.
-- PASS: content_as_stored is unreadable; there is no author or user id column on posts.
SELECT id, status, left(content_enc, 60) || '...' AS content_as_stored, left(author_tag, 16) || '...' AS author_tag_hmac
FROM posts ORDER BY id DESC LIMIT 5;

-- V-DB-04  No IV was ever reused under the same key (GCM breaks if it is).
-- PASS: zero rows.
SELECT split_part(v, ':', 1) AS key_version, split_part(v, ':', 2) AS iv, count(*) AS times_used
FROM (SELECT content_enc AS v FROM posts UNION ALL SELECT email_enc FROM users
      UNION ALL SELECT student_id_enc FROM users UNION ALL SELECT totp_secret_enc FROM users) all_ct
WHERE v IS NOT NULL GROUP BY 1, 2 HAVING count(*) > 1;

-- V-DB-05  Database-layer isolation.
-- Spill The Tea does NOT use PostgreSQL Row-Level Security: per-user isolation is enforced in the API
-- (requirePerm + HMAC ownership tags), and the database layer adds a restricted role, spill_app, plus
-- append-only triggers (docs/db-roles.md). These queries document that honestly.
-- (a) RLS status. EXPECTED today: rls_enabled = false on every table, 0 policies.
SELECT c.relname AS table_name, c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced,
       (SELECT count(*) FROM pg_policies p WHERE p.tablename = c.relname) AS policies
FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' ORDER BY 1;
-- (b) The app role cannot rewrite history or the rules. PASS: every column false.
--     KNOWN GAP (docs/db-roles.md): spill_app was never created on Neon and the live app connects as
--     the owner, so on Neon today this errors with "role does not exist" and (c) shows the owner.
--     It passes on CI's throwaway Postgres (backend/db/roles.test.js). Report it as a gap, not a pass.
SELECT has_table_privilege('spill_app', 'audit_log', 'UPDATE')      AS audit_update,
       has_table_privilege('spill_app', 'audit_log', 'DELETE')      AS audit_delete,
       has_table_privilege('spill_app', 'role_grants', 'UPDATE')    AS grants_update,
       has_table_privilege('spill_app', 'role_grants', 'DELETE')    AS grants_delete,
       has_table_privilege('spill_app', 'schema_version', 'INSERT') AS schema_insert;
-- (c) Which login the app actually uses. PASS: not a superuser, cannot create roles or databases.
SELECT current_user, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user;
