-- ============================================================================
-- PostgreSQL Database Security Verification Script (psql)
-- Run as superuser (postgres) to inspect role attributes, grants, hash chain,
-- password storage, and append-only audit_logs enforcement via SET LOCAL ROLE.
-- ============================================================================

\echo '=== 1. Verify least-privilege role flags (all must be false) ==='
SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolbypassrls
  FROM pg_roles
 WHERE rolname IN ('migration_user', 'app_user', 'auditor_ro')
 ORDER BY rolname;

\echo '=== 2. Verify no plaintext passwords exist in users table ==='
SELECT COUNT(*) AS total_users,
       COUNT(*) FILTER (WHERE password_hash LIKE '$argon2id$%') AS argon2id_users
  FROM users;

\echo '=== 3. Verify audit_logs privilege matrix ==='
SELECT grantee, string_agg(privilege_type, ', ' ORDER BY privilege_type) AS privileges
  FROM information_schema.role_table_grants
 WHERE table_schema = 'public'
   AND table_name = 'audit_logs'
 GROUP BY grantee
 ORDER BY grantee;

\echo '=== 4. Verify audit_logs SHA-256 hash chain integrity ==='
SELECT * FROM verify_audit_log_chain();

\echo '=== 5. Negative tests inside rolled-back transaction (app_user & owner) ==='
BEGIN;
SET LOCAL ROLE app_user;
DO $$
BEGIN
    BEGIN
        UPDATE audit_logs SET result = 'FAILURE' WHERE id = 1;
        RAISE EXCEPTION 'FAIL: app_user was able to UPDATE audit_logs';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'PASS: app_user UPDATE audit_logs blocked (42501)';
    END;

    BEGIN
        DELETE FROM audit_logs WHERE id = 1;
        RAISE EXCEPTION 'FAIL: app_user was able to DELETE audit_logs';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'PASS: app_user DELETE audit_logs blocked (42501)';
    END;

    BEGIN
        TRUNCATE TABLE audit_logs;
        RAISE EXCEPTION 'FAIL: app_user was able to TRUNCATE audit_logs';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'PASS: app_user TRUNCATE audit_logs blocked (42501)';
    END;
END
$$;
RESET ROLE;

SET LOCAL ROLE migration_user;
DO $$
BEGIN
    BEGIN
        UPDATE audit_logs SET result = 'FAILURE' WHERE id = 1;
        RAISE EXCEPTION 'FAIL: migration_user bypassed append-only trigger';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'PASS: migration_user UPDATE audit_logs blocked by trigger (42501)';
    END;
END
$$;
ROLLBACK;
