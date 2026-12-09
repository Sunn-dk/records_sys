-- ============================================================================
-- University Records System (URS) - PostgreSQL 16 Secure Schema (3NF)
-- Standards alignment:
--   - OWASP ASVS v4.0.3 (V2, V3, V4, V5, V7) & OWASP Database Security Cheat Sheet
--   - NIST SP 800-53 Rev. 5 (AC-2, AC-3, AC-5, AC-6, AU-2, AU-3, AU-9)
--   - NIST SP 800-92 (Audit Log Management) & NIST RBAC (ANSI INCITS 359-2004)
-- NOTE: No secrets or passwords are stored in this file.
--       Create roles with passwords via database/init/00-roles.sh + .env.
-- ============================================================================

-- Fallback idempotent role creation for standalone psql execution (without passwords).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'migration_user') THEN
        CREATE ROLE migration_user WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor_ro') THEN
        CREATE ROLE auditor_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Core Identity & Constrained RBAC Tables
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS users (
    id              BIGSERIAL PRIMARY KEY,
    username        VARCHAR(64)  NOT NULL UNIQUE
                    CHECK (username ~ '^[a-zA-Z0-9._-]{3,64}$'),
    email           VARCHAR(255) NOT NULL UNIQUE
                    CHECK (position('@' IN email) > 1),
    password_hash   TEXT         NOT NULL
                    CHECK (
                        password_hash LIKE '$argon2id$%'
                        OR password_hash LIKE '$2b$%'
                        OR password_hash LIKE '$pbkdf2-%'
                    ),
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    failed_attempts SMALLINT     NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until    TIMESTAMPTZ  NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    disabled_at     TIMESTAMPTZ  NULL,
    disabled_by     BIGINT       NULL REFERENCES users(id) ON DELETE RESTRICT,
    CHECK (disabled_by IS NULL OR disabled_by <> id),
    CHECK ((is_active = TRUE AND disabled_at IS NULL) OR (is_active = FALSE))
);

CREATE TABLE IF NOT EXISTS roles (
    id          SMALLSERIAL PRIMARY KEY,
    code        VARCHAR(32) NOT NULL UNIQUE
                CHECK (code IN ('student', 'lecturer', 'registrar', 'security_auditor', 'system_admin')),
    name        VARCHAR(64) NOT NULL UNIQUE,
    description TEXT        NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
    id          SMALLSERIAL PRIMARY KEY,
    code        VARCHAR(64) NOT NULL UNIQUE,
    resource    VARCHAR(48) NOT NULL,
    action      VARCHAR(32) NOT NULL,
    description TEXT        NOT NULL,
    UNIQUE (resource, action)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       SMALLINT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    permission_id SMALLINT NOT NULL REFERENCES permissions(id) ON DELETE RESTRICT,
    PRIMARY KEY (role_id, permission_id)
);

-- Static Separation of Duties (SSD) conflict matrix
CREATE TABLE IF NOT EXISTS role_conflicts (
    role_id_a   SMALLINT    NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    role_id_b   SMALLINT    NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    policy_type VARCHAR(24) NOT NULL DEFAULT 'HARD_DENY'
                CHECK (policy_type IN ('HARD_DENY', 'APPROVAL_REQUIRED')),
    reason      TEXT        NOT NULL,
    PRIMARY KEY (role_id_a, role_id_b),
    CHECK (role_id_a < role_id_b)
);

-- Supports multiple roles per user + full grant/revocation history
CREATE TABLE IF NOT EXISTS user_roles (
    id         BIGSERIAL   PRIMARY KEY,
    user_id    BIGINT      NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    role_id    SMALLINT    NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    granted_by BIGINT      NULL     REFERENCES users(id) ON DELETE RESTRICT,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    revoked_by BIGINT      NULL     REFERENCES users(id) ON DELETE RESTRICT,
    CHECK (granted_by IS NULL OR granted_by <> user_id),
    CHECK (revoked_by IS NULL OR revoked_by <> user_id),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_user_roles_active
    ON user_roles (user_id, role_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_user_roles_user_active
    ON user_roles (user_id)
    WHERE revoked_at IS NULL;

-- Time-bound direct permission grants (e.g., temporary grades:read for Admin when separately authorized)
CREATE TABLE IF NOT EXISTS user_direct_permissions (
    id            BIGSERIAL   PRIMARY KEY,
    user_id       BIGINT      NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    permission_id SMALLINT    NOT NULL REFERENCES permissions(id) ON DELETE RESTRICT,
    granted_by    BIGINT      NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    reason        TEXT        NOT NULL CHECK (length(trim(reason)) >= 5),
    granted_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ NULL,
    revoked_by    BIGINT      NULL     REFERENCES users(id) ON DELETE RESTRICT,
    CHECK (granted_by <> user_id),
    CHECK (expires_at > granted_at),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);

CREATE INDEX IF NOT EXISTS idx_user_direct_perms_active
    ON user_direct_permissions (user_id, permission_id, expires_at)
    WHERE revoked_at IS NULL;

-- ----------------------------------------------------------------------------
-- 2. Academic Domain Tables (3NF)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS student_profiles (
    id              BIGSERIAL    PRIMARY KEY,
    user_id         BIGINT       NOT NULL UNIQUE REFERENCES users(id) ON DELETE RESTRICT,
    student_code    VARCHAR(20)  NOT NULL UNIQUE
                    CHECK (student_code ~ '^[A-Z0-9-]{4,20}$'),
    full_name       VARCHAR(120) NOT NULL CHECK (length(trim(full_name)) >= 2),
    date_of_birth   DATE         NULL,
    contact_email   VARCHAR(255) NOT NULL CHECK (position('@' IN contact_email) > 1),
    contact_phone   VARCHAR(30)  NULL,
    contact_address VARCHAR(255) NULL,
    academic_status VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE'
                    CHECK (academic_status IN ('ACTIVE', 'SUSPENDED', 'GRADUATED', 'WITHDRAWN')),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS courses (
    id          BIGSERIAL    PRIMARY KEY,
    course_code VARCHAR(20)  NOT NULL,
    term        VARCHAR(20)  NOT NULL,
    title       VARCHAR(150) NOT NULL CHECK (length(trim(title)) >= 2),
    credits     SMALLINT     NOT NULL CHECK (credits BETWEEN 1 AND 10),
    is_active   BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (course_code, term)
);

CREATE TABLE IF NOT EXISTS course_assignments (
    id               BIGSERIAL   PRIMARY KEY,
    course_id        BIGINT      NOT NULL REFERENCES courses(id) ON DELETE RESTRICT,
    lecturer_user_id BIGINT      NOT NULL REFERENCES users(id)   ON DELETE RESTRICT,
    assigned_by      BIGINT      NULL     REFERENCES users(id)   ON DELETE RESTRICT,
    is_active        BOOLEAN     NOT NULL DEFAULT TRUE,
    assigned_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    unassigned_at    TIMESTAMPTZ NULL,
    CHECK (assigned_by IS NULL OR assigned_by <> lecturer_user_id),
    CHECK (
        (is_active = TRUE AND unassigned_at IS NULL)
        OR (is_active = FALSE AND unassigned_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_course_assignments_active
    ON course_assignments (course_id, lecturer_user_id)
    WHERE is_active = TRUE;

CREATE INDEX IF NOT EXISTS idx_course_assignments_lecturer_active
    ON course_assignments (lecturer_user_id, course_id)
    WHERE is_active = TRUE;

CREATE TABLE IF NOT EXISTS enrollments (
    id          BIGSERIAL   PRIMARY KEY,
    student_id  BIGINT      NOT NULL REFERENCES student_profiles(id) ON DELETE RESTRICT,
    course_id   BIGINT      NOT NULL REFERENCES courses(id)          ON DELETE RESTRICT,
    status      VARCHAR(16) NOT NULL DEFAULT 'ENROLLED'
                CHECK (status IN ('ENROLLED', 'DROPPED', 'COMPLETED')),
    enrolled_by BIGINT      NULL     REFERENCES users(id)            ON DELETE RESTRICT,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (student_id, course_id)
);

CREATE INDEX IF NOT EXISTS idx_enrollments_course_status
    ON enrollments (course_id, status);

CREATE INDEX IF NOT EXISTS idx_enrollments_student
    ON enrollments (student_id);

CREATE TABLE IF NOT EXISTS grades (
    id            BIGSERIAL     PRIMARY KEY,
    enrollment_id BIGINT        NOT NULL UNIQUE REFERENCES enrollments(id) ON DELETE RESTRICT,
    score         NUMERIC(4, 2) NOT NULL CHECK (score >= 0.00 AND score <= 10.00),
    status        VARCHAR(16)   NOT NULL DEFAULT 'DRAFT'
                  CHECK (status IN ('DRAFT', 'FINALIZED')),
    remarks       VARCHAR(255)  NULL,
    version       INTEGER       NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_by    BIGINT        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_by    BIGINT        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    updated_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 3. Server-Side Sessions & Append-Only Audit Log Store
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sessions (
    session_id_hash     CHAR(64)     PRIMARY KEY,
    user_id             BIGINT       NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    csrf_token_hash     CHAR(64)     NOT NULL,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    idle_expires_at     TIMESTAMPTZ  NOT NULL,
    absolute_expires_at TIMESTAMPTZ  NOT NULL,
    revoked_at          TIMESTAMPTZ  NULL,
    ip_address          INET         NULL,
    user_agent          VARCHAR(255) NULL,
    CHECK (idle_expires_at > created_at AND absolute_expires_at >= idle_expires_at)
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions (user_id)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS audit_logs (
    id              BIGSERIAL    PRIMARY KEY,
    occurred_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    acting_user_id  BIGINT       NULL REFERENCES users(id) ON DELETE RESTRICT,
    acting_username VARCHAR(64)  NULL,
    event_type      VARCHAR(48)  NOT NULL
                    CHECK (event_type IN (
                        'LOGIN_SUCCESS',
                        'LOGIN_FAILURE',
                        'LOGOUT',
                        'PASSWORD_CHANGED',
                        'PASSWORD_CHANGE_FAILED',
                        'ACCOUNT_LOCKED',
                        'CSRF_REJECTED',
                        'USER_CREATED',
                        'USER_DISABLED',
                        'USER_ENABLED',
                        'ROLE_ASSIGNED',
                        'ROLE_REVOKED',
                        'DIRECT_PERMISSION_GRANTED',
                        'DIRECT_PERMISSION_REVOKED',
                        'GRADE_CREATED',
                        'GRADE_UPDATED',
                        'GRADE_MODIFICATION_REJECTED',
                        'UNAUTHORIZED_RECORD_ACCESS',
                        'UNAUTHORIZED_ACTION_REJECTED',
                        'ROLE_CONFLICT_REJECTED',
                        'TEMP_GRADE_READ_BY_ADMIN'
                    )),
    target_resource VARCHAR(128) NOT NULL,
    result          VARCHAR(16)  NOT NULL CHECK (result IN ('SUCCESS', 'DENIED', 'FAILURE')),
    details         JSONB        NOT NULL DEFAULT '{}'::jsonb
                    CHECK (NOT (details ?| ARRAY[
                        'password', 'password_hash', 'session_token',
                        'session_id', 'db_password', 'secret'
                    ])),
    prev_hash       CHAR(64)     NOT NULL,
    row_hash        CHAR(64)     NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_occurred_at
    ON audit_logs (occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_event_actor
    ON audit_logs (event_type, acting_user_id);

-- ----------------------------------------------------------------------------
-- 4. Database-Level Defense-in-Depth Triggers & Hash-Chain Verification
-- ----------------------------------------------------------------------------

-- 4a. Append-only enforcement on audit_logs (Layer 2: blocks even table owner)
CREATE OR REPLACE FUNCTION fn_prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is strictly append-only; % operations are prohibited', TG_OP
        USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update_delete ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION fn_prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION fn_prevent_audit_log_mutation();

-- 4b. Tamper-evident SHA-256 hash chain on audit_logs (Layer 3)
CREATE OR REPLACE FUNCTION fn_audit_logs_hash_chain()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    v_prev_hash CHAR(64);
    v_payload   TEXT;
BEGIN
    -- Serialize hash-chain linking across concurrent transactions
    PERFORM pg_advisory_xact_lock(8842019);

    SELECT al.row_hash
      INTO v_prev_hash
      FROM audit_logs al
     ORDER BY al.id DESC
     LIMIT 1;

    IF v_prev_hash IS NULL THEN
        v_prev_hash := repeat('0', 64);
    END IF;

    NEW.prev_hash := v_prev_hash;

    v_payload := concat_ws(
        '|',
        NEW.id::text,
        to_char(NEW.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        COALESCE(NEW.acting_user_id::text, ''),
        COALESCE(NEW.acting_username, ''),
        NEW.event_type,
        NEW.target_resource,
        NEW.result,
        NEW.details::text,
        NEW.prev_hash
    );

    NEW.row_hash := encode(digest(v_payload, 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON audit_logs;
CREATE TRIGGER trg_audit_logs_hash_chain
    BEFORE INSERT ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION fn_audit_logs_hash_chain();

CREATE OR REPLACE FUNCTION verify_audit_log_chain()
RETURNS TABLE (
    is_valid     BOOLEAN,
    checked_rows BIGINT,
    broken_at_id BIGINT
)
LANGUAGE plpgsql
STABLE
SET search_path = public, pg_temp
AS $$
DECLARE
    rec           RECORD;
    v_expected_pv CHAR(64) := repeat('0', 64);
    v_expected_rh CHAR(64);
    v_payload     TEXT;
    v_count       BIGINT := 0;
BEGIN
    FOR rec IN
        SELECT * FROM audit_logs ORDER BY id ASC
    LOOP
        v_count := v_count + 1;

        IF rec.prev_hash <> v_expected_pv THEN
            RETURN QUERY SELECT FALSE, v_count, rec.id;
            RETURN;
        END IF;

        v_payload := concat_ws(
            '|',
            rec.id::text,
            to_char(rec.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            COALESCE(rec.acting_user_id::text, ''),
            COALESCE(rec.acting_username, ''),
            rec.event_type,
            rec.target_resource,
            rec.result,
            rec.details::text,
            rec.prev_hash
        );
        v_expected_rh := encode(digest(v_payload, 'sha256'), 'hex');

        IF rec.row_hash <> v_expected_rh THEN
            RETURN QUERY SELECT FALSE, v_count, rec.id;
            RETURN;
        END IF;

        v_expected_pv := rec.row_hash;
    END LOOP;

    RETURN QUERY SELECT TRUE, v_count, NULL::BIGINT;
END;
$$;

-- 4c. Static Separation of Duties (SSD) enforcement on user_roles
CREATE OR REPLACE FUNCTION fn_enforce_user_role_ssd()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    v_conflict_exists BOOLEAN;
BEGIN
    IF NEW.revoked_at IS NOT NULL THEN
        RETURN NEW;
    END IF;

    SELECT EXISTS (
        SELECT 1
          FROM user_roles ur
          JOIN role_conflicts rc
            ON (
                (rc.role_id_a = LEAST(ur.role_id, NEW.role_id)
                 AND rc.role_id_b = GREATEST(ur.role_id, NEW.role_id))
            )
         WHERE ur.user_id = NEW.user_id
           AND ur.revoked_at IS NULL
           AND ur.id <> COALESCE(NEW.id, -1)
           AND rc.policy_type = 'HARD_DENY'
    ) INTO v_conflict_exists;

    IF v_conflict_exists THEN
        RAISE EXCEPTION 'Static Separation of Duties violation for user_id=% and role_id=%',
            NEW.user_id, NEW.role_id
            USING ERRCODE = '42501';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_user_roles_ssd ON user_roles;
CREATE TRIGGER trg_user_roles_ssd
    BEFORE INSERT OR UPDATE ON user_roles
    FOR EACH ROW
    EXECUTE FUNCTION fn_enforce_user_role_ssd();

-- 4d. Dynamic Separation of Duties (DSD): prevent self-grading even with dual roles
CREATE OR REPLACE FUNCTION fn_prevent_self_grading()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    v_student_user_id BIGINT;
BEGIN
    SELECT sp.user_id
      INTO v_student_user_id
      FROM enrollments e
      JOIN student_profiles sp ON sp.id = e.student_id
     WHERE e.id = NEW.enrollment_id;

    IF v_student_user_id IS NULL THEN
        RAISE EXCEPTION 'Enrollment % does not map to a valid student profile', NEW.enrollment_id
            USING ERRCODE = '23503';
    END IF;

    IF NEW.created_by = v_student_user_id OR NEW.updated_by = v_student_user_id THEN
        RAISE EXCEPTION 'Self-grading is prohibited by Dynamic Separation of Duties (user_id=%)', v_student_user_id
            USING ERRCODE = '42501';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_grades_no_self_grading ON grades;
CREATE TRIGGER trg_grades_no_self_grading
    BEFORE INSERT OR UPDATE ON grades
    FOR EACH ROW
    EXECUTE FUNCTION fn_prevent_self_grading();

-- ----------------------------------------------------------------------------
-- 5. Least-Privilege GRANT / REVOKE Matrix
-- ----------------------------------------------------------------------------

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, app_user, auditor_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, app_user, auditor_ro;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, app_user, auditor_ro;

GRANT USAGE ON SCHEMA public TO migration_user, app_user, auditor_ro;

-- Runtime application role (app_user): NO DDL, NO DELETE, NO TRUNCATE
GRANT SELECT ON roles, permissions, role_permissions, role_conflicts TO app_user;
GRANT SELECT, INSERT, UPDATE ON
    users,
    user_roles,
    user_direct_permissions,
    student_profiles,
    courses,
    course_assignments,
    enrollments,
    grades,
    sessions
TO app_user;

-- Audit log append-only grant (Layer 1)
GRANT SELECT, INSERT ON audit_logs TO app_user;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM app_user, PUBLIC;

GRANT USAGE, SELECT ON SEQUENCE
    users_id_seq,
    user_roles_id_seq,
    user_direct_permissions_id_seq,
    student_profiles_id_seq,
    courses_id_seq,
    course_assignments_id_seq,
    enrollments_id_seq,
    grades_id_seq,
    audit_logs_id_seq
TO app_user;

-- Allow app_user and auditor_ro to execute pgcrypto digest & chain verification
GRANT EXECUTE ON FUNCTION digest(text, text) TO app_user, auditor_ro;
GRANT EXECUTE ON FUNCTION digest(bytea, text) TO app_user, auditor_ro;
GRANT EXECUTE ON FUNCTION verify_audit_log_chain() TO app_user, auditor_ro;

-- Read-only Auditor DB role (auditor_ro): excludes users.password_hash
GRANT SELECT ON
    audit_logs,
    roles,
    permissions,
    role_permissions,
    role_conflicts,
    user_roles,
    user_direct_permissions
TO auditor_ro;

GRANT SELECT (id, username, email, is_active, created_at, disabled_at) ON users TO auditor_ro;
