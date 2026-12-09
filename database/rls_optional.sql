-- ============================================================================
-- OPTIONAL DEFENSE-IN-DEPTH: PostgreSQL Row-Level Security (RLS)
-- Not enabled by default in schema.sql so the application layer can inspect
-- out-of-scope IDs and accurately write UNAUTHORIZED_RECORD_ACCESS audit logs
-- (required by Test T20). Enable this script if strict DB-level isolation is
-- desired alongside a separate SECURITY DEFINER audit helper.
-- ============================================================================

ALTER TABLE student_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE enrollments      ENABLE ROW LEVEL SECURITY;
ALTER TABLE grades           ENABLE ROW LEVEL SECURITY;

-- Always pass context inside a transaction via:
--   SET LOCAL app.current_user_id = '7';
--   SET LOCAL app.current_roles   = 'student';

DROP POLICY IF EXISTS rls_student_profiles_access ON student_profiles;
CREATE POLICY rls_student_profiles_access ON student_profiles
    USING (
        current_setting('app.current_user_id', true) IS NOT NULL
        AND (
            'registrar' = ANY(string_to_array(COALESCE(current_setting('app.current_roles', true), ''), ','))
            OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
            OR (
                'lecturer' = ANY(string_to_array(COALESCE(current_setting('app.current_roles', true), ''), ','))
                AND EXISTS (
                    SELECT 1
                    FROM enrollments e
                    JOIN course_assignments ca ON ca.course_id = e.course_id
                    WHERE e.student_id = student_profiles.id
                      AND e.status = 'ENROLLED'
                      AND ca.lecturer_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
                      AND ca.is_active = TRUE
                )
            )
        )
    );

DROP POLICY IF EXISTS rls_enrollments_access ON enrollments;
CREATE POLICY rls_enrollments_access ON enrollments
    USING (
        current_setting('app.current_user_id', true) IS NOT NULL
        AND (
            'registrar' = ANY(string_to_array(COALESCE(current_setting('app.current_roles', true), ''), ','))
            OR EXISTS (
                SELECT 1
                FROM student_profiles sp
                WHERE sp.id = enrollments.student_id
                  AND sp.user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
            )
            OR (
                'lecturer' = ANY(string_to_array(COALESCE(current_setting('app.current_roles', true), ''), ','))
                AND EXISTS (
                    SELECT 1
                    FROM course_assignments ca
                    WHERE ca.course_id = enrollments.course_id
                      AND ca.lecturer_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
                      AND ca.is_active = TRUE
                )
            )
        )
    );

DROP POLICY IF EXISTS rls_grades_access ON grades;
CREATE POLICY rls_grades_access ON grades
    USING (
        current_setting('app.current_user_id', true) IS NOT NULL
        AND (
            'registrar' = ANY(string_to_array(COALESCE(current_setting('app.current_roles', true), ''), ','))
            OR EXISTS (
                SELECT 1
                FROM enrollments e
                JOIN student_profiles sp ON sp.id = e.student_id
                WHERE e.id = grades.enrollment_id
                  AND sp.user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
            )
            OR (
                'lecturer' = ANY(string_to_array(COALESCE(current_setting('app.current_roles', true), ''), ','))
                AND EXISTS (
                    SELECT 1
                    FROM enrollments e
                    JOIN course_assignments ca ON ca.course_id = e.course_id
                    WHERE e.id = grades.enrollment_id
                      AND ca.lecturer_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
                      AND ca.is_active = TRUE
                )
            )
        )
    );
