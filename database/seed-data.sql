-- ============================================================================
-- University Records System (URS) - Seed Data
-- All password hashes are real Argon2id digests (m=19456, t=2, p=1) generated
-- with unique per-user 16-byte random salts via database/generate_seed_hashes.py.
-- NO plaintext passwords exist in this file or repository.
-- ============================================================================

BEGIN;

-- ----------------------------------------------------------------------------
-- 1. Roles (5 mandatory roles)
-- ----------------------------------------------------------------------------
INSERT INTO roles (code, name, description) VALUES
    ('student',          'Student',              'View own profile, enrollments, and grades; update own contact information'),
    ('lecturer',         'Lecturer',             'View enrolled roster and create/update grades for assigned courses'),
    ('registrar',        'Registrar',            'Manage student records, courses, assignments, and enrollments; view grades only'),
    ('security_auditor', 'Security Auditor',     'Read-only access to audit logs and access-control configuration'),
    ('system_admin',     'System Administrator', 'Manage user accounts and role assignments; no automatic access to grades');

-- ----------------------------------------------------------------------------
-- 2. Atomic Permissions
-- ----------------------------------------------------------------------------
INSERT INTO permissions (code, resource, action, description) VALUES
    ('users:read_own',                 'users',                 'read_own',       'View own basic user account metadata'),
    ('users:manage',                   'users',                 'manage',         'Create, inspect, enable, and disable user accounts'),
    ('roles:read_own',                 'roles',                 'read_own',       'View own assigned roles'),
    ('roles:assign',                   'roles',                 'assign',         'Assign or revoke roles and temporary grants for other users'),
    ('student_profiles:read_own',      'student_profiles',      'read_own',       'View own student profile'),
    ('student_profiles:update_contact','student_profiles',      'update_contact', 'Update own contact email, phone, and address'),
    ('student_profiles:read_roster',   'student_profiles',      'read_roster',    'View minimal roster info for students in assigned courses'),
    ('student_profiles:manage',        'student_profiles',      'manage',         'Create and update full student profiles'),
    ('courses:read',                   'courses',               'read',           'View courses within authorized scope'),
    ('courses:manage',                 'courses',               'manage',         'Create and update courses'),
    ('course_assignments:read',        'course_assignments',    'read',           'View course-to-lecturer assignments'),
    ('course_assignments:manage',      'course_assignments',    'manage',         'Assign or unassign lecturers to courses'),
    ('enrollments:read_own',           'enrollments',           'read_own',       'View own course enrollments'),
    ('enrollments:read_assigned',      'enrollments',           'read_assigned',  'View enrollments for assigned courses'),
    ('enrollments:manage',             'enrollments',           'manage',         'Enroll or drop students in courses'),
    ('grades:read_own',                'grades',                'read_own',       'View own grades'),
    ('grades:read_assigned',           'grades',                'read_assigned',  'View grades in assigned courses'),
    ('grades:read_all',                'grades',                'read_all',       'View all academic grades (Registrar or temporary Admin grant)'),
    ('grades:create',                  'grades',                'create',         'Create grades in assigned courses'),
    ('grades:update',                  'grades',                'update',         'Update grades in assigned courses'),
    ('audit_logs:read',                'audit_logs',            'read',           'Read security audit logs'),
    ('rbac_config:read',               'access_control_config', 'read',           'Read roles, permissions, conflicts, and assignments');

-- ----------------------------------------------------------------------------
-- 3. Role -> Permission Mappings
-- ----------------------------------------------------------------------------
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON (
    (r.code = 'student' AND p.code IN (
        'users:read_own', 'roles:read_own',
        'student_profiles:read_own', 'student_profiles:update_contact',
        'courses:read', 'course_assignments:read',
        'enrollments:read_own', 'grades:read_own'
    ))
    OR (r.code = 'lecturer' AND p.code IN (
        'users:read_own', 'roles:read_own',
        'student_profiles:read_roster', 'courses:read',
        'course_assignments:read', 'enrollments:read_assigned',
        'grades:read_assigned', 'grades:create', 'grades:update'
    ))
    OR (r.code = 'registrar' AND p.code IN (
        'users:read_own', 'roles:read_own',
        'student_profiles:manage', 'courses:read', 'courses:manage',
        'course_assignments:read', 'course_assignments:manage',
        'enrollments:manage', 'grades:read_all'
    ))
    OR (r.code = 'security_auditor' AND p.code IN (
        'users:read_own', 'roles:read_own',
        'course_assignments:read', 'audit_logs:read', 'rbac_config:read'
    ))
    OR (r.code = 'system_admin' AND p.code IN (
        'users:read_own', 'users:manage',
        'roles:read_own', 'roles:assign', 'rbac_config:read'
    ))
);

-- ----------------------------------------------------------------------------
-- 4. Static Separation of Duties (9 HARD_DENY pairs; Lecturer+Student allowed with DSD)
-- ----------------------------------------------------------------------------
INSERT INTO role_conflicts (role_id_a, role_id_b, policy_type, reason)
SELECT LEAST(ra.id, rb.id), GREATEST(ra.id, rb.id), 'HARD_DENY', c.reason
FROM (VALUES
    ('system_admin',     'security_auditor', 'Admin cannot audit their own account and role actions (AC-5)'),
    ('security_auditor', 'lecturer',         'Security Auditor must remain strictly read-only on academic data'),
    ('security_auditor', 'registrar',        'Security Auditor must remain strictly read-only on academic data'),
    ('security_auditor', 'student',          'Student can edit own contact data and conflicts with independent auditing'),
    ('lecturer',         'registrar',        'Registrar manages enrollments and assignments; Lecturer enters grades (AC-5)'),
    ('system_admin',     'lecturer',         'Admin must not gain direct grade modification rights via role bundling'),
    ('system_admin',     'registrar',        'Separate system administration from academic records management (AC-5)'),
    ('system_admin',     'student',          'Prevent conflict of interest over accounts of grading lecturers'),
    ('registrar',        'student',          'Prevent self-enrollment or self-profile alteration')
) AS c(code_a, code_b, reason)
JOIN roles ra ON ra.code = c.code_a
JOIN roles rb ON rb.code = c.code_b;

-- ----------------------------------------------------------------------------
-- 5. Users (11 accounts: all 5 roles, 1 multi-role TA, 1 disabled account)
-- ----------------------------------------------------------------------------
INSERT INTO users (id, username, email, password_hash, is_active, disabled_at, disabled_by) VALUES
    (1,  'admin1',        'admin1@university.example',        '$argon2id$v=19$m=19456,t=2,p=1$TKx0dc3x791c+KdX32AL6A$2YXKxaNgot/c332YoPB7B9dj/EfJ5ffwkrdzT7+9wQk', TRUE,  NULL, NULL),
    (2,  'admin2',        'admin2@university.example',        '$argon2id$v=19$m=19456,t=2,p=1$zHh3NPFr5lA/L6E5SQWFJw$Kf0kX9mDUuZKT3EyVKfVF/+ISclgfGBhY6mFleskXoc', TRUE,  NULL, NULL),
    (3,  'auditor1',      'auditor1@university.example',      '$argon2id$v=19$m=19456,t=2,p=1$aFOH3dr4OZUWhLtM+QRfvg$pmP7LqtCYUZv6eHTpuKrY9mYrC5f50NxgOzy0TWt0c4', TRUE,  NULL, NULL),
    (4,  'registrar1',    'registrar1@university.example',    '$argon2id$v=19$m=19456,t=2,p=1$luZyN//2Xq+IBo2CRJUTnQ$Z8UENbAoHg99QKzjN/MDkW69XKsmzLT0NTo+ezO6/Ds', TRUE,  NULL, NULL),
    (5,  'lecturer1',     'lecturer1@university.example',     '$argon2id$v=19$m=19456,t=2,p=1$VuN/sEnM0QT9p7G+S8unlA$QXRFRl2aDGMHPPtwvoWy1wBPk5XhQZyDIJ0aWh8JLIE', TRUE,  NULL, NULL),
    (6,  'lecturer2',     'lecturer2@university.example',     '$argon2id$v=19$m=19456,t=2,p=1$rrg/BeYdg8RLodMru9Q0Lg$hGLlQgxgFQAwjZKOgbjZaxkBRBGX20BQJqBccylL6GA', TRUE,  NULL, NULL),
    (7,  'student1',      'student1@student.example',         '$argon2id$v=19$m=19456,t=2,p=1$ywk+d6yP9gzYjFOem+D1bg$zGWLtmKcwW8cYLTeU9j+kCkm/hfeh5Amh/sC0Ov4ZHE', TRUE,  NULL, NULL),
    (8,  'student2',      'student2@student.example',         '$argon2id$v=19$m=19456,t=2,p=1$9KD+bpAk170gEa/ETBNHhA$Bvc2eAaYz47t2l5fiuFmqYdBCQsA4jFzxGT8Juub+/w', TRUE,  NULL, NULL),
    (9,  'student3',      'student3@student.example',         '$argon2id$v=19$m=19456,t=2,p=1$+3sUdRTH48nLxwbFJq3xpQ$1zgDb/XEcvnehV2NYa57y7htLX94giKDIytk+Gp9npQ', TRUE,  NULL, NULL),
    (10, 'ta_multi',      'ta_multi@university.example',      '$argon2id$v=19$m=19456,t=2,p=1$UXzAEgk+NWetpVQ7oPDeNg$FUp+iGlUXCsqb7Q1jKlbM57LTsZ4hAB6Nje+7vxaQB4', TRUE,  NULL, NULL),
    (11, 'disabled_user', 'disabled_user@student.example',    '$argon2id$v=19$m=19456,t=2,p=1$7xJNw/cTuylGjKj4NoqoHA$B863JeRUzf42QW8B8sBJgaA9nE/6Elp8uLwWlE/1RdQ', FALSE, NOW(), 1);

SELECT setval('users_id_seq', (SELECT MAX(id) FROM users));

-- ----------------------------------------------------------------------------
-- 6. User Role Assignments (ta_multi has both lecturer and student)
-- ----------------------------------------------------------------------------
INSERT INTO user_roles (user_id, role_id, granted_by)
SELECT u.id, r.id, CASE WHEN u.username = 'admin1' THEN NULL ELSE 1 END
FROM (VALUES
    ('admin1',        'system_admin'),
    ('admin2',        'system_admin'),
    ('auditor1',      'security_auditor'),
    ('registrar1',    'registrar'),
    ('lecturer1',     'lecturer'),
    ('lecturer2',     'lecturer'),
    ('student1',      'student'),
    ('student2',      'student'),
    ('student3',      'student'),
    ('ta_multi',      'lecturer'),
    ('ta_multi',      'student'),
    ('disabled_user', 'student')
) AS m(username, role_code)
JOIN users u ON u.username = m.username
JOIN roles r ON r.code = m.role_code;

-- ----------------------------------------------------------------------------
-- 7. Student Profiles (5 profiles: student1..3, ta_multi, disabled_user)
-- ----------------------------------------------------------------------------
INSERT INTO student_profiles (id, user_id, student_code, full_name, date_of_birth, contact_email, contact_phone, contact_address, academic_status) VALUES
    (1, 7,  'SV2026001', 'Student One',       '2005-03-14', 'student1@student.example',      '0901000001', '101 Campus Way, Building A',  'ACTIVE'),
    (2, 8,  'SV2026002', 'Student Two',       '2005-07-22', 'student2@student.example',      '0901000002', '202 Oak Avenue, Unit 4',      'ACTIVE'),
    (3, 9,  'SV2026003', 'Student Three',     '2005-11-08', 'student3@student.example',      '0901000003', '303 Pine Road, Unit 7',       'ACTIVE'),
    (4, 10, 'SV2026004', 'Teaching Asst Four','2003-01-19', 'ta_multi@university.example',   '0901000004', '404 Cedar Lane, Office 2',    'ACTIVE'),
    (5, 11, 'SV2026005', 'Disabled Student',  '2004-09-30', 'disabled_user@student.example', '0901000005', '505 Maple Street, Unit 9',    'SUSPENDED');

SELECT setval('student_profiles_id_seq', (SELECT MAX(id) FROM student_profiles));

-- ----------------------------------------------------------------------------
-- 8. Courses & Lecturer Assignments
-- ----------------------------------------------------------------------------
INSERT INTO courses (id, course_code, term, title, credits, is_active) VALUES
    (1, 'CS101',  '2026-S1', 'Introduction to Computer Science', 3, TRUE),
    (2, 'DB301',  '2026-S1', 'Database Security & Administration', 3, TRUE),
    (3, 'SEC201', '2026-S1', 'Web Application Security', 3, TRUE);

SELECT setval('courses_id_seq', (SELECT MAX(id) FROM courses));

-- lecturer1 teaches CS101 and SEC201; lecturer2 teaches DB301; ta_multi teaches SEC201
INSERT INTO course_assignments (course_id, lecturer_user_id, assigned_by, is_active) VALUES
    (1, 5, 4, TRUE),
    (3, 5, 4, TRUE),
    (2, 6, 4, TRUE),
    (3, 10, 4, TRUE);

-- ----------------------------------------------------------------------------
-- 9. Enrollments (includes 1 DROPPED row for edge-case testing)
-- ----------------------------------------------------------------------------
INSERT INTO enrollments (id, student_id, course_id, status, enrolled_by) VALUES
    (1, 1, 1, 'ENROLLED', 4),  -- student1 in CS101
    (2, 1, 2, 'ENROLLED', 4),  -- student1 in DB301
    (3, 2, 1, 'ENROLLED', 4),  -- student2 in CS101
    (4, 2, 2, 'DROPPED',  4),  -- student2 dropped DB301 (EC-5 test)
    (5, 3, 2, 'ENROLLED', 4),  -- student3 in DB301
    (6, 3, 3, 'ENROLLED', 4),  -- student3 in SEC201
    (7, 4, 1, 'ENROLLED', 4);  -- ta_multi enrolled in CS101 (NOT teaching CS101)

SELECT setval('enrollments_id_seq', (SELECT MAX(id) FROM enrollments));

-- ----------------------------------------------------------------------------
-- 10. Grades (initial valid grades with optimistic locking version=1)
-- ----------------------------------------------------------------------------
INSERT INTO grades (enrollment_id, score, status, remarks, version, created_by, updated_by) VALUES
    (1, 8.50, 'DRAFT',     'Midterm & Lab',    1, 5, 5),   -- student1 CS101 by lecturer1
    (2, 9.00, 'FINALIZED', 'Final verified',   1, 6, 6),   -- student1 DB301 by lecturer2
    (3, 7.25, 'DRAFT',     'Midterm score',    1, 5, 5),   -- student2 CS101 by lecturer1
    (5, 8.00, 'DRAFT',     'Lab assessment',   1, 6, 6),   -- student3 DB301 by lecturer2
    (6, 8.75, 'DRAFT',     'Security project', 1, 10, 10); -- student3 SEC201 by ta_multi

-- ----------------------------------------------------------------------------
-- 11. Initial Audit Log Entries (separate single-row INSERTs so each trigger
--     call sees the committed/command-prior row_hash for hash chaining)
-- ----------------------------------------------------------------------------
INSERT INTO audit_logs (acting_user_id, acting_username, event_type, target_resource, result, details)
VALUES (1, 'admin1', 'USER_DISABLED', 'user:11', 'SUCCESS', '{"reason": "initial suspended student seed account"}'::jsonb);

INSERT INTO audit_logs (acting_user_id, acting_username, event_type, target_resource, result, details)
VALUES (1, 'admin1', 'ROLE_ASSIGNED', 'user:10', 'SUCCESS', '{"roles": ["lecturer", "student"], "note": "seed multi-role TA"}'::jsonb);

COMMIT;
