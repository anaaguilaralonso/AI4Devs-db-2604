-- ============================================================================
-- Migración de datos: schema legacy (Prisma v1) → recruiting v4
--
-- PREREQUISITOS:
--   1. 00_verify_pre_migration.sql
--   2. 01_create_v4_tables.sql
--   3. 00_crypto_functions.sql (+ encryption_key en sesión)
--   4. Este script
--
-- Variables psql requeridas:
--   encryption_key  — mínimo 32 caracteres (misma clave que usará la app en prod)
--
-- Tablas origen (legacy, PascalCase):
--   "Candidate", "Education", "WorkExperience", "Resume"
-- ============================================================================

\set ON_ERROR_STOP on

-- --------------------------------------------------------------------------
-- 0. Validaciones previas
-- --------------------------------------------------------------------------

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'Candidate'
  ) THEN
    RAISE EXCEPTION 'Tabla legacy "Candidate" no encontrada. ¿Ya migraste o no hay datos legacy?';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'candidate'
  ) THEN
    RAISE EXCEPTION 'Tabla v4 "candidate" no encontrada. Ejecuta primero 01_create_v4_tables.sql';
  END IF;
END $$;

-- --------------------------------------------------------------------------
-- 1. Contexto de sesión (cifrado PII + auditoría)
-- --------------------------------------------------------------------------

SELECT set_config('app.encryption_key', :'encryption_key', false);

DO $$
BEGIN
  IF length(trim(current_setting('app.encryption_key', true))) < 32 THEN
    RAISE EXCEPTION 'encryption_key debe tener al menos 32 caracteres';
  END IF;
END $$;

-- --------------------------------------------------------------------------
-- 2. Desactivar RLS temporalmente (FORCE RLS bloquea incluso al owner)
-- --------------------------------------------------------------------------

ALTER TABLE company         DISABLE ROW LEVEL SECURITY;
ALTER TABLE employee        DISABLE ROW LEVEL SECURITY;
ALTER TABLE position        DISABLE ROW LEVEL SECURITY;
ALTER TABLE candidate       DISABLE ROW LEVEL SECURITY;
ALTER TABLE application     DISABLE ROW LEVEL SECURITY;
ALTER TABLE interview       DISABLE ROW LEVEL SECURITY;
ALTER TABLE education       DISABLE ROW LEVEL SECURITY;
ALTER TABLE work_experience DISABLE ROW LEVEL SECURITY;
ALTER TABLE resume          DISABLE ROW LEVEL SECURITY;

BEGIN;

-- --------------------------------------------------------------------------
-- 3. Entidades padre (no existían en el schema legacy)
--    Una company + employee + position mínima para que los candidatos
--    sigan siendo visibles bajo RLS tras la migración.
-- --------------------------------------------------------------------------

INSERT INTO company (id, name, website, created_at, updated_at)
VALUES (1, 'eDreams (migración legacy)', 'https://www.edreams.com', NOW(), NOW())
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('company', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM company)));

INSERT INTO employee (id, company_id, first_name, last_name, email, role, is_active, created_at, updated_at)
VALUES (
  1, 1,
  'Sistema', 'Migración',
  'migration-system@edreams.internal',
  'admin', true, NOW(), NOW()
)
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('employee', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM employee)));

INSERT INTO interview_flow (id, company_id, name, description, created_at, updated_at)
VALUES (1, 1, 'Flujo legacy', 'Flujo creado automáticamente en migración v4', NOW(), NOW())
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('interview_flow', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM interview_flow)));

INSERT INTO interview_type (id, company_id, name, description, created_at, updated_at)
VALUES (1, 1, 'Screening', 'Tipo creado en migración legacy', NOW(), NOW())
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('interview_type', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM interview_type)));

INSERT INTO interview_step (id, interview_flow_id, interview_type_id, name, order_index, created_at, updated_at)
VALUES (1, 1, 1, 'Paso inicial', 1.00, NOW(), NOW())
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('interview_step', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM interview_step)));

INSERT INTO position (
  id, company_id, interview_flow_id, created_by, contact_employee_id,
  title, status, employment_type, headcount, currency,
  published_at, created_at, updated_at
)
VALUES (
  1, 1, 1, 1, 1,
  'Pool candidatos legacy', 'closed', 'full_time', 999, 'EUR',
  NOW(), NOW(), NOW()
)
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('position', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM position)));

-- --------------------------------------------------------------------------
-- 4. Candidatos: texto plano → PII cifrada
-- --------------------------------------------------------------------------

INSERT INTO candidate (
  id,
  first_name_encrypted,
  last_name_encrypted,
  email_encrypted,
  email_hmac,
  phone_encrypted,
  address_encrypted,
  source,
  gdpr_consent,
  gdpr_consent_at,
  created_at,
  updated_at
)
SELECT
  c.id,
  encrypt_pii(c."firstName"),
  encrypt_pii(c."lastName"),
  encrypt_pii(c.email),
  hash_email(c.email),
  encrypt_pii(c.phone),
  encrypt_pii(c.address),
  'direct_application'::candidate_source,
  true,
  NOW(),
  NOW(),
  NOW()
FROM "Candidate" c
WHERE NOT EXISTS (SELECT 1 FROM candidate nc WHERE nc.id = c.id)
ON CONFLICT (id) DO NOTHING;

SELECT setval(
  pg_get_serial_sequence('candidate', 'id'),
  GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM candidate))
);

-- --------------------------------------------------------------------------
-- 5. Educación
-- --------------------------------------------------------------------------

INSERT INTO education (
  id, candidate_id, institution, title,
  start_date, end_date, created_at, updated_at
)
SELECT
  e.id,
  e."candidateId",
  e.institution,
  e.title,
  e."startDate" AT TIME ZONE 'UTC',
  e."endDate"   AT TIME ZONE 'UTC',
  NOW(),
  NOW()
FROM "Education" e
WHERE EXISTS (SELECT 1 FROM candidate c WHERE c.id = e."candidateId")
  AND NOT EXISTS (SELECT 1 FROM education ne WHERE ne.id = e.id)
ON CONFLICT (id) DO NOTHING;

SELECT setval(
  pg_get_serial_sequence('education', 'id'),
  GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM education))
);

-- --------------------------------------------------------------------------
-- 6. Experiencia laboral
-- --------------------------------------------------------------------------

INSERT INTO work_experience (
  id, candidate_id, company, position, description,
  start_date, end_date, created_at, updated_at
)
SELECT
  w.id,
  w."candidateId",
  w.company,
  w.position,
  w.description,
  w."startDate" AT TIME ZONE 'UTC',
  w."endDate"   AT TIME ZONE 'UTC',
  NOW(),
  NOW()
FROM "WorkExperience" w
WHERE EXISTS (SELECT 1 FROM candidate c WHERE c.id = w."candidateId")
  AND NOT EXISTS (SELECT 1 FROM work_experience nw WHERE nw.id = w.id)
ON CONFLICT (id) DO NOTHING;

SELECT setval(
  pg_get_serial_sequence('work_experience', 'id'),
  GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM work_experience))
);

-- --------------------------------------------------------------------------
-- 7. Currículums (mapeo fileType → enum)
-- --------------------------------------------------------------------------

INSERT INTO resume (
  id, candidate_id, file_path, file_type,
  upload_date, created_at, updated_at
)
SELECT
  r.id,
  r."candidateId",
  r."filePath",
  CASE lower(trim(r."fileType"))
    WHEN 'pdf'  THEN 'pdf'::resume_file_type
    WHEN 'docx' THEN 'docx'::resume_file_type
    WHEN 'doc'  THEN 'doc'::resume_file_type
    WHEN 'txt'  THEN 'txt'::resume_file_type
    WHEN 'jpg'  THEN 'jpg'::resume_file_type
    WHEN 'jpeg' THEN 'jpg'::resume_file_type
    WHEN 'png'  THEN 'png'::resume_file_type
    ELSE 'pdf'::resume_file_type
  END,
  r."uploadDate" AT TIME ZONE 'UTC',
  NOW(),
  NOW()
FROM "Resume" r
WHERE EXISTS (SELECT 1 FROM candidate c WHERE c.id = r."candidateId")
  AND NOT EXISTS (SELECT 1 FROM resume nr WHERE nr.id = r.id)
ON CONFLICT (id) DO NOTHING;

SELECT setval(
  pg_get_serial_sequence('resume', 'id'),
  GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM resume))
);

-- --------------------------------------------------------------------------
-- 8. Applications (necesarias para visibilidad bajo RLS)
-- --------------------------------------------------------------------------

INSERT INTO application (
  id, position_id, candidate_id, created_by,
  status, application_date, created_at, updated_at
)
SELECT
  c.id,
  1,
  c.id,
  1,
  'pending'::application_status,
  NOW(),
  NOW(),
  NOW()
FROM "Candidate" c
WHERE EXISTS (SELECT 1 FROM candidate nc WHERE nc.id = c.id)
  AND NOT EXISTS (SELECT 1 FROM application a WHERE a.candidate_id = c.id AND a.position_id = 1)
ON CONFLICT (position_id, candidate_id) DO NOTHING;

SELECT setval(
  pg_get_serial_sequence('application', 'id'),
  GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM application))
);

-- --------------------------------------------------------------------------
-- 9. Log de consentimiento (trazabilidad GDPR)
-- --------------------------------------------------------------------------

INSERT INTO candidate_consent_log (candidate_id, consent, reason, recorded_by, created_at)
SELECT
  c.id,
  true,
  'Consentimiento inferido en migración desde schema legacy (v1)',
  1,
  NOW()
FROM candidate c
WHERE NOT EXISTS (
  SELECT 1 FROM candidate_consent_log l WHERE l.candidate_id = c.id
);

-- --------------------------------------------------------------------------
-- 10. Verificación de conteos
-- --------------------------------------------------------------------------

DO $$
DECLARE
  legacy_candidates INT;
  new_candidates    INT;
  legacy_education  INT;
  new_education     INT;
  legacy_work       INT;
  new_work          INT;
  legacy_resumes    INT;
  new_resumes       INT;
BEGIN
  SELECT COUNT(*) INTO legacy_candidates FROM "Candidate";
  SELECT COUNT(*) INTO new_candidates    FROM candidate;
  SELECT COUNT(*) INTO legacy_education  FROM "Education";
  SELECT COUNT(*) INTO new_education     FROM education;
  SELECT COUNT(*) INTO legacy_work       FROM "WorkExperience";
  SELECT COUNT(*) INTO new_work          FROM work_experience;
  SELECT COUNT(*) INTO legacy_resumes    FROM "Resume";
  SELECT COUNT(*) INTO new_resumes       FROM resume;

  IF legacy_candidates <> new_candidates THEN
    RAISE EXCEPTION 'Mismatch candidatos: legacy=% v4=%', legacy_candidates, new_candidates;
  END IF;
  IF legacy_education <> new_education THEN
    RAISE EXCEPTION 'Mismatch educación: legacy=% v4=%', legacy_education, new_education;
  END IF;
  IF legacy_work <> new_work THEN
    RAISE EXCEPTION 'Mismatch experiencia: legacy=% v4=%', legacy_work, new_work;
  END IF;
  IF legacy_resumes <> new_resumes THEN
    RAISE EXCEPTION 'Mismatch resumes: legacy=% v4=%', legacy_resumes, new_resumes;
  END IF;

  RAISE NOTICE 'Migración OK — candidatos: %, educación: %, experiencia: %, resumes: %',
    new_candidates, new_education, new_work, new_resumes;
END $$;

COMMIT;

-- RLS se activa en v4_extensions.sql (después de este script)
