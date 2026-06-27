-- Re-cifra candidatos desde tablas _legacy_* cuando la ENCRYPTION_KEY cambió.
-- Uso: psql $DATABASE_URL -v encryption_key="'$ENCRYPTION_KEY'" -f prisma/sql/reencrypt_from_legacy.sql

\set ON_ERROR_STOP on

SELECT set_config('app.encryption_key', :'encryption_key', false);

DO $$
BEGIN
  IF length(trim(current_setting('app.encryption_key', true))) < 32 THEN
    RAISE EXCEPTION 'encryption_key debe tener al menos 32 caracteres';
  END IF;
END $$;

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

DROP TRIGGER IF EXISTS consent_log_immutable ON candidate_consent_log;

DELETE FROM application;
DELETE FROM candidate_consent_log;
DELETE FROM interview_result_history;
DELETE FROM application_status_history;
DELETE FROM education;
DELETE FROM work_experience;
DELETE FROM resume;
DELETE FROM candidate;

INSERT INTO candidate (
  id, first_name_encrypted, last_name_encrypted, email_encrypted, email_hmac,
  phone_encrypted, address_encrypted, source, gdpr_consent, gdpr_consent_at,
  created_at, updated_at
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
  true, NOW(), NOW(), NOW()
FROM _legacy_candidate c;

SELECT setval(pg_get_serial_sequence('candidate', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM candidate)));

INSERT INTO education (id, candidate_id, institution, title, start_date, end_date, created_at, updated_at)
SELECT id, "candidateId", institution, title, "startDate" AT TIME ZONE 'UTC', "endDate" AT TIME ZONE 'UTC', NOW(), NOW()
FROM _legacy_education;

SELECT setval(pg_get_serial_sequence('education', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM education)));

INSERT INTO work_experience (id, candidate_id, company, position, description, start_date, end_date, created_at, updated_at)
SELECT id, "candidateId", company, position, description, "startDate" AT TIME ZONE 'UTC', "endDate" AT TIME ZONE 'UTC', NOW(), NOW()
FROM _legacy_work_experience;

SELECT setval(pg_get_serial_sequence('work_experience', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM work_experience)));

INSERT INTO resume (id, candidate_id, file_path, file_type, upload_date, created_at, updated_at)
SELECT id, "candidateId", "filePath",
  CASE lower(trim("fileType"))
    WHEN 'pdf' THEN 'pdf'::resume_file_type WHEN 'docx' THEN 'docx'::resume_file_type
    WHEN 'doc' THEN 'doc'::resume_file_type WHEN 'txt' THEN 'txt'::resume_file_type
    WHEN 'jpg' THEN 'jpg'::resume_file_type WHEN 'jpeg' THEN 'jpg'::resume_file_type
    WHEN 'png' THEN 'png'::resume_file_type ELSE 'pdf'::resume_file_type
  END,
  "uploadDate" AT TIME ZONE 'UTC', NOW(), NOW()
FROM _legacy_resume;

SELECT setval(pg_get_serial_sequence('resume', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM resume)));

INSERT INTO application (id, position_id, candidate_id, created_by, status, application_date, created_at, updated_at)
SELECT c.id, 1, c.id, 1, 'pending'::application_status, NOW(), NOW(), NOW()
FROM _legacy_candidate c;

SELECT setval(pg_get_serial_sequence('application', 'id'), GREATEST(1, (SELECT COALESCE(MAX(id), 1) FROM application)));

INSERT INTO candidate_consent_log (candidate_id, consent, reason, recorded_by, created_at)
SELECT id, true, 'Re-cifrado desde _legacy_* con clave actual', 1, NOW()
FROM candidate;

CREATE TRIGGER consent_log_immutable
BEFORE UPDATE OR DELETE ON candidate_consent_log
FOR EACH ROW EXECUTE FUNCTION prevent_consent_log_update();

COMMIT;

ALTER TABLE company         ENABLE ROW LEVEL SECURITY;
ALTER TABLE employee        ENABLE ROW LEVEL SECURITY;
ALTER TABLE position        ENABLE ROW LEVEL SECURITY;
ALTER TABLE candidate       ENABLE ROW LEVEL SECURITY;
ALTER TABLE application     ENABLE ROW LEVEL SECURITY;
ALTER TABLE interview       ENABLE ROW LEVEL SECURITY;
ALTER TABLE education       ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_experience ENABLE ROW LEVEL SECURITY;
ALTER TABLE resume          ENABLE ROW LEVEL SECURITY;
