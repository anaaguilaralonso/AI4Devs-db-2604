-- Capa de compatibilidad: vistas PascalCase + triggers para Prisma legacy (sin tocar src/)
\set ON_ERROR_STOP on

-- --------------------------------------------------------------------------
-- 1. Eliminar tablas físicas legacy (datos ya están en tablas v4)
-- --------------------------------------------------------------------------

ALTER TABLE IF EXISTS "Education" DROP CONSTRAINT IF EXISTS "Education_candidateId_fkey";
ALTER TABLE IF EXISTS "WorkExperience" DROP CONSTRAINT IF EXISTS "WorkExperience_candidateId_fkey";
ALTER TABLE IF EXISTS "Resume" DROP CONSTRAINT IF EXISTS "Resume_candidateId_fkey";

DROP TABLE IF EXISTS "Resume" CASCADE;
DROP TABLE IF EXISTS "WorkExperience" CASCADE;
DROP TABLE IF EXISTS "Education" CASCADE;
DROP TABLE IF EXISTS "Candidate" CASCADE;

DROP TABLE IF EXISTS _legacy_resume CASCADE;
DROP TABLE IF EXISTS _legacy_work_experience CASCADE;
DROP TABLE IF EXISTS _legacy_education CASCADE;
DROP TABLE IF EXISTS _legacy_candidate CASCADE;

-- --------------------------------------------------------------------------
-- 2. Funciones auxiliares
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION compat_to_resume_file_type(p_file_type TEXT)
RETURNS resume_file_type AS $$
DECLARE
  n TEXT := lower(trim(p_file_type));
BEGIN
  IF n = 'application/pdf' THEN RETURN 'pdf'::resume_file_type; END IF;
  IF n = 'application/msword' THEN RETURN 'doc'::resume_file_type; END IF;
  IF n = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' THEN RETURN 'docx'::resume_file_type; END IF;
  IF n = 'text/plain' THEN RETURN 'txt'::resume_file_type; END IF;
  IF n IN ('image/jpeg', 'image/jpg') THEN RETURN 'jpg'::resume_file_type; END IF;
  IF n = 'image/png' THEN RETURN 'png'::resume_file_type; END IF;
  n := regexp_replace(n, '^\./', '');
  RETURN CASE n
    WHEN 'pdf' THEN 'pdf'::resume_file_type
    WHEN 'docx' THEN 'docx'::resume_file_type
    WHEN 'doc' THEN 'doc'::resume_file_type
    WHEN 'txt' THEN 'txt'::resume_file_type
    WHEN 'jpg' THEN 'jpg'::resume_file_type
    WHEN 'jpeg' THEN 'jpg'::resume_file_type
    WHEN 'png' THEN 'png'::resume_file_type
    ELSE 'pdf'::resume_file_type
  END;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- --------------------------------------------------------------------------
-- 3. Vista Candidate + triggers
-- --------------------------------------------------------------------------

CREATE OR REPLACE VIEW "Candidate" AS
SELECT
  c.id,
  left(decrypt_pii(c.first_name_encrypted), 100)::varchar(100) AS "firstName",
  left(decrypt_pii(c.last_name_encrypted), 100)::varchar(100)   AS "lastName",
  left(decrypt_pii(c.email_encrypted), 255)::varchar(255)       AS email,
  left(decrypt_pii(c.phone_encrypted), 15)::varchar(15)         AS phone,
  left(decrypt_pii(c.address_encrypted), 100)::varchar(100)     AS address
FROM candidate c
WHERE c.deleted_at IS NULL AND c.gdpr_anonymized_at IS NULL;

CREATE OR REPLACE FUNCTION compat_candidate_insert()
RETURNS TRIGGER AS $$
DECLARE
  new_id INT;
BEGIN
  INSERT INTO candidate (
    first_name_encrypted, last_name_encrypted, email_encrypted, email_hmac,
    phone_encrypted, address_encrypted, source, gdpr_consent, gdpr_consent_at
  ) VALUES (
    encrypt_pii(NEW."firstName"),
    encrypt_pii(NEW."lastName"),
    encrypt_pii(NEW.email),
    hash_email(NEW.email),
    encrypt_pii(NEW.phone),
    encrypt_pii(NEW.address),
    'direct_application',
    true,
    NOW()
  )
  RETURNING id INTO new_id;

  INSERT INTO application (position_id, candidate_id, created_by, application_date, status)
  VALUES (1, new_id, 1, NOW(), 'pending')
  ON CONFLICT (position_id, candidate_id) DO NOTHING;

  INSERT INTO candidate_consent_log (candidate_id, consent, recorded_by)
  VALUES (new_id, true, 1);

  NEW.id := new_id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_candidate_update()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE candidate SET
    first_name_encrypted = encrypt_pii(NEW."firstName"),
    last_name_encrypted  = encrypt_pii(NEW."lastName"),
    email_encrypted      = encrypt_pii(NEW.email),
    email_hmac           = hash_email(NEW.email),
    phone_encrypted      = encrypt_pii(NEW.phone),
    address_encrypted    = encrypt_pii(NEW.address),
    updated_at           = NOW()
  WHERE id = OLD.id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_candidate_delete()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE candidate SET deleted_at = NOW(), updated_at = NOW() WHERE id = OLD.id;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compat_candidate_insert_tr ON "Candidate";
DROP TRIGGER IF EXISTS compat_candidate_update_tr ON "Candidate";
DROP TRIGGER IF EXISTS compat_candidate_delete_tr ON "Candidate";

CREATE TRIGGER compat_candidate_insert_tr
  INSTEAD OF INSERT ON "Candidate"
  FOR EACH ROW EXECUTE FUNCTION compat_candidate_insert();

CREATE TRIGGER compat_candidate_update_tr
  INSTEAD OF UPDATE ON "Candidate"
  FOR EACH ROW EXECUTE FUNCTION compat_candidate_update();

CREATE TRIGGER compat_candidate_delete_tr
  INSTEAD OF DELETE ON "Candidate"
  FOR EACH ROW EXECUTE FUNCTION compat_candidate_delete();

-- --------------------------------------------------------------------------
-- 4. Vista Education + triggers
-- --------------------------------------------------------------------------

CREATE OR REPLACE VIEW "Education" AS
SELECT
  e.id,
  e.institution,
  e.title,
  e.start_date AS "startDate",
  e.end_date   AS "endDate",
  e.candidate_id AS "candidateId"
FROM education e
WHERE e.deleted_at IS NULL;

CREATE OR REPLACE FUNCTION compat_education_insert()
RETURNS TRIGGER AS $$
DECLARE new_id INT;
BEGIN
  INSERT INTO education (institution, title, start_date, end_date, candidate_id)
  VALUES (NEW.institution, NEW.title, NEW."startDate", NEW."endDate", NEW."candidateId")
  RETURNING id INTO new_id;
  NEW.id := new_id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_education_update()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE education SET
    institution = NEW.institution,
    title = NEW.title,
    start_date = NEW."startDate",
    end_date = NEW."endDate",
    candidate_id = NEW."candidateId",
    updated_at = NOW()
  WHERE id = OLD.id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_education_delete()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE education SET deleted_at = NOW(), updated_at = NOW() WHERE id = OLD.id;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compat_education_insert_tr ON "Education";
DROP TRIGGER IF EXISTS compat_education_update_tr ON "Education";
DROP TRIGGER IF EXISTS compat_education_delete_tr ON "Education";

CREATE TRIGGER compat_education_insert_tr INSTEAD OF INSERT ON "Education" FOR EACH ROW EXECUTE FUNCTION compat_education_insert();
CREATE TRIGGER compat_education_update_tr INSTEAD OF UPDATE ON "Education" FOR EACH ROW EXECUTE FUNCTION compat_education_update();
CREATE TRIGGER compat_education_delete_tr INSTEAD OF DELETE ON "Education" FOR EACH ROW EXECUTE FUNCTION compat_education_delete();

-- --------------------------------------------------------------------------
-- 5. Vista WorkExperience + triggers
-- --------------------------------------------------------------------------

CREATE OR REPLACE VIEW "WorkExperience" AS
SELECT
  w.id,
  w.company,
  w.position,
  w.description,
  w.start_date AS "startDate",
  w.end_date   AS "endDate",
  w.candidate_id AS "candidateId"
FROM work_experience w
WHERE w.deleted_at IS NULL;

CREATE OR REPLACE FUNCTION compat_work_experience_insert()
RETURNS TRIGGER AS $$
DECLARE new_id INT;
BEGIN
  INSERT INTO work_experience (company, position, description, start_date, end_date, candidate_id)
  VALUES (NEW.company, NEW.position, NEW.description, NEW."startDate", NEW."endDate", NEW."candidateId")
  RETURNING id INTO new_id;
  NEW.id := new_id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_work_experience_update()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE work_experience SET
    company = NEW.company,
    position = NEW.position,
    description = NEW.description,
    start_date = NEW."startDate",
    end_date = NEW."endDate",
    candidate_id = NEW."candidateId",
    updated_at = NOW()
  WHERE id = OLD.id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_work_experience_delete()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE work_experience SET deleted_at = NOW(), updated_at = NOW() WHERE id = OLD.id;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compat_work_experience_insert_tr ON "WorkExperience";
DROP TRIGGER IF EXISTS compat_work_experience_update_tr ON "WorkExperience";
DROP TRIGGER IF EXISTS compat_work_experience_delete_tr ON "WorkExperience";

CREATE TRIGGER compat_work_experience_insert_tr INSTEAD OF INSERT ON "WorkExperience" FOR EACH ROW EXECUTE FUNCTION compat_work_experience_insert();
CREATE TRIGGER compat_work_experience_update_tr INSTEAD OF UPDATE ON "WorkExperience" FOR EACH ROW EXECUTE FUNCTION compat_work_experience_update();
CREATE TRIGGER compat_work_experience_delete_tr INSTEAD OF DELETE ON "WorkExperience" FOR EACH ROW EXECUTE FUNCTION compat_work_experience_delete();

-- --------------------------------------------------------------------------
-- 6. Vista Resume + triggers
-- --------------------------------------------------------------------------

CREATE OR REPLACE VIEW "Resume" AS
SELECT
  r.id,
  r.file_path AS "filePath",
  r.file_type::text AS "fileType",
  r.upload_date AS "uploadDate",
  r.candidate_id AS "candidateId"
FROM resume r
WHERE r.deleted_at IS NULL;

CREATE OR REPLACE FUNCTION compat_resume_insert()
RETURNS TRIGGER AS $$
DECLARE new_id INT;
BEGIN
  INSERT INTO resume (file_path, file_type, upload_date, candidate_id)
  VALUES (
    NEW."filePath",
    compat_to_resume_file_type(NEW."fileType"),
    COALESCE(NEW."uploadDate", NOW()),
    NEW."candidateId"
  )
  RETURNING id INTO new_id;
  NEW.id := new_id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_resume_update()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE resume SET
    file_path = NEW."filePath",
    file_type = compat_to_resume_file_type(NEW."fileType"),
    upload_date = NEW."uploadDate",
    candidate_id = NEW."candidateId",
    updated_at = NOW()
  WHERE id = OLD.id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION compat_resume_delete()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE resume SET deleted_at = NOW(), updated_at = NOW() WHERE id = OLD.id;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compat_resume_insert_tr ON "Resume";
DROP TRIGGER IF EXISTS compat_resume_update_tr ON "Resume";
DROP TRIGGER IF EXISTS compat_resume_delete_tr ON "Resume";

CREATE TRIGGER compat_resume_insert_tr INSTEAD OF INSERT ON "Resume" FOR EACH ROW EXECUTE FUNCTION compat_resume_insert();
CREATE TRIGGER compat_resume_update_tr INSTEAD OF UPDATE ON "Resume" FOR EACH ROW EXECUTE FUNCTION compat_resume_update();
CREATE TRIGGER compat_resume_delete_tr INSTEAD OF DELETE ON "Resume" FOR EACH ROW EXECUTE FUNCTION compat_resume_delete();

-- --------------------------------------------------------------------------
-- 7. Permisos sobre vistas
-- --------------------------------------------------------------------------

GRANT SELECT, INSERT, UPDATE, DELETE ON "Candidate", "Education", "WorkExperience", "Resume" TO "LTIdbUser";

-- --------------------------------------------------------------------------
-- 8. Verificación
-- --------------------------------------------------------------------------

DO $$
DECLARE
  vc INT; ve INT; vw INT; vr INT;
BEGIN
  SELECT COUNT(*) INTO vc FROM "Candidate";
  SELECT COUNT(*) INTO ve FROM "Education";
  SELECT COUNT(*) INTO vw FROM "WorkExperience";
  SELECT COUNT(*) INTO vr FROM "Resume";

  IF vc = 0 THEN
    RAISE EXCEPTION 'Vista Candidate vacía tras compat layer';
  END IF;

  RAISE NOTICE 'Compat OK — Candidate: %, Education: %, WorkExperience: %, Resume: %', vc, ve, vw, vr;
END $$;
