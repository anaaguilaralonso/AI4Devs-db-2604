-- ============================================================================
-- Recruiting v4 — SQL complementario (ejecutar DESPUÉS de prisma migrate)
-- Cubre: extensiones, funciones, CHECK constraints, índices parciales,
--        triggers, vistas, RLS, roles y permisos.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

REVOKE ALL ON SCHEMA audit FROM PUBLIC;

-- --------------------------------------------------------------------------
-- Funciones de contexto y cifrado PII
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION app_encryption_key()
RETURNS TEXT AS $$
DECLARE
  k TEXT;
BEGIN
  k := current_setting('app.encryption_key', true);
  IF k IS NULL OR LENGTH(k) < 32 THEN
    RAISE EXCEPTION 'app.encryption_key not set or too short (min 32 chars). Inject from Secrets Manager before PII access.';
  END IF;
  RETURN k;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER;

CREATE OR REPLACE FUNCTION app_current_employee_id()
RETURNS INT AS $$
  SELECT NULLIF(current_setting('app.current_employee_id', true), '')::INT;
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_current_company_id()
RETURNS INT AS $$
  SELECT NULLIF(current_setting('app.current_company_id', true), '')::INT;
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_current_role()
RETURNS TEXT AS $$
  SELECT NULLIF(current_setting('app.current_role', true), '');
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_auth_subject()
RETURNS UUID AS $$
  SELECT NULLIF(current_setting('app.auth_subject', true), '')::UUID;
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_audit_actor()
RETURNS INT AS $$
DECLARE
  actor INT;
BEGIN
  actor := app_current_employee_id();
  IF actor IS NULL THEN
    RAISE EXCEPTION 'app.current_employee_id must be set before mutations. Check session context.';
  END IF;
  RETURN actor;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER;

CREATE OR REPLACE FUNCTION encrypt_pii(plaintext TEXT)
RETURNS BYTEA AS $$
  SELECT CASE
    WHEN plaintext IS NULL THEN NULL
    ELSE pgp_sym_encrypt(plaintext, app_encryption_key(), 'cipher-algo=aes256, compress-algo=0')
  END;
$$ LANGUAGE sql STABLE SECURITY DEFINER;

CREATE OR REPLACE FUNCTION decrypt_pii(ciphertext BYTEA)
RETURNS TEXT AS $$
  SELECT CASE
    WHEN ciphertext IS NULL THEN NULL
    ELSE pgp_sym_decrypt(ciphertext, app_encryption_key())::TEXT
  END;
$$ LANGUAGE sql STABLE SECURITY DEFINER;

CREATE OR REPLACE FUNCTION hash_email(normalized_email TEXT)
RETURNS BYTEA AS $$
  SELECT hmac(lower(trim(normalized_email)), app_encryption_key(), 'sha256');
$$ LANGUAGE sql STABLE SECURITY DEFINER;

-- --------------------------------------------------------------------------
-- CHECK constraints (no soportados por Prisma)
-- --------------------------------------------------------------------------

ALTER TABLE company ADD CONSTRAINT company_name_length CHECK (LENGTH(TRIM(name)) >= 3);
ALTER TABLE company ADD CONSTRAINT company_website_format CHECK (website IS NULL OR website LIKE 'http%');
ALTER TABLE company ADD CONSTRAINT company_dates_order CHECK (created_at <= updated_at);

ALTER TABLE employee ADD CONSTRAINT employee_name_not_empty CHECK (LENGTH(TRIM(first_name)) > 0 AND LENGTH(TRIM(last_name)) > 0);
ALTER TABLE employee ADD CONSTRAINT employee_email_not_empty CHECK (LENGTH(TRIM(email)) > 0);
ALTER TABLE employee ADD CONSTRAINT employee_dates_order CHECK (created_at <= updated_at);

ALTER TABLE interview_type ADD CONSTRAINT interview_type_name_not_empty CHECK (LENGTH(TRIM(name)) > 0);
ALTER TABLE interview_type ADD CONSTRAINT interview_type_dates_order CHECK (created_at <= updated_at);

ALTER TABLE interview_flow ADD CONSTRAINT interview_flow_name_not_empty CHECK (LENGTH(TRIM(name)) > 0);
ALTER TABLE interview_flow ADD CONSTRAINT interview_flow_dates_order CHECK (created_at <= updated_at);

ALTER TABLE interview_step ADD CONSTRAINT interview_step_name_not_empty CHECK (LENGTH(TRIM(name)) > 0);
ALTER TABLE interview_step ADD CONSTRAINT interview_step_order_positive CHECK (order_index > 0);
ALTER TABLE interview_step ADD CONSTRAINT interview_step_dates_order CHECK (created_at <= updated_at);

ALTER TABLE position ADD CONSTRAINT position_title_not_empty CHECK (LENGTH(TRIM(title)) > 0);
ALTER TABLE position ADD CONSTRAINT position_salary_min_positive CHECK (salary_min IS NULL OR salary_min >= 0);
ALTER TABLE position ADD CONSTRAINT position_salary_max_positive CHECK (salary_max IS NULL OR salary_max >= 0);
ALTER TABLE position ADD CONSTRAINT position_salary_range CHECK (
  (salary_min IS NULL AND salary_max IS NULL)
  OR (salary_min IS NOT NULL AND salary_max IS NOT NULL AND salary_min <= salary_max)
);
ALTER TABLE position ADD CONSTRAINT position_headcount_positive CHECK (headcount > 0);
ALTER TABLE position ADD CONSTRAINT position_currency_valid CHECK (LENGTH(currency) = 3);
ALTER TABLE position ADD CONSTRAINT position_dates_order CHECK (
  created_at <= updated_at
  AND (published_at IS NULL OR created_at <= published_at)
  AND (closed_at IS NULL OR published_at IS NULL OR published_at <= closed_at)
  AND (application_deadline IS NULL OR published_at IS NULL OR DATE(published_at) <= application_deadline)
);
ALTER TABLE position ADD CONSTRAINT position_closed_must_be_published CHECK (
  (status IN ('closed', 'cancelled') AND published_at IS NOT NULL)
  OR status NOT IN ('closed', 'cancelled')
);

ALTER TABLE candidate ADD CONSTRAINT candidate_linkedin_format CHECK (linkedin_url IS NULL OR linkedin_url LIKE 'http%');
ALTER TABLE candidate ADD CONSTRAINT candidate_gdpr_consent_logic CHECK (
  (gdpr_consent = false AND gdpr_consent_at IS NULL)
  OR (gdpr_consent = true AND gdpr_consent_at IS NOT NULL)
);
ALTER TABLE candidate ADD CONSTRAINT candidate_gdpr_revoke_order CHECK (
  gdpr_consent_revoked_at IS NULL
  OR gdpr_consent_at IS NULL
  OR gdpr_consent_at <= gdpr_consent_revoked_at
);
ALTER TABLE candidate ADD CONSTRAINT candidate_dates_order CHECK (created_at <= updated_at);
ALTER TABLE candidate ADD CONSTRAINT candidate_anonymized_logic CHECK (
  gdpr_anonymized_at IS NULL
  OR (gdpr_consent = false AND deleted_at IS NOT NULL)
);

ALTER TABLE education ADD CONSTRAINT education_institution_not_empty CHECK (LENGTH(TRIM(institution)) > 0);
ALTER TABLE education ADD CONSTRAINT education_title_not_empty CHECK (LENGTH(TRIM(title)) > 0);
ALTER TABLE education ADD CONSTRAINT education_dates CHECK (end_date IS NULL OR start_date <= end_date);

ALTER TABLE work_experience ADD CONSTRAINT work_experience_company_not_empty CHECK (LENGTH(TRIM(company)) > 0);
ALTER TABLE work_experience ADD CONSTRAINT work_experience_position_not_empty CHECK (LENGTH(TRIM(position)) > 0);
ALTER TABLE work_experience ADD CONSTRAINT work_experience_dates CHECK (end_date IS NULL OR start_date <= end_date);

ALTER TABLE resume ADD CONSTRAINT resume_file_path_not_empty CHECK (LENGTH(TRIM(file_path)) > 0);

ALTER TABLE application ADD CONSTRAINT application_rejection_reason_logic CHECK (
  (status = 'rejected' AND rejection_reason_encrypted IS NOT NULL)
  OR (status != 'rejected' AND rejection_reason_encrypted IS NULL)
);
-- application_referral_logic: omitido (PostgreSQL no permite subconsultas en CHECK)
ALTER TABLE application ADD CONSTRAINT application_dates_order CHECK (created_at <= updated_at AND application_date <= created_at);

ALTER TABLE interview ADD CONSTRAINT interview_score_range CHECK (score IS NULL OR (score >= 1 AND score <= 10));
ALTER TABLE interview ADD CONSTRAINT interview_score_result_logic CHECK (
  (result IN ('passed', 'failed') AND score IS NOT NULL AND score >= 1 AND score <= 10)
  OR (result NOT IN ('passed', 'failed') AND score IS NULL)
);
ALTER TABLE interview ADD CONSTRAINT interview_result_requires_employee CHECK (
  (result = 'pending' AND employee_id IS NOT NULL)
  OR (result IN ('passed', 'failed', 'no_show', 'cancelled') AND employee_id IS NOT NULL)
);
ALTER TABLE interview ADD CONSTRAINT interview_no_show_logic CHECK (
  (result = 'no_show' AND interview_date IS NULL AND scheduled_at IS NOT NULL)
  OR (result != 'no_show')
);
ALTER TABLE interview ADD CONSTRAINT interview_cancelled_logic CHECK (
  (result = 'cancelled' AND interview_date IS NULL)
  OR (result != 'cancelled')
);
ALTER TABLE interview ADD CONSTRAINT interview_pending_logic CHECK (
  (result = 'pending' AND interview_date IS NULL)
  OR (result != 'pending')
);
ALTER TABLE interview ADD CONSTRAINT interview_duration_positive CHECK (duration_minutes IS NULL OR duration_minutes > 0);
ALTER TABLE interview ADD CONSTRAINT interview_dates_order CHECK (
  (scheduled_at IS NULL OR interview_date IS NULL OR scheduled_at <= interview_date)
  AND (interview_date IS NULL OR duration_minutes IS NULL OR duration_minutes > 0)
  AND (feedback_submitted_at IS NULL OR result != 'pending')
  AND (created_at <= updated_at)
);

ALTER TABLE candidate_consent_log ADD CONSTRAINT consent_log_reason_logic CHECK (
  (consent = false AND reason IS NOT NULL) OR (consent = true)
);

ALTER TABLE position_status_history ADD CONSTRAINT position_status_different CHECK (previous_status != new_status);
ALTER TABLE position_status_history ADD CONSTRAINT position_status_reason_logic CHECK (
  (new_status IN ('closed', 'cancelled') AND change_reason IS NOT NULL)
  OR (new_status NOT IN ('closed', 'cancelled'))
);

ALTER TABLE position_salary_history ADD CONSTRAINT position_salary_history_new_range CHECK (
  (new_salary_min IS NULL AND new_salary_max IS NULL)
  OR (new_salary_min IS NOT NULL AND new_salary_max IS NOT NULL AND new_salary_min <= new_salary_max)
);
ALTER TABLE position_salary_history ADD CONSTRAINT position_salary_history_old_range CHECK (
  (previous_salary_min IS NULL AND previous_salary_max IS NULL)
  OR (previous_salary_min IS NOT NULL AND previous_salary_max IS NOT NULL AND previous_salary_min <= previous_salary_max)
);

ALTER TABLE application_status_history ADD CONSTRAINT application_status_different CHECK (previous_status != new_status);
ALTER TABLE application_status_history ADD CONSTRAINT application_status_reason_logic CHECK (
  (new_status IN ('rejected', 'withdrawn') AND change_reason IS NOT NULL)
  OR (new_status NOT IN ('rejected', 'withdrawn'))
);

ALTER TABLE interview_result_history ADD CONSTRAINT interview_result_different CHECK (
  previous_result IS DISTINCT FROM new_result
  OR previous_score IS DISTINCT FROM new_score
  OR notes_changed = true
);

ALTER TABLE employee_role_history ADD CONSTRAINT employee_role_different CHECK (previous_role != new_role);

ALTER TABLE audit.pii_access_log ADD CONSTRAINT pii_access_action_check CHECK (action IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'EXPORT'));

-- --------------------------------------------------------------------------
-- Índices parciales (no soportados por Prisma 5.19)
-- --------------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS idx_company_active ON company(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_employee_company_active ON employee(company_id, is_active) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_interview_flow_active ON interview_flow(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_position_active ON position(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_position_published_partial ON position(published_at) WHERE published_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_candidate_auth_subject_partial ON candidate(auth_subject) WHERE auth_subject IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_candidate_active ON candidate(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_candidate_gdpr_consent ON candidate(gdpr_consent) WHERE gdpr_consent = true;
CREATE INDEX IF NOT EXISTS idx_education_active ON education(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_work_experience_active ON work_experience(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_resume_active ON resume(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_application_position_status_active ON application(position_id, status, deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_interview_scheduled_partial ON interview(scheduled_at) WHERE scheduled_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_interview_date_partial ON interview(interview_date) WHERE interview_date IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_interview_scheduled_pending ON interview(employee_id, scheduled_at) WHERE result = 'pending' AND scheduled_at IS NOT NULL;

-- --------------------------------------------------------------------------
-- Triggers de multitenancy e inmutabilidad
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION prevent_company_hard_delete()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'Hard delete not allowed on company. Use UPDATE SET deleted_at = NOW() instead';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS company_no_hard_delete ON company;
CREATE TRIGGER company_no_hard_delete BEFORE DELETE ON company FOR EACH ROW EXECUTE FUNCTION prevent_company_hard_delete();

CREATE OR REPLACE FUNCTION validate_position_employees()
RETURNS TRIGGER AS $$
BEGIN
  IF (SELECT company_id FROM employee WHERE id = NEW.created_by) != NEW.company_id THEN
    RAISE EXCEPTION 'created_by employee must belong to the same company';
  END IF;
  IF (SELECT company_id FROM employee WHERE id = NEW.contact_employee_id) != NEW.company_id THEN
    RAISE EXCEPTION 'contact_employee must belong to the same company';
  END IF;
  IF (SELECT company_id FROM interview_flow WHERE id = NEW.interview_flow_id) != NEW.company_id THEN
    RAISE EXCEPTION 'interview_flow must belong to the same company';
  END IF;
  IF NEW.updated_by IS NOT NULL AND (SELECT company_id FROM employee WHERE id = NEW.updated_by) != NEW.company_id THEN
    RAISE EXCEPTION 'updated_by employee must belong to the same company';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS position_multitenancy_check ON position;
CREATE TRIGGER position_multitenancy_check BEFORE INSERT OR UPDATE ON position FOR EACH ROW EXECUTE FUNCTION validate_position_employees();

CREATE OR REPLACE FUNCTION validate_application_multitenancy()
RETURNS TRIGGER AS $$
DECLARE
  position_company_id INT;
  employee_company_id INT;
  referral_company_id INT;
BEGIN
  SELECT company_id INTO position_company_id FROM position WHERE id = NEW.position_id;
  SELECT company_id INTO employee_company_id FROM employee WHERE id = NEW.created_by;
  IF position_company_id != employee_company_id THEN
    RAISE EXCEPTION 'created_by employee must belong to the same company as the position';
  END IF;
  IF NEW.referral_employee_id IS NOT NULL THEN
    SELECT company_id INTO referral_company_id FROM employee WHERE id = NEW.referral_employee_id;
    IF position_company_id != referral_company_id THEN
      RAISE EXCEPTION 'referral_employee must belong to the same company as the position';
    END IF;
  END IF;
  IF NEW.updated_by IS NOT NULL THEN
    SELECT company_id INTO employee_company_id FROM employee WHERE id = NEW.updated_by;
    IF position_company_id != employee_company_id THEN
      RAISE EXCEPTION 'updated_by employee must belong to the same company as the position';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS application_multitenancy_check ON application;
CREATE TRIGGER application_multitenancy_check BEFORE INSERT OR UPDATE ON application FOR EACH ROW EXECUTE FUNCTION validate_application_multitenancy();

CREATE OR REPLACE FUNCTION validate_interview_multitenancy()
RETURNS TRIGGER AS $$
DECLARE
  application_company_id INT;
  employee_company_id INT;
BEGIN
  SELECT p.company_id INTO application_company_id
  FROM application a JOIN position p ON a.position_id = p.id WHERE a.id = NEW.application_id;
  SELECT company_id INTO employee_company_id FROM employee WHERE id = NEW.employee_id;
  IF application_company_id != employee_company_id THEN
    RAISE EXCEPTION 'employee must belong to the same company as the application';
  END IF;
  IF NEW.updated_by IS NOT NULL THEN
    SELECT company_id INTO employee_company_id FROM employee WHERE id = NEW.updated_by;
    IF application_company_id != employee_company_id THEN
      RAISE EXCEPTION 'updated_by employee must belong to the same company as the application';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS interview_multitenancy_check ON interview;
CREATE TRIGGER interview_multitenancy_check BEFORE INSERT OR UPDATE ON interview FOR EACH ROW EXECUTE FUNCTION validate_interview_multitenancy();

CREATE OR REPLACE FUNCTION prevent_consent_log_update()
RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'candidate_consent_log is immutable. Create a new entry instead.'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS consent_log_immutable ON candidate_consent_log;
CREATE TRIGGER consent_log_immutable BEFORE UPDATE OR DELETE ON candidate_consent_log FOR EACH ROW EXECUTE FUNCTION prevent_consent_log_update();

CREATE OR REPLACE FUNCTION prevent_position_history_update()
RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'position_status_history is immutable'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS position_history_immutable ON position_status_history;
CREATE TRIGGER position_history_immutable BEFORE UPDATE OR DELETE ON position_status_history FOR EACH ROW EXECUTE FUNCTION prevent_position_history_update();

CREATE OR REPLACE FUNCTION prevent_position_salary_history_update()
RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'position_salary_history is immutable'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS position_salary_history_immutable ON position_salary_history;
CREATE TRIGGER position_salary_history_immutable BEFORE UPDATE OR DELETE ON position_salary_history FOR EACH ROW EXECUTE FUNCTION prevent_position_salary_history_update();

CREATE OR REPLACE FUNCTION prevent_application_history_update()
RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'application_status_history is immutable'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS application_history_immutable ON application_status_history;
CREATE TRIGGER application_history_immutable BEFORE UPDATE OR DELETE ON application_status_history FOR EACH ROW EXECUTE FUNCTION prevent_application_history_update();

CREATE OR REPLACE FUNCTION prevent_interview_result_history_update()
RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'interview_result_history is immutable'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS interview_result_history_immutable ON interview_result_history;
CREATE TRIGGER interview_result_history_immutable BEFORE UPDATE OR DELETE ON interview_result_history FOR EACH ROW EXECUTE FUNCTION prevent_interview_result_history_update();

CREATE OR REPLACE FUNCTION prevent_employee_role_history_update()
RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'employee_role_history is immutable'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS employee_role_history_immutable ON employee_role_history;
CREATE TRIGGER employee_role_history_immutable BEFORE UPDATE OR DELETE ON employee_role_history FOR EACH ROW EXECUTE FUNCTION prevent_employee_role_history_update();

-- Audit triggers
CREATE OR REPLACE FUNCTION log_position_status_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.status IS DISTINCT FROM NEW.status THEN
    INSERT INTO position_status_history (position_id, previous_status, new_status, changed_by, changed_at)
    VALUES (NEW.id, OLD.status, NEW.status, COALESCE(NEW.updated_by, app_audit_actor()), NOW());
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS position_status_change_log ON position;
CREATE TRIGGER position_status_change_log BEFORE UPDATE ON position FOR EACH ROW EXECUTE FUNCTION log_position_status_change();

CREATE OR REPLACE FUNCTION log_position_salary_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.salary_min IS DISTINCT FROM NEW.salary_min OR OLD.salary_max IS DISTINCT FROM NEW.salary_max THEN
    INSERT INTO position_salary_history (position_id, previous_salary_min, new_salary_min, previous_salary_max, new_salary_max, changed_by)
    VALUES (NEW.id, OLD.salary_min, NEW.salary_min, OLD.salary_max, NEW.salary_max, COALESCE(NEW.updated_by, app_audit_actor()));
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS position_salary_change_log ON position;
CREATE TRIGGER position_salary_change_log BEFORE UPDATE ON position FOR EACH ROW EXECUTE FUNCTION log_position_salary_change();

CREATE OR REPLACE FUNCTION log_application_status_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.status IS DISTINCT FROM NEW.status THEN
    INSERT INTO application_status_history (application_id, previous_status, new_status, changed_by, changed_at)
    VALUES (NEW.id, OLD.status, NEW.status, COALESCE(NEW.updated_by, app_audit_actor()), NOW());
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS application_status_change_log ON application;
CREATE TRIGGER application_status_change_log BEFORE UPDATE ON application FOR EACH ROW EXECUTE FUNCTION log_application_status_change();

CREATE OR REPLACE FUNCTION log_interview_result_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.result IS DISTINCT FROM NEW.result OR OLD.score IS DISTINCT FROM NEW.score OR OLD.notes_encrypted IS DISTINCT FROM NEW.notes_encrypted THEN
    INSERT INTO interview_result_history (interview_id, previous_result, new_result, previous_score, new_score, changed_by, notes_changed, changed_at)
    VALUES (NEW.id, OLD.result, NEW.result, OLD.score, NEW.score, COALESCE(NEW.updated_by, app_audit_actor()), OLD.notes_encrypted IS DISTINCT FROM NEW.notes_encrypted, NOW());
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS interview_result_change_log ON interview;
CREATE TRIGGER interview_result_change_log BEFORE UPDATE ON interview FOR EACH ROW EXECUTE FUNCTION log_interview_result_change();

CREATE OR REPLACE FUNCTION log_employee_role_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.role IS DISTINCT FROM NEW.role THEN
    INSERT INTO employee_role_history (employee_id, previous_role, new_role, changed_by)
    VALUES (NEW.id, OLD.role, NEW.role, app_audit_actor());
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS employee_role_change_log ON employee;
CREATE TRIGGER employee_role_change_log BEFORE UPDATE ON employee FOR EACH ROW EXECUTE FUNCTION log_employee_role_change();

-- --------------------------------------------------------------------------
-- GDPR
-- --------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION gdpr_anonymize_candidate(p_candidate_id INT)
RETURNS VOID AS $$
DECLARE anon_email TEXT;
BEGIN
  anon_email := 'anonymized-' || p_candidate_id || '@deleted.local';
  UPDATE candidate SET
    first_name_encrypted = encrypt_pii('ANONYMIZED'),
    last_name_encrypted  = encrypt_pii('ANONYMIZED'),
    email_encrypted      = encrypt_pii(anon_email),
    email_hmac           = hash_email(anon_email),
    phone_encrypted      = NULL, address_encrypted = NULL, linkedin_url = NULL,
    auth_subject = NULL, gdpr_consent = false, gdpr_anonymized_at = NOW(),
    deleted_at = NOW(), updated_at = NOW()
  WHERE id = p_candidate_id;
  UPDATE application SET notes_encrypted = NULL, rejection_reason_encrypted = NULL, deleted_at = NOW(), updated_at = NOW() WHERE candidate_id = p_candidate_id;
  UPDATE education SET deleted_at = NOW(), updated_at = NOW() WHERE candidate_id = p_candidate_id;
  UPDATE work_experience SET deleted_at = NOW(), updated_at = NOW() WHERE candidate_id = p_candidate_id;
  UPDATE resume SET deleted_at = NOW(), updated_at = NOW() WHERE candidate_id = p_candidate_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- --------------------------------------------------------------------------
-- Vistas
-- --------------------------------------------------------------------------

CREATE OR REPLACE VIEW v_candidate_decrypted AS
SELECT id,
  decrypt_pii(first_name_encrypted) AS first_name,
  decrypt_pii(last_name_encrypted)  AS last_name,
  decrypt_pii(email_encrypted)      AS email,
  decrypt_pii(phone_encrypted)      AS phone,
  decrypt_pii(address_encrypted)    AS address,
  linkedin_url, source, auth_subject,
  gdpr_consent, gdpr_consent_at, gdpr_consent_revoked_at, gdpr_anonymized_at,
  created_at, updated_at, deleted_at
FROM candidate WHERE gdpr_anonymized_at IS NULL;

CREATE OR REPLACE VIEW v_candidate_for_interviews AS
SELECT c.id,
  decrypt_pii(c.first_name_encrypted) AS first_name,
  decrypt_pii(c.last_name_encrypted)  AS last_name,
  decrypt_pii(c.email_encrypted)      AS email,
  c.linkedin_url, c.source, c.created_at
FROM candidate c WHERE c.gdpr_anonymized_at IS NULL;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_application_pipeline AS
SELECT p.id AS position_id, p.company_id, p.title AS position_title, a.status,
  COUNT(*) AS count,
  COUNT(CASE WHEN a.created_at >= NOW() - INTERVAL '7 days' THEN 1 END) AS recent_count,
  COUNT(CASE WHEN a.status = 'hired' THEN 1 END) AS hired_count
FROM application a JOIN position p ON a.position_id = p.id
WHERE p.deleted_at IS NULL AND a.deleted_at IS NULL
GROUP BY p.id, p.company_id, p.title, a.status;

CREATE INDEX IF NOT EXISTS idx_mv_pipeline_company_position ON mv_application_pipeline(company_id, position_id);

CREATE OR REPLACE VIEW v_active_positions AS
SELECT p.id, p.company_id, c.name AS company_name, p.title, p.status, p.headcount, p.location,
  p.salary_min, p.salary_max, p.currency, p.employment_type, p.published_at,
  COUNT(DISTINCT a.id) AS total_applications,
  COUNT(DISTINCT CASE WHEN a.status = 'hired' THEN a.id END) AS hired_count,
  (p.headcount - COUNT(DISTINCT CASE WHEN a.status = 'hired' THEN a.id END)) AS remaining_headcount
FROM position p JOIN company c ON p.company_id = c.id
LEFT JOIN application a ON p.id = a.position_id AND a.deleted_at IS NULL
WHERE p.deleted_at IS NULL
GROUP BY p.id, p.company_id, c.name, p.title, p.status, p.headcount, p.location,
  p.salary_min, p.salary_max, p.currency, p.employment_type, p.published_at, p.created_at
ORDER BY p.created_at DESC;

CREATE OR REPLACE VIEW v_pending_interviews AS
SELECT i.id, a.id AS application_id, c.id AS candidate_id, p.title AS position_title, p.company_id,
  ist.name AS interview_step, e.first_name || ' ' || e.last_name AS interviewer,
  i.scheduled_at, i.result,
  EXTRACT(EPOCH FROM (i.scheduled_at - NOW())) / 3600 AS hours_until_interview
FROM interview i
JOIN application a ON i.application_id = a.id
JOIN candidate c ON a.candidate_id = c.id
JOIN position p ON a.position_id = p.id
JOIN interview_step ist ON i.interview_step_id = ist.id
JOIN employee e ON i.employee_id = e.id
WHERE i.result = 'pending' AND i.scheduled_at IS NOT NULL
  AND p.deleted_at IS NULL AND a.deleted_at IS NULL AND c.gdpr_anonymized_at IS NULL
ORDER BY i.scheduled_at ASC;

-- --------------------------------------------------------------------------
-- Row-Level Security
-- --------------------------------------------------------------------------

ALTER TABLE company ENABLE ROW LEVEL SECURITY;
ALTER TABLE employee ENABLE ROW LEVEL SECURITY;
ALTER TABLE position ENABLE ROW LEVEL SECURITY;
ALTER TABLE candidate ENABLE ROW LEVEL SECURITY;
ALTER TABLE application ENABLE ROW LEVEL SECURITY;
ALTER TABLE interview ENABLE ROW LEVEL SECURITY;
ALTER TABLE education ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_experience ENABLE ROW LEVEL SECURITY;
ALTER TABLE resume ENABLE ROW LEVEL SECURITY;

ALTER TABLE company FORCE ROW LEVEL SECURITY;
ALTER TABLE employee FORCE ROW LEVEL SECURITY;
ALTER TABLE position FORCE ROW LEVEL SECURITY;
ALTER TABLE candidate FORCE ROW LEVEL SECURITY;
ALTER TABLE application FORCE ROW LEVEL SECURITY;
ALTER TABLE interview FORCE ROW LEVEL SECURITY;
ALTER TABLE education FORCE ROW LEVEL SECURITY;
ALTER TABLE work_experience FORCE ROW LEVEL SECURITY;
ALTER TABLE resume FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS company_tenant ON company;
CREATE POLICY company_tenant ON company FOR ALL USING (id = app_current_company_id());

DROP POLICY IF EXISTS employee_tenant ON employee;
CREATE POLICY employee_tenant ON employee FOR ALL USING (company_id = app_current_company_id());

DROP POLICY IF EXISTS position_tenant ON position;
CREATE POLICY position_tenant ON position FOR ALL USING (company_id = app_current_company_id());

DROP POLICY IF EXISTS application_tenant ON application;
CREATE POLICY application_tenant ON application FOR ALL USING (
  position_id IN (SELECT id FROM position WHERE company_id = app_current_company_id())
);

DROP POLICY IF EXISTS interview_staff ON interview;
CREATE POLICY interview_staff ON interview FOR ALL USING (
  app_current_role() IN ('admin', 'recruiter', 'interviewer')
  AND application_id IN (SELECT a.id FROM application a JOIN position p ON a.position_id = p.id WHERE p.company_id = app_current_company_id())
);

DROP POLICY IF EXISTS interview_hiring_manager ON interview;
CREATE POLICY interview_hiring_manager ON interview FOR ALL USING (
  app_current_role() = 'hiring_manager'
  AND employee_id = app_current_employee_id()
  AND application_id IN (SELECT a.id FROM application a JOIN position p ON a.position_id = p.id WHERE p.company_id = app_current_company_id())
);

DROP POLICY IF EXISTS candidate_staff ON candidate;
CREATE POLICY candidate_staff ON candidate FOR ALL USING (
  app_current_role() IN ('admin', 'recruiter')
  AND gdpr_anonymized_at IS NULL
  AND EXISTS (
    SELECT 1 FROM application a JOIN position p ON a.position_id = p.id
    WHERE a.candidate_id = candidate.id AND p.company_id = app_current_company_id() AND a.deleted_at IS NULL
  )
);

DROP POLICY IF EXISTS candidate_interviewer ON candidate;
CREATE POLICY candidate_interviewer ON candidate FOR SELECT USING (
  app_current_role() IN ('hiring_manager', 'interviewer')
  AND gdpr_anonymized_at IS NULL
  AND EXISTS (
    SELECT 1 FROM application a JOIN position p ON a.position_id = p.id
    JOIN interview i ON i.application_id = a.id
    WHERE a.candidate_id = candidate.id AND p.company_id = app_current_company_id()
      AND i.employee_id = app_current_employee_id() AND a.deleted_at IS NULL
  )
);

DROP POLICY IF EXISTS education_tenant ON education;
CREATE POLICY education_tenant ON education FOR ALL USING (
  candidate_id IN (SELECT id FROM candidate WHERE EXISTS (
    SELECT 1 FROM application a JOIN position p ON a.position_id = p.id
    WHERE a.candidate_id = candidate.id AND p.company_id = app_current_company_id()
  ))
);

DROP POLICY IF EXISTS work_experience_tenant ON work_experience;
CREATE POLICY work_experience_tenant ON work_experience FOR ALL USING (
  candidate_id IN (SELECT id FROM candidate WHERE EXISTS (
    SELECT 1 FROM application a JOIN position p ON a.position_id = p.id
    WHERE a.candidate_id = candidate.id AND p.company_id = app_current_company_id()
  ))
);

DROP POLICY IF EXISTS resume_tenant ON resume;
CREATE POLICY resume_tenant ON resume FOR ALL USING (
  candidate_id IN (SELECT id FROM candidate WHERE EXISTS (
    SELECT 1 FROM application a JOIN position p ON a.position_id = p.id
    WHERE a.candidate_id = candidate.id AND p.company_id = app_current_company_id()
  ))
);

-- --------------------------------------------------------------------------
-- Roles y permisos (sin REVOKE de PUBLIC — la app legacy usa LTIdbUser)
-- --------------------------------------------------------------------------

-- REVOKE omitido en migración compat: no bloquear LTIdbUser ni Prisma

DO $$ BEGIN
  CREATE ROLE recruiting_app_runtime NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE recruiting_migration NOINHERIT NOCREATEDB NOCREATEROLE;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE recruiting_readonly NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

GRANT USAGE ON SCHEMA public TO recruiting_app_runtime, recruiting_migration, recruiting_readonly;
GRANT USAGE ON SCHEMA audit TO recruiting_app_runtime, recruiting_migration;

GRANT SELECT, INSERT, UPDATE ON
  company, employee, position, candidate, application, interview,
  interview_type, interview_flow, interview_step,
  education, work_experience, resume,
  candidate_consent_log,
  position_status_history, application_status_history, interview_result_history,
  position_salary_history, employee_role_history
TO recruiting_app_runtime;

GRANT SELECT ON v_candidate_decrypted, v_candidate_for_interviews, v_active_positions, v_pending_interviews TO recruiting_app_runtime;
GRANT SELECT ON mv_application_pipeline TO recruiting_app_runtime;
GRANT INSERT, SELECT, UPDATE ON audit.pii_access_log, audit.gdpr_erasure_request, audit.gdpr_data_export TO recruiting_app_runtime;

GRANT EXECUTE ON FUNCTION encrypt_pii(TEXT) TO recruiting_app_runtime;
GRANT EXECUTE ON FUNCTION hash_email(TEXT) TO recruiting_app_runtime;
GRANT EXECUTE ON FUNCTION decrypt_pii(BYTEA) TO recruiting_app_runtime;
GRANT EXECUTE ON FUNCTION gdpr_anonymize_candidate(INT) TO recruiting_app_runtime;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO recruiting_app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA audit TO recruiting_app_runtime;

GRANT ALL ON SCHEMA public TO recruiting_migration;
GRANT ALL ON SCHEMA audit TO recruiting_migration;
GRANT ALL ON ALL TABLES IN SCHEMA public TO recruiting_migration;
GRANT ALL ON ALL TABLES IN SCHEMA audit TO recruiting_migration;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO recruiting_migration;
GRANT ALL ON ALL SEQUENCES IN SCHEMA audit TO recruiting_migration;
GRANT EXECUTE ON FUNCTION gdpr_anonymize_candidate(INT) TO recruiting_migration;

GRANT SELECT ON mv_application_pipeline, v_active_positions TO recruiting_readonly;
GRANT USAGE ON SCHEMA public TO recruiting_readonly;
