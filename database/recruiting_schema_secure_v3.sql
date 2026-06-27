-- ============================================================================
-- SISTEMA DE RECRUITING - eDreams
-- recruiting_schema_secure_v3.sql
-- PostgreSQL 14+
--
-- Seguridad:
--   - PII cifrado at-rest (pgcrypto AES-256)
--   - Row-Level Security (multitenancy + RBAC por sesión)
--   - Auditoría inmutable ampliada (status, salary, PII, consent)
--   - GDPR: anonimización, export, access log
--   - Roles mínimos (Docker local → AWS RDS)
--
-- Contrato app (OBLIGATORIO en cada request, antes de cualquier query):
--   SELECT set_config('app.encryption_key',      '<32+ chars from Secrets Manager>', false);
--   SELECT set_config('app.current_employee_id',   '<id>', true);
--   SELECT set_config('app.current_company_id',    '<id>', true);
--   SELECT set_config('app.current_role',          'recruiter|admin|hiring_manager|interviewer', true);
--
-- Docker local:  PII_ENCRYPTION_KEY en .env (nunca commitear)
-- AWS RDS:       Secrets Manager + sslmode=verify-full + storage_encrypted=true
-- ============================================================================

-- ============================================================================
-- 1. ENUMS
-- ============================================================================

CREATE TYPE employee_role AS ENUM ('admin', 'recruiter', 'hiring_manager', 'interviewer');
CREATE TYPE position_status AS ENUM ('draft', 'open', 'paused', 'closed', 'cancelled');
CREATE TYPE employment_type AS ENUM ('full_time', 'part_time', 'contract', 'internship', 'freelance');
CREATE TYPE candidate_source AS ENUM ('job_board', 'referral', 'career_fair', 'social_media', 'direct_application', 'agency', 'other');
CREATE TYPE application_status AS ENUM ('pending', 'reviewing', 'interview', 'offer', 'hired', 'rejected', 'withdrawn');
CREATE TYPE interview_result AS ENUM ('pending', 'passed', 'failed', 'no_show', 'cancelled');
CREATE TYPE gdpr_request_status AS ENUM ('pending', 'in_progress', 'completed', 'rejected');

-- ============================================================================
-- 2. EXTENSIONES & INFRAESTRUCTURA DE SEGURIDAD
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS audit;
REVOKE ALL ON SCHEMA audit FROM PUBLIC;

-- --- Session context helpers ------------------------------------------------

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
  SELECT app_current_employee_id();
$$ LANGUAGE sql STABLE;

-- --- PII encryption (reversible — recruiters must read data) ----------------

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

-- HMAC para búsqueda/dedup de email sin descifrar
CREATE OR REPLACE FUNCTION hash_email(normalized_email TEXT)
RETURNS BYTEA AS $$
  SELECT hmac(lower(trim(normalized_email)), app_encryption_key(), 'sha256');
$$ LANGUAGE sql STABLE SECURITY DEFINER;

-- ============================================================================
-- 3. COMPANY
-- ============================================================================

CREATE TABLE company (
  id SERIAL PRIMARY KEY,
  name VARCHAR(255) NOT NULL UNIQUE,
  website VARCHAR(2048) UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,

  CONSTRAINT company_name_length CHECK (LENGTH(TRIM(name)) >= 3),
  CONSTRAINT company_website_format CHECK (website IS NULL OR website LIKE 'http%'),
  CONSTRAINT company_dates_order CHECK (created_at <= updated_at)
);

CREATE INDEX idx_company_active ON company(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX idx_company_name ON company(name);

CREATE OR REPLACE FUNCTION prevent_company_hard_delete()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'Hard delete not allowed on company. Use UPDATE SET deleted_at = NOW() instead';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER company_no_hard_delete
BEFORE DELETE ON company
FOR EACH ROW
EXECUTE FUNCTION prevent_company_hard_delete();

-- ============================================================================
-- 4. EMPLOYEE
-- ============================================================================

CREATE TABLE employee (
  id SERIAL PRIMARY KEY,
  company_id INT NOT NULL REFERENCES company(id) ON DELETE RESTRICT,
  first_name VARCHAR(100) NOT NULL,
  last_name VARCHAR(100) NOT NULL,
  email VARCHAR(254) NOT NULL,
  role employee_role NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,

  UNIQUE (company_id, email),
  CONSTRAINT employee_name_not_empty CHECK (LENGTH(TRIM(first_name)) > 0 AND LENGTH(TRIM(last_name)) > 0),
  CONSTRAINT employee_email_not_empty CHECK (LENGTH(TRIM(email)) > 0),
  CONSTRAINT employee_dates_order CHECK (created_at <= updated_at)
);

CREATE INDEX idx_employee_company ON employee(company_id);
CREATE INDEX idx_employee_company_active ON employee(company_id, is_active) WHERE deleted_at IS NULL;
CREATE INDEX idx_employee_email ON employee(email);

-- ============================================================================
-- 5. INTERVIEW_TYPE (PER COMPANY)
-- ============================================================================

CREATE TABLE interview_type (
  id SERIAL PRIMARY KEY,
  company_id INT NOT NULL REFERENCES company(id) ON DELETE CASCADE,
  name VARCHAR(100) NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  UNIQUE (company_id, name),
  CONSTRAINT interview_type_name_not_empty CHECK (LENGTH(TRIM(name)) > 0),
  CONSTRAINT interview_type_dates_order CHECK (created_at <= updated_at)
);

CREATE INDEX idx_interview_type_company ON interview_type(company_id);

-- ============================================================================
-- 6. INTERVIEW_FLOW
-- ============================================================================

CREATE TABLE interview_flow (
  id SERIAL PRIMARY KEY,
  company_id INT NOT NULL REFERENCES company(id) ON DELETE CASCADE,
  name VARCHAR(100) NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,

  UNIQUE (company_id, name),
  CONSTRAINT interview_flow_name_not_empty CHECK (LENGTH(TRIM(name)) > 0),
  CONSTRAINT interview_flow_dates_order CHECK (created_at <= updated_at)
);

CREATE INDEX idx_interview_flow_company ON interview_flow(company_id);
CREATE INDEX idx_interview_flow_active ON interview_flow(deleted_at) WHERE deleted_at IS NULL;

-- ============================================================================
-- 7. INTERVIEW_STEP
-- ============================================================================

CREATE TABLE interview_step (
  id SERIAL PRIMARY KEY,
  interview_flow_id INT NOT NULL REFERENCES interview_flow(id) ON DELETE CASCADE,
  interview_type_id INT NOT NULL REFERENCES interview_type(id) ON DELETE RESTRICT,
  name VARCHAR(100) NOT NULL,
  order_index DECIMAL(5, 2) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  UNIQUE (interview_flow_id, order_index),
  CONSTRAINT interview_step_name_not_empty CHECK (LENGTH(TRIM(name)) > 0),
  CONSTRAINT interview_step_order_positive CHECK (order_index > 0),
  CONSTRAINT interview_step_dates_order CHECK (created_at <= updated_at)
);

CREATE INDEX idx_interview_step_flow ON interview_step(interview_flow_id);
CREATE INDEX idx_interview_step_type ON interview_step(interview_type_id);

-- ============================================================================
-- 8. POSITION
-- ============================================================================

CREATE TABLE position (
  id SERIAL PRIMARY KEY,
  company_id INT NOT NULL REFERENCES company(id) ON DELETE CASCADE,
  interview_flow_id INT NOT NULL REFERENCES interview_flow(id) ON DELETE RESTRICT,
  created_by INT NOT NULL REFERENCES employee(id) ON DELETE RESTRICT,
  contact_employee_id INT NOT NULL REFERENCES employee(id) ON DELETE RESTRICT,
  updated_by INT REFERENCES employee(id) ON DELETE SET NULL,
  title VARCHAR(255) NOT NULL,
  description TEXT,
  status position_status NOT NULL DEFAULT 'draft',
  is_visible BOOLEAN NOT NULL DEFAULT true,
  location VARCHAR(100),
  job_description TEXT,
  requirements TEXT,
  responsibilities TEXT,
  salary_min NUMERIC(12, 2),
  salary_max NUMERIC(12, 2),
  currency CHAR(3) NOT NULL DEFAULT 'EUR',
  employment_type employment_type NOT NULL,
  benefits TEXT,
  headcount INT NOT NULL DEFAULT 1,
  application_deadline DATE,
  published_at TIMESTAMPTZ,
  closed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,

  CONSTRAINT position_title_not_empty CHECK (LENGTH(TRIM(title)) > 0),
  CONSTRAINT position_salary_min_positive CHECK (salary_min IS NULL OR salary_min >= 0),
  CONSTRAINT position_salary_max_positive CHECK (salary_max IS NULL OR salary_max >= 0),
  CONSTRAINT position_salary_range CHECK (
    (salary_min IS NULL AND salary_max IS NULL)
    OR (salary_min IS NOT NULL AND salary_max IS NOT NULL AND salary_min <= salary_max)
  ),
  CONSTRAINT position_headcount_positive CHECK (headcount > 0),
  CONSTRAINT position_currency_valid CHECK (LENGTH(currency) = 3),
  CONSTRAINT position_dates_order CHECK (
    created_at <= updated_at
    AND (published_at IS NULL OR created_at <= published_at)
    AND (closed_at IS NULL OR published_at IS NULL OR published_at <= closed_at)
    AND (application_deadline IS NULL OR published_at IS NULL OR DATE(published_at) <= application_deadline)
  ),
  CONSTRAINT position_closed_must_be_published CHECK (
    (status IN ('closed', 'cancelled') AND published_at IS NOT NULL)
    OR status NOT IN ('closed', 'cancelled')
  )
);

CREATE INDEX idx_position_company ON position(company_id);
CREATE INDEX idx_position_company_status ON position(company_id, status, deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX idx_position_flow ON position(interview_flow_id);
CREATE INDEX idx_position_created_by ON position(created_by);
CREATE INDEX idx_position_contact_employee ON position(contact_employee_id);
CREATE INDEX idx_position_updated_by ON position(updated_by);
CREATE INDEX idx_position_active ON position(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX idx_position_published ON position(published_at) WHERE published_at IS NOT NULL;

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

CREATE TRIGGER position_multitenancy_check
BEFORE INSERT OR UPDATE ON position
FOR EACH ROW
EXECUTE FUNCTION validate_position_employees();

-- ============================================================================
-- 9. CANDIDATE — PII cifrado (GDPR)
-- ============================================================================

CREATE TABLE candidate (
  id SERIAL PRIMARY KEY,

  -- PII at-rest: la app escribe BYTEA cifrado, nunca plaintext
  first_name_encrypted BYTEA NOT NULL,
  last_name_encrypted  BYTEA NOT NULL,
  email_encrypted      BYTEA NOT NULL,
  email_hmac           BYTEA NOT NULL,
  phone_encrypted      BYTEA,
  address_encrypted    BYTEA,

  linkedin_url VARCHAR(2048),
  source candidate_source NOT NULL,

  -- Portal candidato futuro (Auth0/Cognito subject)
  auth_subject UUID UNIQUE,

  gdpr_consent BOOLEAN NOT NULL DEFAULT false,
  gdpr_consent_at TIMESTAMPTZ,
  gdpr_consent_revoked_at TIMESTAMPTZ,
  gdpr_anonymized_at TIMESTAMPTZ,

  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,

  UNIQUE (email_hmac),
  CONSTRAINT candidate_linkedin_format CHECK (linkedin_url IS NULL OR linkedin_url LIKE 'http%'),
  CONSTRAINT candidate_gdpr_consent_logic CHECK (
    (gdpr_consent = false AND gdpr_consent_at IS NULL)
    OR (gdpr_consent = true AND gdpr_consent_at IS NOT NULL)
  ),
  CONSTRAINT candidate_gdpr_revoke_order CHECK (
    gdpr_consent_revoked_at IS NULL
    OR gdpr_consent_at IS NULL
    OR gdpr_consent_at <= gdpr_consent_revoked_at
  ),
  CONSTRAINT candidate_dates_order CHECK (created_at <= updated_at),
  CONSTRAINT candidate_anonymized_logic CHECK (
    gdpr_anonymized_at IS NULL
    OR (gdpr_consent = false AND deleted_at IS NOT NULL)
  )
);

CREATE INDEX idx_candidate_email_hmac ON candidate(email_hmac);
CREATE INDEX idx_candidate_auth_subject ON candidate(auth_subject) WHERE auth_subject IS NOT NULL;
CREATE INDEX idx_candidate_source ON candidate(source);
CREATE INDEX idx_candidate_active ON candidate(deleted_at) WHERE deleted_at IS NULL;
CREATE INDEX idx_candidate_gdpr_consent ON candidate(gdpr_consent) WHERE gdpr_consent = true;

-- Vista de lectura: descifra solo si app.encryption_key está en sesión
CREATE OR REPLACE VIEW v_candidate_decrypted AS
SELECT
  id,
  decrypt_pii(first_name_encrypted) AS first_name,
  decrypt_pii(last_name_encrypted)  AS last_name,
  decrypt_pii(email_encrypted)      AS email,
  decrypt_pii(phone_encrypted)      AS phone,
  decrypt_pii(address_encrypted)    AS address,
  linkedin_url,
  source,
  auth_subject,
  gdpr_consent,
  gdpr_consent_at,
  gdpr_consent_revoked_at,
  gdpr_anonymized_at,
  created_at,
  updated_at,
  deleted_at
FROM candidate
WHERE gdpr_anonymized_at IS NULL;

-- ============================================================================
-- 10. APPLICATION
-- ============================================================================

CREATE TABLE application (
  id SERIAL PRIMARY KEY,
  position_id INT NOT NULL REFERENCES position(id) ON DELETE CASCADE,
  candidate_id INT NOT NULL REFERENCES candidate(id) ON DELETE CASCADE,
  created_by INT NOT NULL REFERENCES employee(id) ON DELETE RESTRICT,
  referral_employee_id INT REFERENCES employee(id) ON DELETE SET NULL,
  updated_by INT REFERENCES employee(id) ON DELETE SET NULL,
  status application_status NOT NULL DEFAULT 'pending',
  notes_encrypted BYTEA,
  rejection_reason_encrypted BYTEA,
  application_date TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,

  UNIQUE (position_id, candidate_id),
  CONSTRAINT application_rejection_reason_logic CHECK (
    (status = 'rejected' AND rejection_reason_encrypted IS NOT NULL)
    OR (status != 'rejected' AND rejection_reason_encrypted IS NULL)
  ),
  CONSTRAINT application_referral_logic CHECK (
    referral_employee_id IS NULL
    OR (SELECT source FROM candidate WHERE id = candidate_id) = 'referral'
  ),
  CONSTRAINT application_dates_order CHECK (created_at <= updated_at AND application_date <= created_at)
);

CREATE INDEX idx_application_position ON application(position_id);
CREATE INDEX idx_application_candidate ON application(candidate_id);
CREATE INDEX idx_application_status ON application(status);
CREATE INDEX idx_application_date ON application(application_date);
CREATE INDEX idx_application_created_by ON application(created_by);
CREATE INDEX idx_application_updated_by ON application(updated_by);
CREATE INDEX idx_application_referral_employee ON application(referral_employee_id);
CREATE INDEX idx_application_position_status ON application(position_id, status, deleted_at) WHERE deleted_at IS NULL;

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

CREATE TRIGGER application_multitenancy_check
BEFORE INSERT OR UPDATE ON application
FOR EACH ROW
EXECUTE FUNCTION validate_application_multitenancy();

-- ============================================================================
-- 11. INTERVIEW
-- ============================================================================

CREATE TABLE interview (
  id SERIAL PRIMARY KEY,
  application_id INT NOT NULL REFERENCES application(id) ON DELETE CASCADE,
  interview_step_id INT NOT NULL REFERENCES interview_step(id) ON DELETE RESTRICT,
  employee_id INT REFERENCES employee(id) ON DELETE RESTRICT,
  updated_by INT REFERENCES employee(id) ON DELETE SET NULL,
  result interview_result NOT NULL DEFAULT 'pending',
  score INT,
  scheduled_at TIMESTAMPTZ,
  interview_date TIMESTAMPTZ,
  duration_minutes INT,
  notes_encrypted BYTEA,
  feedback_submitted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  UNIQUE (application_id, interview_step_id),
  CONSTRAINT interview_score_range CHECK (
    score IS NULL
    OR (score >= 1 AND score <= 10)
  ),
  CONSTRAINT interview_score_result_logic CHECK (
    (result IN ('passed', 'failed') AND score IS NOT NULL AND score >= 1 AND score <= 10)
    OR (result NOT IN ('passed', 'failed') AND score IS NULL)
  ),
  CONSTRAINT interview_no_show_logic CHECK (
    (result = 'no_show' AND interview_date IS NULL AND scheduled_at IS NOT NULL)
    OR (result != 'no_show')
  ),
  CONSTRAINT interview_cancelled_logic CHECK (
    (result = 'cancelled' AND interview_date IS NULL)
    OR (result != 'cancelled')
  ),
  CONSTRAINT interview_pending_logic CHECK (
    (result = 'pending' AND interview_date IS NULL)
    OR (result != 'pending')
  ),
  CONSTRAINT interview_duration_positive CHECK (
    duration_minutes IS NULL
    OR duration_minutes > 0
  ),
  CONSTRAINT interview_dates_order CHECK (
    (scheduled_at IS NULL OR interview_date IS NULL OR scheduled_at <= interview_date)
    AND (interview_date IS NULL OR duration_minutes IS NULL OR duration_minutes > 0)
    AND (feedback_submitted_at IS NULL OR result != 'pending')
    AND (created_at <= updated_at)
  )
);

CREATE INDEX idx_interview_application ON interview(application_id);
CREATE INDEX idx_interview_step ON interview(interview_step_id);
CREATE INDEX idx_interview_employee ON interview(employee_id);
CREATE INDEX idx_interview_updated_by ON interview(updated_by);
CREATE INDEX idx_interview_result ON interview(result);
CREATE INDEX idx_interview_scheduled ON interview(scheduled_at) WHERE scheduled_at IS NOT NULL;
CREATE INDEX idx_interview_date ON interview(interview_date) WHERE interview_date IS NOT NULL;
CREATE INDEX idx_interview_scheduled_pending ON interview(employee_id, scheduled_at) WHERE result = 'pending' AND scheduled_at IS NOT NULL;

CREATE OR REPLACE FUNCTION validate_interview_multitenancy()
RETURNS TRIGGER AS $$
DECLARE
  application_company_id INT;
  employee_company_id INT;
BEGIN
  SELECT p.company_id INTO application_company_id
  FROM application a
  JOIN position p ON a.position_id = p.id
  WHERE a.id = NEW.application_id;

  IF NEW.employee_id IS NOT NULL THEN
    SELECT company_id INTO employee_company_id FROM employee WHERE id = NEW.employee_id;

    IF application_company_id != employee_company_id THEN
      RAISE EXCEPTION 'employee must belong to the same company as the application';
    END IF;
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

CREATE TRIGGER interview_multitenancy_check
BEFORE INSERT OR UPDATE ON interview
FOR EACH ROW
EXECUTE FUNCTION validate_interview_multitenancy();

-- ============================================================================
-- 12. CANDIDATE_CONSENT_LOG (immutable)
-- ============================================================================

CREATE TABLE candidate_consent_log (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id) ON DELETE CASCADE,
  consent BOOLEAN NOT NULL,
  reason TEXT,
  recorded_by INT REFERENCES employee(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  CONSTRAINT consent_log_reason_logic CHECK (
    (consent = false AND reason IS NOT NULL)
    OR (consent = true)
  )
);

CREATE INDEX idx_consent_log_candidate ON candidate_consent_log(candidate_id);
CREATE INDEX idx_consent_log_created ON candidate_consent_log(created_at);

CREATE OR REPLACE FUNCTION prevent_consent_log_update()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'candidate_consent_log is immutable. Create a new entry instead.';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER consent_log_immutable
BEFORE UPDATE OR DELETE ON candidate_consent_log
FOR EACH ROW
EXECUTE FUNCTION prevent_consent_log_update();

-- ============================================================================
-- 13. POSITION_STATUS_HISTORY (immutable)
-- ============================================================================

CREATE TABLE position_status_history (
  id SERIAL PRIMARY KEY,
  position_id INT NOT NULL REFERENCES position(id) ON DELETE CASCADE,
  previous_status position_status NOT NULL,
  new_status position_status NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  change_reason TEXT,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  CONSTRAINT position_status_different CHECK (previous_status != new_status),
  CONSTRAINT position_status_reason_logic CHECK (
    (new_status IN ('closed', 'cancelled') AND change_reason IS NOT NULL)
    OR (new_status NOT IN ('closed', 'cancelled'))
  )
);

CREATE INDEX idx_position_history_position ON position_status_history(position_id);
CREATE INDEX idx_position_history_changed ON position_status_history(changed_at);
CREATE INDEX idx_position_history_changed_by ON position_status_history(changed_by);
CREATE INDEX idx_position_status_history_app_changed ON position_status_history(position_id, changed_at DESC);

CREATE OR REPLACE FUNCTION prevent_position_history_update()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'position_status_history is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER position_history_immutable
BEFORE UPDATE OR DELETE ON position_status_history
FOR EACH ROW
EXECUTE FUNCTION prevent_position_history_update();

-- ============================================================================
-- 14. POSITION_SALARY_HISTORY (immutable — dato confidencial)
-- ============================================================================

CREATE TABLE position_salary_history (
  id SERIAL PRIMARY KEY,
  position_id INT NOT NULL REFERENCES position(id) ON DELETE CASCADE,
  previous_salary_min NUMERIC(12, 2),
  new_salary_min NUMERIC(12, 2),
  previous_salary_max NUMERIC(12, 2),
  new_salary_max NUMERIC(12, 2),
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_position_salary_history_position ON position_salary_history(position_id);
CREATE INDEX idx_position_salary_history_changed ON position_salary_history(changed_at DESC);

CREATE OR REPLACE FUNCTION prevent_position_salary_history_update()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'position_salary_history is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER position_salary_history_immutable
BEFORE UPDATE OR DELETE ON position_salary_history
FOR EACH ROW
EXECUTE FUNCTION prevent_position_salary_history_update();

-- ============================================================================
-- 15. APPLICATION_STATUS_HISTORY (immutable)
-- ============================================================================

CREATE TABLE application_status_history (
  id SERIAL PRIMARY KEY,
  application_id INT NOT NULL REFERENCES application(id) ON DELETE CASCADE,
  previous_status application_status NOT NULL,
  new_status application_status NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  change_reason TEXT,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  CONSTRAINT application_status_different CHECK (previous_status != new_status),
  CONSTRAINT application_status_reason_logic CHECK (
    (new_status IN ('rejected', 'withdrawn') AND change_reason IS NOT NULL)
    OR (new_status NOT IN ('rejected', 'withdrawn'))
  )
);

CREATE INDEX idx_application_history_application ON application_status_history(application_id);
CREATE INDEX idx_application_history_changed ON application_status_history(changed_at);
CREATE INDEX idx_application_history_changed_by ON application_status_history(changed_by);
CREATE INDEX idx_application_status_history_app_changed ON application_status_history(application_id, changed_at DESC);

CREATE OR REPLACE FUNCTION prevent_application_history_update()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'application_status_history is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER application_history_immutable
BEFORE UPDATE OR DELETE ON application_status_history
FOR EACH ROW
EXECUTE FUNCTION prevent_application_history_update();

-- ============================================================================
-- 16. INTERVIEW_RESULT_HISTORY (immutable)
-- ============================================================================

CREATE TABLE interview_result_history (
  id SERIAL PRIMARY KEY,
  interview_id INT NOT NULL REFERENCES interview(id) ON DELETE CASCADE,
  previous_result interview_result,
  new_result interview_result,
  previous_score INT,
  new_score INT,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  notes_changed BOOLEAN NOT NULL DEFAULT false,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  CONSTRAINT interview_result_different CHECK (
    previous_result IS DISTINCT FROM new_result
    OR previous_score IS DISTINCT FROM new_score
    OR notes_changed = true
  )
);

CREATE INDEX idx_interview_result_history_interview ON interview_result_history(interview_id);
CREATE INDEX idx_interview_result_history_changed ON interview_result_history(changed_at);
CREATE INDEX idx_interview_result_history_changed_by ON interview_result_history(changed_by);
CREATE INDEX idx_interview_result_history_interview_changed ON interview_result_history(interview_id, changed_at DESC);

CREATE OR REPLACE FUNCTION prevent_interview_result_history_update()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'interview_result_history is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER interview_result_history_immutable
BEFORE UPDATE OR DELETE ON interview_result_history
FOR EACH ROW
EXECUTE FUNCTION prevent_interview_result_history_update();

-- ============================================================================
-- 17. EMPLOYEE_ROLE_HISTORY (privilege escalation audit)
-- ============================================================================

CREATE TABLE employee_role_history (
  id SERIAL PRIMARY KEY,
  employee_id INT NOT NULL REFERENCES employee(id) ON DELETE CASCADE,
  previous_role employee_role NOT NULL,
  new_role employee_role NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  CONSTRAINT employee_role_different CHECK (previous_role != new_role)
);

CREATE INDEX idx_employee_role_history_employee ON employee_role_history(employee_id);

CREATE OR REPLACE FUNCTION prevent_employee_role_history_update()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'employee_role_history is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER employee_role_history_immutable
BEFORE UPDATE OR DELETE ON employee_role_history
FOR EACH ROW
EXECUTE FUNCTION prevent_employee_role_history_update();

-- ============================================================================
-- 18. AUDIT TRIGGERS (status, salary, role, interview)
-- ============================================================================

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

CREATE TRIGGER position_status_change_log
BEFORE UPDATE ON position
FOR EACH ROW
EXECUTE FUNCTION log_position_status_change();

CREATE OR REPLACE FUNCTION log_position_salary_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.salary_min IS DISTINCT FROM NEW.salary_min
     OR OLD.salary_max IS DISTINCT FROM NEW.salary_max THEN
    INSERT INTO position_salary_history (
      position_id, previous_salary_min, new_salary_min,
      previous_salary_max, new_salary_max, changed_by
    ) VALUES (
      NEW.id, OLD.salary_min, NEW.salary_min,
      OLD.salary_max, NEW.salary_max,
      COALESCE(NEW.updated_by, app_audit_actor())
    );
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER position_salary_change_log
BEFORE UPDATE ON position
FOR EACH ROW
EXECUTE FUNCTION log_position_salary_change();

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

CREATE TRIGGER application_status_change_log
BEFORE UPDATE ON application
FOR EACH ROW
EXECUTE FUNCTION log_application_status_change();

CREATE OR REPLACE FUNCTION log_interview_result_change()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.result IS DISTINCT FROM NEW.result
     OR OLD.score IS DISTINCT FROM NEW.score
     OR OLD.notes_encrypted IS DISTINCT FROM NEW.notes_encrypted THEN
    INSERT INTO interview_result_history (
      interview_id, previous_result, new_result,
      previous_score, new_score, changed_by, notes_changed, changed_at
    ) VALUES (
      NEW.id, OLD.result, NEW.result, OLD.score, NEW.score,
      COALESCE(NEW.updated_by, app_audit_actor()),
      OLD.notes_encrypted IS DISTINCT FROM NEW.notes_encrypted,
      NOW()
    );
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER interview_result_change_log
BEFORE UPDATE ON interview
FOR EACH ROW
EXECUTE FUNCTION log_interview_result_change();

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

CREATE TRIGGER employee_role_change_log
BEFORE UPDATE ON employee
FOR EACH ROW
EXECUTE FUNCTION log_employee_role_change();

-- ============================================================================
-- 19. GDPR TABLES (schema audit)
-- ============================================================================

CREATE TABLE audit.pii_field_audit (
  id BIGSERIAL PRIMARY KEY,
  table_name TEXT NOT NULL,
  record_id INT NOT NULL,
  field_name TEXT NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  operation TEXT NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'ANONYMIZE'))
);

CREATE INDEX idx_pii_field_audit_record ON audit.pii_field_audit(table_name, record_id);
CREATE INDEX idx_pii_field_audit_changed ON audit.pii_field_audit(changed_at DESC);

CREATE OR REPLACE FUNCTION prevent_pii_field_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit.pii_field_audit is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER pii_field_audit_immutable
BEFORE UPDATE OR DELETE ON audit.pii_field_audit
FOR EACH ROW
EXECUTE FUNCTION prevent_pii_field_audit_mutation();

CREATE TABLE audit.pii_access_log (
  id BIGSERIAL PRIMARY KEY,
  accessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  employee_id INT REFERENCES employee(id) ON DELETE SET NULL,
  company_id INT,
  table_name TEXT NOT NULL,
  record_id INT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'EXPORT')),
  ip_address INET,
  user_agent TEXT
);

CREATE INDEX idx_pii_access_employee ON audit.pii_access_log(employee_id, accessed_at DESC);
CREATE INDEX idx_pii_access_record ON audit.pii_access_log(table_name, record_id);

CREATE TABLE audit.gdpr_erasure_request (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  requested_by_employee_id INT REFERENCES employee(id) ON DELETE SET NULL,
  status gdpr_request_status NOT NULL DEFAULT 'pending',
  completed_at TIMESTAMPTZ,
  notes TEXT
);

CREATE INDEX idx_gdpr_erasure_candidate ON audit.gdpr_erasure_request(candidate_id);

CREATE TABLE audit.gdpr_data_export (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  requested_by_employee_id INT REFERENCES employee(id) ON DELETE SET NULL,
  export_format TEXT NOT NULL DEFAULT 'json',
  s3_object_key TEXT,
  expires_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  status gdpr_request_status NOT NULL DEFAULT 'pending'
);

CREATE INDEX idx_gdpr_export_candidate ON audit.gdpr_data_export(candidate_id);

-- Right to be forgotten: anonimiza PII, preserva integridad referencial
CREATE OR REPLACE FUNCTION gdpr_anonymize_candidate(p_candidate_id INT)
RETURNS VOID AS $$
DECLARE
  anon_email TEXT;
BEGIN
  anon_email := 'anonymized-' || p_candidate_id || '@deleted.local';

  UPDATE candidate SET
    first_name_encrypted = encrypt_pii('ANONYMIZED'),
    last_name_encrypted  = encrypt_pii('ANONYMIZED'),
    email_encrypted      = encrypt_pii(anon_email),
    email_hmac           = hash_email(anon_email),
    phone_encrypted      = NULL,
    address_encrypted    = NULL,
    linkedin_url         = NULL,
    auth_subject         = NULL,
    gdpr_consent         = false,
    gdpr_anonymized_at   = NOW(),
    deleted_at           = NOW(),
    updated_at           = NOW()
  WHERE id = p_candidate_id;

  UPDATE application SET
    notes_encrypted = NULL,
    rejection_reason_encrypted = NULL,
    deleted_at = NOW(),
    updated_at = NOW()
  WHERE candidate_id = p_candidate_id;

  INSERT INTO audit.pii_field_audit (table_name, record_id, field_name, changed_by, operation)
  VALUES ('candidate', p_candidate_id, 'ALL_PII', app_audit_actor(), 'ANONYMIZE');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ============================================================================
-- 20. MATERIALIZED VIEW: Pipeline stats (sin PII)
-- ============================================================================

CREATE MATERIALIZED VIEW mv_application_pipeline AS
SELECT
  p.id AS position_id,
  p.company_id,
  p.title AS position_title,
  a.status,
  COUNT(*) AS count,
  COUNT(CASE WHEN a.created_at >= NOW() - INTERVAL '7 days' THEN 1 END) AS recent_count,
  COUNT(CASE WHEN a.status = 'hired' THEN 1 END) AS hired_count
FROM application a
JOIN position p ON a.position_id = p.id
WHERE p.deleted_at IS NULL AND a.deleted_at IS NULL
GROUP BY p.id, p.company_id, p.title, a.status;

CREATE INDEX idx_mv_pipeline_company_position ON mv_application_pipeline(company_id, position_id);

-- ============================================================================
-- 21. VIEWS (sin PII en claro)
-- ============================================================================

CREATE OR REPLACE VIEW v_active_positions AS
SELECT
  p.id,
  p.company_id,
  c.name AS company_name,
  p.title,
  p.status,
  p.headcount,
  p.location,
  p.salary_min,
  p.salary_max,
  p.currency,
  p.employment_type,
  p.published_at,
  COUNT(DISTINCT a.id) AS total_applications,
  COUNT(DISTINCT CASE WHEN a.status = 'hired' THEN a.id END) AS hired_count,
  (p.headcount - COUNT(DISTINCT CASE WHEN a.status = 'hired' THEN a.id END)) AS remaining_headcount
FROM position p
JOIN company c ON p.company_id = c.id
LEFT JOIN application a ON p.id = a.position_id AND a.deleted_at IS NULL
WHERE p.deleted_at IS NULL
GROUP BY p.id, p.company_id, c.name, p.title, p.status, p.headcount, p.location,
         p.salary_min, p.salary_max, p.currency, p.employment_type, p.published_at, p.created_at
ORDER BY p.created_at DESC;

CREATE OR REPLACE VIEW v_pending_interviews AS
SELECT
  i.id,
  a.id AS application_id,
  c.id AS candidate_id,
  p.title AS position_title,
  p.company_id,
  ist.name AS interview_step,
  e.first_name || ' ' || e.last_name AS interviewer,
  i.scheduled_at,
  i.result,
  EXTRACT(EPOCH FROM (i.scheduled_at - NOW())) / 3600 AS hours_until_interview
FROM interview i
JOIN application a ON i.application_id = a.id
JOIN candidate c ON a.candidate_id = c.id
JOIN position p ON a.position_id = p.id
JOIN interview_step ist ON i.interview_step_id = ist.id
JOIN employee e ON i.employee_id = e.id
WHERE i.result = 'pending'
  AND i.scheduled_at IS NOT NULL
  AND p.deleted_at IS NULL
  AND a.deleted_at IS NULL
  AND c.gdpr_anonymized_at IS NULL
ORDER BY i.scheduled_at ASC;

-- ============================================================================
-- 22. ROW-LEVEL SECURITY
-- ============================================================================

ALTER TABLE company    ENABLE ROW LEVEL SECURITY;
ALTER TABLE employee   ENABLE ROW LEVEL SECURITY;
ALTER TABLE position   ENABLE ROW LEVEL SECURITY;
ALTER TABLE candidate  ENABLE ROW LEVEL SECURITY;
ALTER TABLE application ENABLE ROW LEVEL SECURITY;
ALTER TABLE interview  ENABLE ROW LEVEL SECURITY;

ALTER TABLE company    FORCE ROW LEVEL SECURITY;
ALTER TABLE employee   FORCE ROW LEVEL SECURITY;
ALTER TABLE position   FORCE ROW LEVEL SECURITY;
ALTER TABLE candidate  FORCE ROW LEVEL SECURITY;
ALTER TABLE application FORCE ROW LEVEL SECURITY;
ALTER TABLE interview  FORCE ROW LEVEL SECURITY;

-- Company: solo el tenant activo
CREATE POLICY company_tenant ON company
  FOR ALL
  USING (id = app_current_company_id());

-- Employee: mismo tenant
CREATE POLICY employee_tenant ON employee
  FOR ALL
  USING (company_id = app_current_company_id());

-- Position: tenant isolation
CREATE POLICY position_tenant ON position
  FOR ALL
  USING (company_id = app_current_company_id());

-- Application: vía position del tenant
CREATE POLICY application_tenant ON application
  FOR ALL
  USING (
    position_id IN (
      SELECT id FROM position WHERE company_id = app_current_company_id()
    )
  );

-- Interview: admin/recruiter/interviewer — todo el tenant
CREATE POLICY interview_staff ON interview
  FOR ALL
  USING (
    app_current_role() IN ('admin', 'recruiter', 'interviewer')
    AND application_id IN (
      SELECT a.id FROM application a
      JOIN position p ON a.position_id = p.id
      WHERE p.company_id = app_current_company_id()
    )
  );

-- Interview: hiring manager — solo las que conduce
CREATE POLICY interview_hiring_manager ON interview
  FOR ALL
  USING (
    app_current_role() = 'hiring_manager'
    AND employee_id = app_current_employee_id()
    AND application_id IN (
      SELECT a.id FROM application a
      JOIN position p ON a.position_id = p.id
      WHERE p.company_id = app_current_company_id()
    )
  );

-- Candidate: admin/recruiter — cualquier candidato con application en el tenant
CREATE POLICY candidate_staff ON candidate
  FOR ALL
  USING (
    app_current_role() IN ('admin', 'recruiter')
    AND gdpr_anonymized_at IS NULL
    AND EXISTS (
      SELECT 1 FROM application a
      JOIN position p ON a.position_id = p.id
      WHERE a.candidate_id = candidate.id
        AND p.company_id = app_current_company_id()
        AND a.deleted_at IS NULL
    )
  );

-- Candidate: hiring manager/interviewer — solo si tienen entrevista con él
CREATE POLICY candidate_interviewer ON candidate
  FOR SELECT
  USING (
    app_current_role() IN ('hiring_manager', 'interviewer')
    AND gdpr_anonymized_at IS NULL
    AND EXISTS (
      SELECT 1 FROM application a
      JOIN position p ON a.position_id = p.id
      JOIN interview i ON i.application_id = a.id
      WHERE a.candidate_id = candidate.id
        AND p.company_id = app_current_company_id()
        AND i.employee_id = app_current_employee_id()
        AND a.deleted_at IS NULL
    )
  );

-- Candidate: portal self-service (futuro)
CREATE POLICY candidate_self_service ON candidate
  FOR SELECT
  USING (
    auth_subject IS NOT NULL
    AND auth_subject = app_auth_subject()
  );

-- ============================================================================
-- 23. ROLES & PERMISOS (Docker local → AWS RDS)
-- ============================================================================
--
-- Docker (dev):
--   CREATE USER app_user WITH PASSWORD '...' IN ROLE recruiting_app_runtime;
--   CREATE USER migrator WITH PASSWORD '...' IN ROLE recruiting_migration;
--   CREATE USER bi_readonly WITH PASSWORD '...' IN ROLE recruiting_readonly;
--
-- AWS RDS:
--   - storage_encrypted = true
--   - DATABASE_URL con sslmode=verify-full
--   - PII_ENCRYPTION_KEY desde Secrets Manager
--   - Security group: 5432 solo desde subnets de la app

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE ROLE recruiting_app_runtime NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE recruiting_migration  NOINHERIT NOCREATEDB NOCREATEROLE;
CREATE ROLE recruiting_readonly   NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION;

GRANT USAGE ON SCHEMA public TO recruiting_app_runtime, recruiting_migration, recruiting_readonly;
GRANT USAGE ON SCHEMA audit TO recruiting_app_runtime, recruiting_migration;

-- App runtime: DML limitado (RLS filtra filas)
GRANT SELECT, INSERT, UPDATE ON
  company, employee, position, candidate, application, interview,
  interview_type, interview_flow, interview_step,
  candidate_consent_log,
  position_status_history, application_status_history, interview_result_history,
  position_salary_history, employee_role_history
TO recruiting_app_runtime;

GRANT SELECT ON v_candidate_decrypted, v_active_positions, v_pending_interviews TO recruiting_app_runtime;
GRANT SELECT ON mv_application_pipeline TO recruiting_app_runtime;

GRANT INSERT ON audit.pii_access_log, audit.pii_field_audit TO recruiting_app_runtime;
GRANT INSERT, SELECT, UPDATE ON audit.gdpr_erasure_request, audit.gdpr_data_export TO recruiting_app_runtime;

GRANT EXECUTE ON FUNCTION encrypt_pii(TEXT) TO recruiting_app_runtime;
GRANT EXECUTE ON FUNCTION hash_email(TEXT) TO recruiting_app_runtime;
GRANT EXECUTE ON FUNCTION decrypt_pii(BYTEA) TO recruiting_app_runtime;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO recruiting_app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA audit TO recruiting_app_runtime;

-- Migraciones CI/CD: DDL completo
GRANT ALL ON SCHEMA public TO recruiting_migration;
GRANT ALL ON SCHEMA audit TO recruiting_migration;
GRANT ALL ON ALL TABLES IN SCHEMA public TO recruiting_migration;
GRANT ALL ON ALL TABLES IN SCHEMA audit TO recruiting_migration;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO recruiting_migration;
GRANT ALL ON ALL SEQUENCES IN SCHEMA audit TO recruiting_migration;
GRANT EXECUTE ON FUNCTION gdpr_anonymize_candidate(INT) TO recruiting_migration;

-- BI: métricas sin PII
GRANT SELECT ON mv_application_pipeline, v_active_positions TO recruiting_readonly;
GRANT USAGE ON SCHEMA public TO recruiting_readonly;

-- ============================================================================
-- FIN — recruiting_schema_secure_v3.sql
-- ============================================================================
