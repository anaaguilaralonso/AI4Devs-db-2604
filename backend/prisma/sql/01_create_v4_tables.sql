-- Crea tablas v4 en paralelo a las legacy ("Candidate", etc.) — SIN DROP ni RLS
\set ON_ERROR_STOP on

CREATE SCHEMA IF NOT EXISTS audit;

DO $$ BEGIN CREATE TYPE employee_role AS ENUM ('admin', 'recruiter', 'hiring_manager', 'interviewer');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE position_status AS ENUM ('draft', 'open', 'paused', 'closed', 'cancelled');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE employment_type AS ENUM ('full_time', 'part_time', 'contract', 'internship', 'freelance');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE candidate_source AS ENUM ('job_board', 'referral', 'career_fair', 'social_media', 'direct_application', 'agency', 'other');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE application_status AS ENUM ('pending', 'reviewing', 'interview', 'offer', 'hired', 'rejected', 'withdrawn');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE interview_result AS ENUM ('pending', 'passed', 'failed', 'no_show', 'cancelled');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE gdpr_request_status AS ENUM ('pending', 'in_progress', 'completed', 'rejected');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE TYPE resume_file_type AS ENUM ('pdf', 'docx', 'doc', 'txt', 'jpg', 'png');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS company (
  id SERIAL PRIMARY KEY,
  name VARCHAR(255) NOT NULL UNIQUE,
  website VARCHAR(2048) UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS employee (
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
  UNIQUE (company_id, email)
);

CREATE TABLE IF NOT EXISTS interview_type (
  id SERIAL PRIMARY KEY,
  company_id INT NOT NULL REFERENCES company(id) ON DELETE CASCADE,
  name VARCHAR(100) NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (company_id, name)
);

CREATE TABLE IF NOT EXISTS interview_flow (
  id SERIAL PRIMARY KEY,
  company_id INT NOT NULL REFERENCES company(id) ON DELETE CASCADE,
  name VARCHAR(100) NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,
  UNIQUE (company_id, name)
);

CREATE TABLE IF NOT EXISTS interview_step (
  id SERIAL PRIMARY KEY,
  interview_flow_id INT NOT NULL REFERENCES interview_flow(id) ON DELETE CASCADE,
  interview_type_id INT NOT NULL REFERENCES interview_type(id) ON DELETE RESTRICT,
  name VARCHAR(100) NOT NULL,
  order_index DECIMAL(5, 2) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (interview_flow_id, order_index)
);

CREATE TABLE IF NOT EXISTS position (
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
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS candidate (
  id SERIAL PRIMARY KEY,
  first_name_encrypted BYTEA NOT NULL,
  last_name_encrypted BYTEA NOT NULL,
  email_encrypted BYTEA NOT NULL,
  email_hmac BYTEA NOT NULL UNIQUE,
  phone_encrypted BYTEA,
  address_encrypted BYTEA,
  linkedin_url VARCHAR(2048),
  source candidate_source NOT NULL,
  auth_subject UUID UNIQUE,
  gdpr_consent BOOLEAN NOT NULL DEFAULT false,
  gdpr_consent_at TIMESTAMPTZ,
  gdpr_consent_revoked_at TIMESTAMPTZ,
  gdpr_anonymized_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS education (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id) ON DELETE CASCADE,
  institution VARCHAR(100) NOT NULL,
  title VARCHAR(250) NOT NULL,
  start_date TIMESTAMPTZ NOT NULL,
  end_date TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS work_experience (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id) ON DELETE CASCADE,
  company VARCHAR(100) NOT NULL,
  position VARCHAR(100) NOT NULL,
  description VARCHAR(200),
  start_date TIMESTAMPTZ NOT NULL,
  end_date TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS resume (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id) ON DELETE CASCADE,
  file_path VARCHAR(500) NOT NULL,
  file_type resume_file_type NOT NULL,
  upload_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS application (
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
  UNIQUE (position_id, candidate_id)
);

CREATE TABLE IF NOT EXISTS interview (
  id SERIAL PRIMARY KEY,
  application_id INT NOT NULL REFERENCES application(id) ON DELETE CASCADE,
  interview_step_id INT NOT NULL REFERENCES interview_step(id) ON DELETE RESTRICT,
  employee_id INT NOT NULL REFERENCES employee(id) ON DELETE RESTRICT,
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
  UNIQUE (application_id, interview_step_id)
);

CREATE TABLE IF NOT EXISTS candidate_consent_log (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id) ON DELETE CASCADE,
  consent BOOLEAN NOT NULL,
  reason TEXT,
  recorded_by INT REFERENCES employee(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS position_status_history (
  id SERIAL PRIMARY KEY,
  position_id INT NOT NULL REFERENCES position(id) ON DELETE CASCADE,
  previous_status position_status NOT NULL,
  new_status position_status NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  change_reason TEXT,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS position_salary_history (
  id SERIAL PRIMARY KEY,
  position_id INT NOT NULL REFERENCES position(id) ON DELETE CASCADE,
  previous_salary_min NUMERIC(12, 2),
  new_salary_min NUMERIC(12, 2),
  previous_salary_max NUMERIC(12, 2),
  new_salary_max NUMERIC(12, 2),
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS application_status_history (
  id SERIAL PRIMARY KEY,
  application_id INT NOT NULL REFERENCES application(id) ON DELETE CASCADE,
  previous_status application_status NOT NULL,
  new_status application_status NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  change_reason TEXT,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS interview_result_history (
  id SERIAL PRIMARY KEY,
  interview_id INT NOT NULL REFERENCES interview(id) ON DELETE CASCADE,
  previous_result interview_result,
  new_result interview_result,
  previous_score INT,
  new_score INT,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  notes_changed BOOLEAN NOT NULL DEFAULT false,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS employee_role_history (
  id SERIAL PRIMARY KEY,
  employee_id INT NOT NULL REFERENCES employee(id) ON DELETE CASCADE,
  previous_role employee_role NOT NULL,
  new_role employee_role NOT NULL,
  changed_by INT REFERENCES employee(id) ON DELETE SET NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit.pii_access_log (
  id BIGSERIAL PRIMARY KEY,
  accessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  employee_id INT REFERENCES employee(id) ON DELETE SET NULL,
  company_id INT,
  table_name TEXT NOT NULL,
  record_id INT NOT NULL,
  action TEXT NOT NULL,
  ip_address INET,
  user_agent TEXT
);

CREATE TABLE IF NOT EXISTS audit.gdpr_erasure_request (
  id SERIAL PRIMARY KEY,
  candidate_id INT NOT NULL REFERENCES candidate(id),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  requested_by_employee_id INT REFERENCES employee(id) ON DELETE SET NULL,
  status gdpr_request_status NOT NULL DEFAULT 'pending',
  completed_at TIMESTAMPTZ,
  notes TEXT
);

CREATE TABLE IF NOT EXISTS audit.gdpr_data_export (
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

CREATE INDEX IF NOT EXISTS idx_candidate_email_hmac ON candidate(email_hmac);
CREATE INDEX IF NOT EXISTS idx_education_candidate ON education(candidate_id);
CREATE INDEX IF NOT EXISTS idx_work_experience_candidate ON work_experience(candidate_id);
CREATE INDEX IF NOT EXISTS idx_resume_candidate ON resume(candidate_id);
CREATE INDEX IF NOT EXISTS idx_application_candidate ON application(candidate_id);
