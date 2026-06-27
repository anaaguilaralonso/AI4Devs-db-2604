-- Funciones de cifrado requeridas antes de migrar datos (sin RLS ni triggers)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS audit;
REVOKE ALL ON SCHEMA audit FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_encryption_key()
RETURNS TEXT AS $$
DECLARE
  k TEXT;
BEGIN
  k := current_setting('app.encryption_key', true);
  IF k IS NULL OR LENGTH(k) < 32 THEN
    RAISE EXCEPTION 'app.encryption_key not set or too short (min 32 chars).';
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
    RAISE EXCEPTION 'app.current_employee_id must be set before mutations.';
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
