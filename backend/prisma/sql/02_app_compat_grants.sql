-- Permisos y contexto de sesión para LTIdbUser (app sin cambios en source)
-- Requiere: psql -v encryption_key="$ENCRYPTION_KEY"
\set ON_ERROR_STOP on

SELECT set_config('app.encryption_key', :'encryption_key', false);

DO $$
DECLARE
  k TEXT := current_setting('app.encryption_key', true);
BEGIN
  IF length(trim(k)) < 32 THEN
    RAISE EXCEPTION 'encryption_key debe tener al menos 32 caracteres';
  END IF;

  EXECUTE format('ALTER ROLE %I BYPASSRLS', 'LTIdbUser');
  EXECUTE format('ALTER ROLE %I SET "app.encryption_key" TO %L', 'LTIdbUser', k);
  EXECUTE format('ALTER ROLE %I SET "app.current_company_id" TO %L', 'LTIdbUser', '1');
  EXECUTE format('ALTER ROLE %I SET "app.current_employee_id" TO %L', 'LTIdbUser', '1');
  EXECUTE format('ALTER ROLE %I SET "app.current_role" TO %L', 'LTIdbUser', 'admin');
END $$;

GRANT USAGE ON SCHEMA public TO "LTIdbUser";
GRANT USAGE ON SCHEMA audit TO "LTIdbUser";

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "LTIdbUser";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA audit TO "LTIdbUser";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "LTIdbUser";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA audit TO "LTIdbUser";

GRANT EXECUTE ON FUNCTION encrypt_pii(TEXT) TO "LTIdbUser";
GRANT EXECUTE ON FUNCTION decrypt_pii(BYTEA) TO "LTIdbUser";
GRANT EXECUTE ON FUNCTION hash_email(TEXT) TO "LTIdbUser";
GRANT EXECUTE ON FUNCTION gdpr_anonymize_candidate(INT) TO "LTIdbUser";

-- Revertir REVOKE de PUBLIC si v4_extensions lo aplicó
GRANT USAGE ON SCHEMA public TO PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "LTIdbUser";
