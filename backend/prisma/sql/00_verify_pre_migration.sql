-- Verificación pre-migración: tablas legacy con datos
\set ON_ERROR_STOP on

DO $$
DECLARE
  legacy_count INT;
  v4_exists    BOOLEAN;
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'Candidate'
  ) THEN
    RAISE EXCEPTION 'Tabla "Candidate" no encontrada. La app legacy debe estar intacta.';
  END IF;

  SELECT COUNT(*) INTO legacy_count FROM "Candidate";
  IF legacy_count = 0 THEN
    RAISE EXCEPTION 'No hay candidatos en "Candidate". Abortando migración.';
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'candidate'
  ) INTO v4_exists;

  IF v4_exists THEN
    RAISE NOTICE 'ADVERTENCIA: tabla v4 "candidate" ya existe. 01_create_v4_tables usará IF NOT EXISTS.';
  END IF;

  RAISE NOTICE 'Pre-migración OK: % candidatos en tabla legacy "Candidate"', legacy_count;
END $$;
