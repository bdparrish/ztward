-- Allow FIPS 203 ML-KEM key types (issue #5) on an existing Key Manager database.
--
-- 03-init-keymanager.sql already has these values for fresh databases, but
-- init scripts only run on an empty data directory. Run this once against
-- deployments created before the ML-KEM release:
--
--   psql -U <admin> -d ztward_keymanager -f 2026-12-04-mlkem-key-types.sql
--
-- Idempotent: safe to re-run. Kyber values are kept so existing
-- (decrypt-only) Kyber keys remain valid rows.

BEGIN;

ALTER TABLE key_pairs DROP CONSTRAINT IF EXISTS key_pairs_key_type_check;
ALTER TABLE key_pairs ADD CONSTRAINT key_pairs_key_type_check
    CHECK (key_type IN ('RSA2048', 'RSA3072', 'RSA4096', 'ECC256', 'ECC384', 'ECC521',
                        'Kyber512', 'Kyber768', 'Kyber1024', 'MLKEM768', 'MLKEM1024'));

ALTER TABLE client_keys DROP CONSTRAINT IF EXISTS client_keys_key_type_check;
ALTER TABLE client_keys ADD CONSTRAINT client_keys_key_type_check
    CHECK (key_type IN ('RSA2048', 'RSA3072', 'RSA4096', 'ECC256', 'ECC384', 'ECC521',
                        'Kyber512', 'Kyber768', 'Kyber1024', 'MLKEM768', 'MLKEM1024'));

COMMIT;
