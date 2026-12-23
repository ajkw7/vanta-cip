-- Certificates are identified by the SHA-256 fingerprint of their DER encoding.
-- Subject and issuer identify only rows stored before fingerprints existed; a
-- later scan that finds the same certificate fills in the new columns.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS fingerprint_sha256 TEXT;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS serial TEXT;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS subject_alt_names JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_tenant_id_subject_issuer_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_certs_tenant_fingerprint
    ON certificates (tenant_id, fingerprint_sha256) WHERE fingerprint_sha256 IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_certs_tenant_names_without_fingerprint
    ON certificates (tenant_id, subject, issuer) WHERE fingerprint_sha256 IS NULL;
