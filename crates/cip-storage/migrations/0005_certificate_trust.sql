-- 'valid' or 'invalid': whether the issuer's key made the certificate's
-- signature. NULL when the issuer was not seen or its algorithm is unsupported.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS issuer_signature TEXT;
-- 'good', 'revoked: <details>' or 'unknown: <reason>'. NULL when not checked.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS revocation_status TEXT;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS revocation_checked_at TIMESTAMPTZ;
