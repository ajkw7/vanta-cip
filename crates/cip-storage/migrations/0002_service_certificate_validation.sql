-- Outcome of validating the served certificate: NULL when not checked,
-- 'trusted', or 'untrusted: <reason>'.
ALTER TABLE services ADD COLUMN IF NOT EXISTS certificate_validation TEXT;
