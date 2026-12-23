-- One-time recovery codes so users who lose a passkey can still sign in and
-- pass recent-authentication checks. Outside tenant row-level security, like
-- `user_passkeys` and `user_sessions`: codes belong to a user and are checked
-- before the tenant is known.

ALTER TABLE user_sessions DROP CONSTRAINT IF EXISTS user_sessions_auth_method_check;
ALTER TABLE user_sessions
    ADD CONSTRAINT user_sessions_auth_method_check
    CHECK (auth_method IN ('password', 'oidc', 'passkey', 'recovery_code'));

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    used_at TIMESTAMPTZ,
    UNIQUE (user_id, code_hash)
);

CREATE INDEX IF NOT EXISTS idx_user_recovery_codes_user_id
    ON user_recovery_codes (user_id);
