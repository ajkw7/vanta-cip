-- Server-side login sessions, so that signing out ends a session at once.
--
-- Only a hash of the cookie's secret is stored. Outside tenant row-level
-- security, like `users`: a session is looked up before the tenant is known.

CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY,
    secret_hash TEXT NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    auth_method TEXT NOT NULL CHECK (auth_method IN ('password', 'oidc', 'passkey')),
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions (expires_at);
