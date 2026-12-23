-- SSO and passkey logins that were finished, so that each works once, whichever
-- process finishes it.
--
-- Only logins that succeed are stored, and only until their token has expired.
-- Outside tenant row-level security, like `user_sessions`: a login is finished
-- before the tenant is known.

CREATE TABLE IF NOT EXISTS redeemed_logins (
    token_id BYTEA PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_redeemed_logins_expires_at ON redeemed_logins (expires_at);
