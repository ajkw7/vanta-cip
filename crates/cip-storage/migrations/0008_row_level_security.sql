-- Row-Level Security (RLS) for all multi-tenant data tables in Vanta CIP.
--
-- Fail-closed by default: when `app.current_tenant_id` is unset (NULL or empty)
-- and `app.rls_bypass` is not 'on', queries return zero rows and writes are rejected.
--
-- In production, connect the application using a non-superuser role without
-- `BYPASSRLS` so PostgreSQL enforces these policies unconditionally even for
-- table owners (`FORCE ROW LEVEL SECURITY`).
--
-- Global tables (`tenants`, `users`, `tenant_memberships`, `oidc_identities`,
-- `user_passkeys`, `crl_history`, `scan_queue`) are intentionally outside
-- tenant-only RLS so authentication, membership lookup, and shared CRL replay
-- protection operate across tenants.

CREATE OR REPLACE FUNCTION cip_current_tenant_id() RETURNS UUID AS $$
    SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION cip_is_system_bypass() RETURNS BOOLEAN AS $$
    SELECT COALESCE(current_setting('app.rls_bypass', true), '') = 'on';
$$ LANGUAGE sql STABLE;

DO $$
DECLARE
    tbl TEXT;
    tenant_tables TEXT[] := ARRAY[
        'api_keys',
        'services',
        'certificates',
        'trust_edges',
        'alerts',
        'change_events',
        'scan_schedules',
        'scan_jobs',
        'alert_webhooks',
        'alert_outbox',
        'webhook_outbox'
    ];
BEGIN
    FOREACH tbl IN ARRAY tenant_tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', tbl || '_tenant_isolation', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON %I '
            'USING (cip_is_system_bypass() OR tenant_id = cip_current_tenant_id()) '
            'WITH CHECK (cip_is_system_bypass() OR tenant_id = cip_current_tenant_id())',
            tbl || '_tenant_isolation',
            tbl
        );
    END LOOP;
END $$;
