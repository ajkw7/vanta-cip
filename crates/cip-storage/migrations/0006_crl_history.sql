-- The newest certificate revocation list (CRL) seen from each source, so that a
-- replayed older one is noticed. `source` is a hash of the authority's name and
-- key and the list's addresses. Not per tenant: it holds only what authorities
-- publish, and all tenants' scans use the same network.
CREATE TABLE IF NOT EXISTS crl_history (
    source TEXT PRIMARY KEY,
    this_update TIMESTAMPTZ NOT NULL
);
