# Vanta CIP

X.509/TLS certificate discovery, risk/policy analysis, simulation, and crypto benchmarking in Rust and TypeScript.

> **Live Demo:** Explore the interactive read-only dashboard at [https://ajkw7.github.io/vanta-cip/](https://ajkw7.github.io/vanta-cip/) (static snapshot hosted on GitHub Pages — run `cip-api` locally or on Fly.io for live scans).

## Requirements

On Windows, `cip-discovery-tls` (`aws-lc-sys`) requires MSVC `cl.exe` and `cmake`; `cip-grpc` uses `PROTOC` if set or `protoc-bin-vendored`.

## Quick start

Docker Compose (PostgreSQL 16, NATS JetStream, `cip-api` on `:8080` / gRPC `:50051`, `cip-worker` on `:9091`). Copy `.env.example` to `.env` and fill it in first. Only `cip-api` is published on every network interface. Everything else (Postgres, NATS, Valkey, worker metrics, Jaeger, Prometheus, Grafana) is published on `127.0.0.1` only, so use an SSH tunnel to reach it from another machine.

```sh
docker compose up -d --build
CIP_QUEUE_URL=valkey://valkey:6379 docker compose --profile valkey up -d
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318 docker compose --profile observability up -d
```

`cip-api` refuses to start without `CIP_JWT_SECRET` (a long random value, for example from `openssl rand -hex 32`). To try it locally without one, set `CIP_DEV_MODE=true`: it signs sessions with a random secret that is lost on restart.

```sh
CIP_DEV_MODE=true cargo run -p cip-api
```

Command line, Iced viewer and Raft benchmark, which need no Postgres or broker:

```sh
cargo run -p cip-cli --bin cip -- scan-certs testdata
cargo run -p cip-dashboard
cargo run --release -p cip-cluster --bin cip-bench
```

## Access

`CIP_DEV_AUTH_DISABLED=true` gives every request without credentials the Admin role. `cip-api` refuses to start with it unless `CIP_BIND_ADDR` is a loopback address (the default), so it cannot be used in the Docker Compose setup.

Browsers let only pages served by `cip-api` itself, such as the bundled dashboard, call the API. To allow other sites, list their origins in `CIP_CORS_ORIGINS`, separated by commas: `https://app.example.com,http://localhost:5173`. The Vite dev server needs no entry, because it proxies `/api`.

The same list decides which sites may open `/ws` or send anything other than a read. `cip-api` answers 403 if a browser's `Origin` matches neither the request's `Host` nor the list. Behind a proxy that rewrites `Host`, add the public address of the dashboard to `CIP_CORS_ORIGINS`, or make the proxy keep the original `Host`. Requests without an `Origin`, such as those from scripts, are not affected. With `CIP_DEV_AUTH_DISABLED`, requests whose `Host` is not loopback are refused too.

## Sessions

Each login starts a session on the server. It lasts `CIP_JWT_TTL_SECS` (24 hours by default) or until the user signs out, and removing the user from the tenant ends it too.

- Clients that send `X-CIP-Session: cookie`, such as the dashboard, get an `HttpOnly` cookie and no token, so scripts on the page cannot read it. Anything but a read then needs an `Origin` header, which browsers send on their own.
- Other clients get a `token` for `Authorization: Bearer`.
- `POST /api/v1/auth/logout` ends the session, for the cookie and the token alike. With `?everywhere=true` it ends all sessions of the user.

The cookie requires HTTPS, except with `CIP_DEV_MODE=true`. Tokens from versions without sessions are refused, so users have to sign in again once after the upgrade.

## Single sign-on

`cip-api` signs users in through an OpenID Connect provider if these are set:

- `CIP_OIDC_ISSUER_URL`, `CIP_OIDC_CLIENT_ID` and `CIP_OIDC_REDIRECT_URI` are required, `CIP_OIDC_CLIENT_SECRET` depends on the provider. A slash at the end of the issuer makes no difference.
- `CIP_OIDC_ALLOWED_DOMAINS` limits SSO to these email domains, separated by commas. The provider must then confirm the address at every login.
- `CIP_OIDC_AUTO_JOIN_TENANT` is the slug of the tenant that SSO users join if they belong to none. It is unset by default, and such users are then refused with status 403: signing in never makes someone a member of a tenant they ask for.
- `CIP_OIDC_DEFAULT_ROLE` is their role there: `viewer` (the default), `operator` or `admin`. The server does not start with any other value.

The first login of an unknown identity creates an account. For that, the provider must confirm the email address (`email_verified`). Not all do; Microsoft Entra ID, for example, does not by default.

If an account with the address exists that someone can sign in to, by password, passkey or another identity of the same provider, the answer is 409. Registration does not verify addresses, so that account may belong to someone else. To use SSO with an existing account, sign in to it and choose "Link SSO identity" in the Account tab of the dashboard. Without the dashboard, send `POST /api/v1/auth/oidc/link/start`, open the `authorization_url` it returns, and send the `code` and `state` to `POST /api/v1/auth/oidc/callback` with the same user's session. This works without a confirmed address.

A login may start at one `cip-api` process and finish at another, and survives a restart, if all processes use the same JWT key and the same database. The same goes for passkeys. Each login works once. Keep the clocks of the servers and the database in sync: more than a minute apart, logins may be refused. Changing the JWT key ends logins in progress. When upgrading from a version that needed sticky sessions, keep them until every process is upgraded.

## Passkeys

Passkeys are off until `CIP_WEBAUTHN_RP_ID` is set to the host name of the dashboard, such as `cip.example.com`. Passkeys belong to that name, so they stop working if it changes. Browsers require HTTPS, except on `localhost`.

- `CIP_WEBAUTHN_RP_ORIGIN` is the address of the dashboard. Set it if that is not `https://` and the host name, for example `http://localhost:8080`.
- `CIP_WEBAUTHN_RP_NAME` is the name that browsers show. The default is `Vanta CIP`.
- `CIP_WEBAUTHN_REQUIRE_UV=true` refuses passkeys used without a PIN, fingerprint or face.

Users add their passkeys in the Account tab of the dashboard.

## Permissions

What each role may do is written as [Cedar](https://www.cedarpolicy.com) policies in [`crates/cip-auth/policies`](crates/cip-auth/policies). They are built into the program and checked when it starts. Anything they do not permit is denied.

One rule goes beyond roles. A user who has a passkey must have signed in with it during the last 5 minutes to create or revoke an API key, add or delete a passkey, or link an SSO identity. Otherwise the answer is 403 with `"code": "step_up_required"`, and the dashboard asks for the passkey. A stolen session is therefore not enough. Users without a passkey and API keys are not affected.

A user who has lost their only passkey can still sign in another way, but cannot remove it. An administrator of the database has to delete its row from `user_passkeys`.

## Database role

PostgreSQL keeps tenants apart with row-level security, but not for superusers or roles with `BYPASSRLS`. `cip-api` and `cip-worker` log a warning at startup if they connect as one. The role must own the tables, because the application runs the migrations.

Docker Compose prepares such a role, `cip_app`, at every start. Existing databases need no manual steps: `docker compose up -d --build` hands their tables to the new role and keeps the data. `CIP_DB_PASSWORD` sets its password. If it is unset, it is `POSTGRES_PASSWORD`, so set it to keep the superuser's password from the application.

For other databases, run [`app_role.sql`](crates/cip-storage/sql/app_role.sql) as a superuser, set a password for `cip_app`, and use that role in `DATABASE_URL`.

## Queues and workers

Without `CIP_QUEUE_URL`, `cip-api` runs queued scans and schedules itself, and keeps queued jobs in Postgres if `DATABASE_URL` is set. Several `cip-api` processes can share that database, but an alert reaches only the browsers connected to the process that ran the scan. Without a database, queued jobs are lost on restart. With a broker, run at least one `cip-worker`.

`cip-worker` serves its metrics on `127.0.0.1` unless `CIP_BIND_ADDR` says otherwise. Docker Compose sets it to `0.0.0.0`.

## Lists

The lists of certificates, services, alerts, events and jobs take `limit` (1 to 500) and `offset`, over REST, GraphQL and gRPC. REST and gRPC answers include the `total`.

## Scan limits

What scans and webhooks may reach is limited on `cip-api` and `cip-worker` (set both the same way):

- `CIP_ALLOW_PRIVATE_TARGETS=true` allows loopback, private and link-local addresses. They are refused by default, so set this to scan an internal network.
- `CIP_SCAN_ROOTS` lists the directories path scans may read, separated like `PATH`. If it is unset, a server bound to loopback may read its working directory, and any other server refuses path scans.
- A scan takes at most 256 targets or paths, and each certificate file may be up to 10 MiB.

Jobs outside these limits fail at once and are not retried.

`cip-scan-worker` (Raft cluster mode) follows the same path limits. If `CIP_SCAN_ROOTS` is unset, it may read its working directory when every address in `CIP_CLUSTER_PEERS` is loopback, and otherwise refuses path scans.

The `cip` command line has no address or directory limits.

## Revocation checks

Scans check that each certificate was really signed by the issuer that was found with it. They can also ask the issuers whether certificates were revoked, by OCSP and then CRL:

- `CIP_REVOCATION_CHECKS=true` turns this on for `cip-api` and `cip-worker`. It is off by default, because it tells the certificate authorities which certificates you scan.
- `CIP_REVOCATION_ALLOW_PRIVATE=true` lets these checks connect to loopback, private and link-local addresses, for an internal authority. The addresses come from the scanned certificates, so allow this only if you trust what you scan.
- `CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS` is how old a "good" OCSP answer may be if the responder does not repeat the nonce of the request (see below). The default is 240, which is 10 days, the longest that publicly trusted authorities may let an answer last. It takes whole hours from 1 to 720; the server does not start with any other value. Raise it if an internal authority signs its answers for longer.
- `CIP_REVOCATION_CRL_MAX_AGE_HOURS` is how old a CRL may be to show that an end-entity certificate, such as a server's, is good. The default is 240, which is 10 days, the longest that publicly trusted authorities may let such a CRL last. It takes whole hours from 1 to 9600 (400 days); the server does not start with any other value. If an internal authority issues CRLs less often, certificates that only such a CRL vouches for get the status unknown; better than raising this for everyone is the next setting.
- `CIP_REVOCATION_CRL_MAX_AGE_HOURS_BY_ISSUER` replaces that limit for single authorities, as `fingerprint=hours` with commas in between. The fingerprint is the SHA-256 of the authority's certificate, as `openssl x509 -noout -fingerprint -sha256 -in ca.pem` prints it, because anyone can use its name. It takes the same hours, and the server does not start if an entry is wrong. A renewed CA certificate has another fingerprint and needs its own entry. The log line "CRL not used" also names the fingerprint.
- `CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS` is the same for certificates of authorities. Offline authorities may issue only one CRL a year, so the default is 8784, which is 366 days.

Signatures made with SHA-1 or with RSA keys below 2048 bits count as unchecked. OCSP answers are used for at most 30 days and CRLs for at most 400, even if they name a later end date. A stored revocation is only lifted if it was a hold.

OCSP requests carry a random nonce. An answer that repeats a different one is refused. Many responders send none, so someone who controls the network could replay an answer from before a revocation. "Good" answers without a nonce are therefore refused once they are older than `CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS`, counted from the time the status was known to be right (`thisUpdate`), and the CRL decides as for any other unusable answer. The setting never extends the answer's own end date or the 30 days. "Revoked" answers without a nonce count until those two limits. If a responder refuses a request as malformed or unauthorized, it is asked once more without a nonce.

A "revoked" answer past those two limits no longer counts as an answer, but a revocation is final unless it is a hold. The other sources can then still confirm the revocation, but if they do not, the status is unknown and never good.

CRLs have no nonce, so replays of them can only be limited. The CRL settings count from the time the CRL was issued and never extend its own end date or the 400 days. The server also remembers the newest CRL of each authority, in Postgres if `DATABASE_URL` is set and otherwise until it restarts. A CRL issued more than a day before the newest one no longer shows that a certificate is good; the day allows for download servers that are slightly behind. Neither rule affects the certificates that a CRL lists: they count as revoked until its end date or the 400 days. What remains possible is replaying a CRL within these limits if the server never saw a newer one.

If the authority appointed a separate OCSP responder, its answer counts only if the responder's certificate is exempt from checks (`id-pkix-ocsp-nocheck`) or the authority's CRL shows that it is not revoked. Otherwise the certificate's own CRL decides, and without one the status is unknown.

## Upgrading a Raft cluster

All nodes must apply each command by the same rules. The rules have a feature level, which `/cluster/status` shows on every node:

- Level 0 is how the first release with `cip-cluster-node` (commit 5ef0aa0) works. It tries jobs whose workers crash again without limit and stores no certificate fingerprints.
- Level 1 stops such jobs at their attempt limit and keeps fingerprints and revocation results. The second release (the version of 2026-12-23) always works like this, but does not show a level.
- Level 2 gives the records of a scan result new IDs when they are stored, so results of different workers no longer overwrite each other. The leader's clock decides when a job's lease ends, not the workers' clocks. Records that were overwritten before come back with the next scan.
- Level 3 keeps the state from growing without end: of finished jobs only the newest 10,000 stay, of change events the newest 50,000, and of the statistics that each scan adds the newest 1,000. Jobs that wait or run always stay. The first command at this level removes what is over the limits for good, so save older entries of `/jobs` before you upgrade if you need them.
- Level 4 limits the memory of past requests: when more than 20,000 clients have sent one, only the 18,000 that were active last are remembered (see "Repeating Raft requests").

To upgrade from the first release, restart the nodes one by one with `CIP_CLUSTER_START_LEVEL=0`. New nodes then work like the old ones, and store snapshots that those can read. When every node in `CIP_CLUSTER_PEERS` runs the new version, the leader raises the level to the highest one that all of them support, with an entry in the log, so all nodes switch at the same command. Older versions cannot read that entry or later snapshots: they do not start, or stay behind, instead of drifting apart, so there is no way back from then on. Do not leave such a node running: it cannot follow the leader and keeps starting elections. Nodes of this version first ask the others whether they still have a leader, and leave a working one in office. `CIP_CLUSTER_HOLD_LEVEL=true` on any node keeps the cluster at its present level; as long as it does, a node can go back to the release it came from. Restart that node without it to go on.

The exception is a state that takes over 64 MiB as the first release writes it. That release could not save it, so it is stored in the new form, and there is no way back for that node.

From the second release, restart the nodes one by one. No setting is needed, unless you want to be able to go back: then set `CIP_CLUSTER_HOLD_LEVEL=true` until you accept the upgrade. If a node has too little data to show which release it comes from, it does not start until `CIP_CLUSTER_START_LEVEL` is set: 0 for the first release, 1 for the second. Give all nodes the same value; the node remembers it. Do not run the first and the second release in one cluster, which drifts apart whatever the new version does.

## Repeating Raft requests

A proposal can end with the outcome unknown, for example if the leader is replaced meanwhile: it may still be applied. Sending it again with the same client and request ID is safe and gives the outcome. `cip-scan-worker` does that by itself. For `POST /jobs`, send a `client_id` of your choice and a `request_id` that increases with every new job; the answer then has `"outcome_unknown": true` if you should repeat the request. The cluster remembers the last request of at least the 18,000 clients that were active last. Repeat a request soon: once that many others have been active since, it counts as a new one.

## Deployment

- **Render (single free container):** [`render.yaml`](render.yaml) builds [`Dockerfile.render`](Dockerfile.render) to run `cip-api` with the bundled dashboard in public demo mode, with no database, Redis, or persistent disk. `DATABASE_URL` and `CIP_QUEUE_URL` are omitted so it uses ephemeral in-memory state (reset on restart/redeploy) and runs scans with the in-process worker. Free-tier instances spin down when idle, so the first visit after inactivity takes ~30–60 seconds to wake up. `cip-api` checks CLI arg 1 first, then Render's `PORT` environment variable, then defaults to `8080`.
- **Fly.io (multi-service):** See [`deploy/fly/README.md`](deploy/fly/README.md) for the multi-service Fly.io deployment example.

## Documentation

- [Architecture and load report](docs/architecture-and-load-report.md)
- [Raft cluster benchmarks](docs/raft-cluster-benchmarks.md)
- [Deploying to Fly.io](deploy/fly/README.md)

## Layout

- **Core:** `cip-core`, `cip-plugin`
- **Infra:** `cip-storage`, `cip-queue`, `cip-auth`, `cip-telemetry`, `cip-worker`, `cip-loadgen`, `cip-cluster`
- **Analysis:** `cip-discovery*`, `cip-monitor`, `cip-analysis*`, `cip-risk`, `cip-policy`, `cip-alert`, `cip-dependency`, `cip-simulate`, `cip-predict`, `cip-benchmark*`, `cip-observatory`
- **Interfaces:** `cip-cli`, `cip-sdk`, `cip-api`, `cip-dashboard`, `web/`

## Testing

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p cip-cluster
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
