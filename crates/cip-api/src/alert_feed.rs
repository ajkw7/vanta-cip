//! Live alerts for `/ws` and the SSE stream, cut off when the subscriber loses
//! access: a removed member, a revoked API key, or an expired session.

use std::time::Duration;

use axum::http::HeaderMap;
use cip_auth::{Action, AuthContext, AuthError, Resource};
use cip_queue::{AlertEvent, AlertStream, QueueError};
use futures_util::{Stream, StreamExt};
use tokio::time::{Instant, Interval, MissedTickBehavior};
use uuid::Uuid;

use crate::{header_str, session, AppState};

/// An access check older than this is repeated before an alert is sent, so a
/// burst of alerts does not query the database for each one.
const RECHECK_AFTER: Duration = Duration::from_secs(1);
/// How often a subscriber that receives nothing is checked.
const IDLE_RECHECK: Duration = Duration::from_secs(30);

/// What a client presented when it subscribed.
pub(crate) struct Credentials {
    pub authorization: Option<String>,
    pub api_key: Option<String>,
    /// The secret in the session cookie. Counts only without the other two.
    pub session: Option<String>,
    pub demo_fallback: bool,
}

impl Credentials {
    pub(crate) fn from_headers(state: &AppState, headers: &HeaderMap) -> Self {
        Self {
            authorization: header_str(headers, "authorization").map(str::to_string),
            api_key: header_str(headers, "x-api-key").map(str::to_string),
            session: session::session_cookie(state, headers),
            demo_fallback: true,
        }
    }

    pub(crate) async fn authenticate(&self, state: &AppState) -> Result<AuthContext, AuthError> {
        let explicit = [&self.authorization, &self.api_key]
            .into_iter()
            .flatten()
            .any(|value| !value.trim().is_empty());
        if let Some(secret) = self.session.as_deref().filter(|_| !explicit) {
            let store = state.store.as_ref();
            // Scripts cannot delete the cookie of an ended session, so it is ignored.
            if let Some(ctx) = state.auth.authenticate_session(store, secret).await? {
                return Ok(ctx);
            }
        }
        state
            .auth
            .authenticate_headers(
                state.store.as_ref(),
                self.authorization.as_deref(),
                self.api_key.as_deref(),
                self.demo_fallback,
            )
            .await
    }

    pub(crate) async fn authorize(
        &self,
        state: &AppState,
        action: Action,
    ) -> Result<AuthContext, AuthError> {
        let ctx = self.authenticate(state).await?;
        let resource = Resource::own(&ctx, action);
        state
            .auth
            .authorize(state.store.as_ref(), &ctx, action, &resource)
            .await?;
        Ok(ctx)
    }
}

#[derive(Debug)]
pub(crate) enum FeedError {
    /// The subscriber no longer has access. Nothing follows this.
    Access(AuthError),
    /// One alert was lost. The feed goes on.
    Broker,
}

struct Feed {
    state: AppState,
    credentials: Credentials,
    tenant_id: Uuid,
    alerts: AlertStream,
    checked: Instant,
    idle: Interval,
}

/// Subscribes to the alerts of `tenant_id`, which `credentials` must just have
/// been authorized for.
pub(crate) async fn subscribe(
    state: AppState,
    credentials: Credentials,
    tenant_id: Uuid,
) -> Result<impl Stream<Item = Result<AlertEvent, FeedError>> + Send, QueueError> {
    let alerts = state.alerts.subscribe(Some(tenant_id)).await?;
    let mut idle = tokio::time::interval_at(Instant::now() + IDLE_RECHECK, IDLE_RECHECK);
    idle.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let feed = Feed {
        state,
        credentials,
        tenant_id,
        alerts,
        checked: Instant::now(),
        idle,
    };
    Ok(futures_util::stream::unfold(
        Some(feed),
        |feed| async move { feed?.next().await },
    ))
}

impl Feed {
    async fn next(mut self) -> Option<(Result<AlertEvent, FeedError>, Option<Self>)> {
        loop {
            tokio::select! {
                item = self.alerts.next() => {
                    let item = item?;
                    if self.checked.elapsed() >= RECHECK_AFTER {
                        if let Err(e) = self.recheck().await {
                            return Some((Err(FeedError::Access(e)), None));
                        }
                    }
                    let item = item.map_err(|e| {
                        tracing::warn!("alert broker error: {e}");
                        FeedError::Broker
                    });
                    return Some((item, Some(self)));
                }
                _ = self.idle.tick() => match self.recheck().await {
                    // With nothing to send, a storage outage is no reason to disconnect.
                    Ok(()) | Err(AuthError::Internal(_)) => {}
                    Err(e) => return Some((Err(FeedError::Access(e)), None)),
                }
            }
        }
    }

    async fn recheck(&mut self) -> Result<(), AuthError> {
        let ctx = self
            .credentials
            .authorize(&self.state, Action::ReadAlerts)
            .await?;
        if ctx.tenant_id != self.tenant_id {
            return Err(AuthError::Unauthorized("tenant changed".to_string()));
        }
        self.checked = Instant::now();
        self.idle.reset();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{alert_for, test_state};
    use cip_auth::AuthService;
    use cip_storage::{AuthMethod, Role};

    /// Subscribes with a new API key and returns the key's id.
    async fn feed(
        state: &AppState,
    ) -> (
        Uuid,
        Uuid,
        std::pin::Pin<Box<dyn Stream<Item = Result<AlertEvent, FeedError>> + Send>>,
    ) {
        let tenant = state.store.create_tenant("feed", "F", false).await.unwrap();
        let (plaintext, prefix, hash) = AuthService::generate_api_key();
        let key = state
            .store
            .create_api_key(tenant.id, "feed", &prefix, &hash, Role::Viewer)
            .await
            .unwrap();
        let credentials = Credentials {
            authorization: None,
            api_key: Some(plaintext),
            session: None,
            demo_fallback: true,
        };
        let stream = subscribe(state.clone(), credentials, tenant.id)
            .await
            .unwrap();
        (tenant.id, key.id, Box::pin(stream))
    }

    #[tokio::test(start_paused = true)]
    async fn revoked_access_ends_the_feed_before_the_next_alert() {
        // The public demo must not take over as a fallback identity.
        let state = test_state(true, false).await;
        let (tenant, key, mut feed) = feed(&state).await;
        let alert = alert_for(tenant);

        state.alerts.publish(&alert).await.unwrap();
        assert_eq!(feed.next().await.unwrap().unwrap().id, alert.id);

        assert!(state.store.revoke_api_key(tenant, key).await.unwrap());
        tokio::time::advance(RECHECK_AFTER).await;
        state.alerts.publish(&alert).await.unwrap();
        assert!(matches!(
            feed.next().await,
            Some(Err(FeedError::Access(AuthError::Unauthorized(_))))
        ));
        assert!(feed.next().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn revoked_access_ends_an_idle_feed() {
        let state = test_state(false, false).await;
        let (tenant, key, mut feed) = feed(&state).await;
        // Still allowed: stays open past several checks.
        assert!(tokio::time::timeout(IDLE_RECHECK * 3, feed.next())
            .await
            .is_err());
        assert!(state.store.revoke_api_key(tenant, key).await.unwrap());
        let end = tokio::time::timeout(IDLE_RECHECK * 2, feed.next()).await;
        assert!(matches!(end, Ok(Some(Err(FeedError::Access(_))))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_removed_member_gets_no_more_alerts() {
        let state = test_state(false, false).await;
        let tenant = state.store.create_tenant("acme", "A", false).await.unwrap();
        let user = state
            .store
            .create_user("a@acme.test", "h", "A")
            .await
            .unwrap();
        let (session, _) = state
            .auth
            .start_session(
                state.store.as_ref(),
                user.id,
                tenant.id,
                AuthMethod::Password,
            )
            .await
            .unwrap();
        // The store cannot remove a member, so this user never was one: the
        // recheck sees the same thing after a removal.
        let token = state
            .auth
            .issue_jwt(&AuthContext {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug,
                user_id: Some(user.id),
                email: None,
                role: Role::Admin,
                is_demo_readonly: false,
                credential: cip_auth::Credential::Session(session),
            })
            .unwrap();
        let credentials = Credentials {
            authorization: Some(format!("Bearer {token}")),
            api_key: None,
            session: None,
            demo_fallback: true,
        };
        let feed = subscribe(state.clone(), credentials, tenant.id)
            .await
            .unwrap();
        let mut feed = Box::pin(feed);
        tokio::time::advance(RECHECK_AFTER).await;
        state.alerts.publish(&alert_for(tenant.id)).await.unwrap();
        assert!(matches!(
            feed.next().await,
            Some(Err(FeedError::Access(AuthError::Unauthorized(_))))
        ));
    }
}
