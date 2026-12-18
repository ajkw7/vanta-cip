#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Multi-tenant authentication (`Argon2id` passwords, `HS256` JWTs, `SHA-256`
//! hashed API keys) and role-based access control (`Viewer`, `Operator`, `Admin`),
//! including a read-only public demo mode.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use cip_storage::{Role, TwinStore};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing or invalid credentials")]
    Unauthorized(String),
    #[error("insufficient permissions: {0}")]
    Forbidden(String),
    #[error("public demo mode is read-only; sign in to a tenant to perform mutations")]
    DemoReadOnly,
    #[error("internal authentication error: {0}")]
    Internal(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::DemoReadOnly => StatusCode::FORBIDDEN,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(serde_json::json!({ "error": self.to_string() })),
        )
            .into_response()
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub jwt_secret: String,
    pub jwt_ttl_secs: i64,
    pub public_demo_mode: bool,
    pub dev_auth_disabled: bool,
}

impl AuthConfig {
    pub fn from_env() -> Self {
        let jwt_secret = std::env::var("CIP_JWT_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "dev-insecure-vanta-cip-jwt-secret-change-me".to_string());
        let jwt_ttl_secs = std::env::var("CIP_JWT_TTL_SECS")
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(24 * 60 * 60);
        let public_demo_mode = env_bool("CIP_PUBLIC_DEMO_MODE", false);
        let dev_auth_disabled = env_bool("CIP_DEV_AUTH_DISABLED", false);
        Self {
            jwt_secret,
            jwt_ttl_secs,
            public_demo_mode,
            dev_auth_disabled,
        }
    }
}

fn env_bool(key: &str, default: bool) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(default)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub user_id: Option<Uuid>,
    pub email: Option<String>,
    pub role: Role,
    pub is_demo_readonly: bool,
}

impl AuthContext {
    pub fn require_role(&self, min_role: Role) -> Result<(), AuthError> {
        if self.role < min_role {
            return Err(AuthError::Forbidden(format!(
                "role '{}' required (current: '{}')",
                min_role.as_str(),
                self.role.as_str()
            )));
        }
        Ok(())
    }

    pub fn require_write(&self, min_role: Role) -> Result<(), AuthError> {
        if self.is_demo_readonly {
            return Err(AuthError::DemoReadOnly);
        }
        self.require_role(min_role)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    tid: String,
    tslug: String,
    email: Option<String>,
    role: String,
    exp: usize,
    iat: usize,
}

#[derive(Clone)]
pub struct AuthService {
    config: AuthConfig,
}

impl AuthService {
    pub fn new(config: AuthConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(AuthConfig::from_env())
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    pub fn hash_password(&self, password: &str) -> Result<String, AuthError> {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| AuthError::Internal(format!("password hash failed: {e}")))
    }

    pub fn verify_password(&self, password: &str, hash: &str) -> Result<bool, AuthError> {
        let parsed = PasswordHash::new(hash)
            .map_err(|e| AuthError::Internal(format!("invalid password hash: {e}")))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }

    pub fn issue_jwt(&self, ctx: &AuthContext) -> Result<String, AuthError> {
        let now = Utc::now().timestamp();
        let exp = usize::try_from(now + self.config.jwt_ttl_secs).unwrap_or(usize::MAX);
        let iat = usize::try_from(now).unwrap_or(0);
        let claims = Claims {
            sub: ctx
                .user_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "service".to_string()),
            tid: ctx.tenant_id.to_string(),
            tslug: ctx.tenant_slug.clone(),
            email: ctx.email.clone(),
            role: ctx.role.as_str().to_string(),
            exp,
            iat,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.config.jwt_secret.as_bytes()),
        )
        .map_err(|e| AuthError::Internal(format!("jwt encode failed: {e}")))
    }

    pub fn verify_jwt(&self, token: &str) -> Result<AuthContext, AuthError> {
        let mut validation = Validation::default();
        validation.validate_exp = true;
        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.config.jwt_secret.as_bytes()),
            &validation,
        )
        .map_err(|e| AuthError::Unauthorized(format!("invalid token: {e}")))?;

        let tenant_id = Uuid::parse_str(&data.claims.tid)
            .map_err(|_| AuthError::Unauthorized("invalid tenant id in token".to_string()))?;
        let user_id = Uuid::parse_str(&data.claims.sub).ok();
        let role = Role::parse(&data.claims.role)
            .ok_or_else(|| AuthError::Unauthorized("invalid role in token".to_string()))?;

        Ok(AuthContext {
            tenant_id,
            tenant_slug: data.claims.tslug,
            user_id,
            email: data.claims.email,
            role,
            is_demo_readonly: false,
        })
    }

    /// Generates `(plaintext_key, key_prefix, sha256_hex_hash)`.
    pub fn generate_api_key() -> (String, String, String) {
        let mut bytes = [0u8; 20];
        OsRng.fill_bytes(&mut bytes);
        let raw_hex = hex::encode(bytes);
        let prefix: String = raw_hex.chars().take(8).collect();
        let plaintext = format!("cip_{prefix}_{raw_hex}");
        let hash = hash_api_key(&plaintext);
        (plaintext, format!("cip_{prefix}"), hash)
    }

    pub async fn authenticate_headers(
        &self,
        store: &dyn TwinStore,
        authorization: Option<&str>,
        api_key: Option<&str>,
        allow_demo_fallback: bool,
    ) -> Result<AuthContext, AuthError> {
        let effective_api_key =
            if let Some(auth_val) = authorization.map(str::trim).filter(|s| !s.is_empty()) {
                let token = auth_val
                    .strip_prefix("Bearer ")
                    .or_else(|| auth_val.strip_prefix("bearer "))
                    .ok_or_else(|| {
                        AuthError::Unauthorized("expected Bearer authorization header".to_string())
                    })?
                    .trim();
                if token.starts_with("cip_") {
                    Some(token)
                } else {
                    return self.verify_jwt(token);
                }
            } else {
                api_key.map(str::trim).filter(|s| !s.is_empty())
            };

        if let Some(raw_key) = effective_api_key {
            let key_hash = hash_api_key(raw_key);
            let record = store
                .find_api_key_by_hash(&key_hash)
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .ok_or_else(|| AuthError::Unauthorized("invalid or revoked API key".to_string()))?;
            let tenant = store
                .get_tenant_by_id(record.tenant_id)
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .ok_or_else(|| AuthError::Unauthorized("tenant not found".to_string()))?;
            let _ = store.touch_api_key_last_used(record.id).await;
            return Ok(AuthContext {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug,
                user_id: None,
                email: None,
                role: record.role,
                is_demo_readonly: false,
            });
        }

        if self.config.dev_auth_disabled {
            let demo = store
                .ensure_demo_tenant()
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            return Ok(AuthContext {
                tenant_id: demo.id,
                tenant_slug: demo.slug,
                user_id: None,
                email: Some("dev-admin@localhost".to_string()),
                role: Role::Admin,
                is_demo_readonly: false,
            });
        }

        if allow_demo_fallback && self.config.public_demo_mode {
            let demo = store
                .ensure_demo_tenant()
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            return Ok(AuthContext {
                tenant_id: demo.id,
                tenant_slug: demo.slug,
                user_id: None,
                email: None,
                role: Role::Viewer,
                is_demo_readonly: true,
            });
        }

        Err(AuthError::Unauthorized(
            "authentication required (provide Bearer JWT or X-API-Key)".to_string(),
        ))
    }
}

pub fn hash_api_key(plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_storage::MemoryStore;

    fn service(public_demo_mode: bool, dev_auth_disabled: bool) -> AuthService {
        AuthService::new(AuthConfig {
            jwt_secret: "test-secret".to_string(),
            jwt_ttl_secs: 3600,
            public_demo_mode,
            dev_auth_disabled,
        })
    }

    #[test]
    fn password_hash_and_verify_round_trip() {
        let auth = service(false, false);
        let hash = auth.hash_password("correct-horse-battery-staple").unwrap();
        assert!(auth
            .verify_password("correct-horse-battery-staple", &hash)
            .unwrap());
        assert!(!auth.verify_password("wrong-password", &hash).unwrap());
    }

    #[test]
    fn jwt_round_trip_and_rbac_checks() {
        let auth = service(false, false);
        let ctx = AuthContext {
            tenant_id: Uuid::new_v4(),
            tenant_slug: "acme".to_string(),
            user_id: Some(Uuid::new_v4()),
            email: Some("ops@acme.test".to_string()),
            role: Role::Operator,
            is_demo_readonly: false,
        };
        let token = auth.issue_jwt(&ctx).unwrap();
        let decoded = auth.verify_jwt(&token).unwrap();
        assert_eq!(decoded.tenant_id, ctx.tenant_id);
        assert_eq!(decoded.role, Role::Operator);
        assert!(decoded.require_role(Role::Viewer).is_ok());
        assert!(decoded.require_write(Role::Operator).is_ok());
        assert!(matches!(
            decoded.require_role(Role::Admin),
            Err(AuthError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn api_key_auth_and_public_demo_readonly_work() {
        let store = MemoryStore::new();
        let demo = store.ensure_demo_tenant().await.unwrap();
        let auth = service(true, false);

        // Unauthenticated in public_demo_mode -> Viewer + demo readonly
        let demo_ctx = auth
            .authenticate_headers(&store, None, None, true)
            .await
            .unwrap();
        assert_eq!(demo_ctx.tenant_id, demo.id);
        assert_eq!(demo_ctx.role, Role::Viewer);
        assert!(matches!(
            demo_ctx.require_write(Role::Viewer),
            Err(AuthError::DemoReadOnly)
        ));

        // API key auth -> scoped tenant + role + write allowed
        let tenant = store.create_tenant("sec", "Sec", false).await.unwrap();
        let (plaintext, prefix, key_hash) = AuthService::generate_api_key();
        store
            .create_api_key(tenant.id, "ci", &prefix, &key_hash, Role::Admin)
            .await
            .unwrap();
        let key_ctx = auth
            .authenticate_headers(&store, None, Some(&plaintext), true)
            .await
            .unwrap();
        assert_eq!(key_ctx.tenant_id, tenant.id);
        assert_eq!(key_ctx.role, Role::Admin);
        assert!(!key_ctx.is_demo_readonly);
    }
}
