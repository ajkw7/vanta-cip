//! JWT signing and verification supporting asymmetric `EdDSA` (default) and
//! `RS256` with JWKS publication, plus legacy `HS256` when explicitly configured.

use argon2::password_hash::rand_core::OsRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey as EdSigningKey;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::RngCore;
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey as RsaPrivateKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::ticket::derive_key;
use crate::{AuthContext, AuthError, Credential, SessionInfo};
use cip_storage::Role;

/// Supported JWT signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "HS256")]
    Hs256,
}

impl JwtAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
            Self::Hs256 => "HS256",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "EDDSA" | "ED25519" => Some(Self::EdDsa),
            "RS256" => Some(Self::Rs256),
            "HS256" => Some(Self::Hs256),
            _ => None,
        }
    }

    pub(crate) fn to_jsonwebtoken(self) -> Algorithm {
        match self {
            Self::EdDsa => Algorithm::EdDSA,
            Self::Rs256 => Algorithm::RS256,
            Self::Hs256 => Algorithm::HS256,
        }
    }
}

/// Signing and verification key material with optional public JWKS metadata.
#[derive(Clone)]
pub enum JwtSigningKey {
    EdDsa {
        kid: String,
        encoding: EncodingKey,
        decoding: DecodingKey,
        public_x_b64: String,
        login_key: [u8; 32],
    },
    Rs256 {
        kid: String,
        encoding: EncodingKey,
        decoding: DecodingKey,
        n_b64: String,
        e_b64: String,
        login_key: [u8; 32],
    },
    Hs256 {
        secret: String,
    },
}

impl std::fmt::Debug for JwtSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EdDsa { kid, .. } => f.debug_struct("EdDsa").field("kid", kid).finish(),
            Self::Rs256 { kid, .. } => f.debug_struct("Rs256").field("kid", kid).finish(),
            Self::Hs256 { .. } => f.debug_struct("Hs256").finish_non_exhaustive(),
        }
    }
}

impl JwtSigningKey {
    /// Generates a fresh ephemeral Ed25519 signing key pair (for dev mode and tests).
    pub fn generate_ed25519() -> Result<Self, String> {
        let mut secret = ed25519_dalek::SecretKey::default();
        OsRng.fill_bytes(&mut secret);
        let signing = EdSigningKey::from_bytes(&secret);
        let pem = signing
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("failed to encode Ed25519 private key: {e}"))?;
        Self::from_ed25519_pem(&pem, None)
    }

    /// Loads an Ed25519 PKCS#8 PEM private key and derives the public JWK.
    pub fn from_ed25519_pem(private_pem: &str, kid: Option<String>) -> Result<Self, String> {
        let signing = EdSigningKey::from_pkcs8_pem(private_pem.trim())
            .map_err(|e| format!("invalid Ed25519 PKCS#8 PEM private key: {e}"))?;
        let verifying = signing.verifying_key();
        let pub_bytes = verifying.to_bytes();
        let public_x_b64 = URL_SAFE_NO_PAD.encode(pub_bytes);
        let encoding = EncodingKey::from_ed_pem(private_pem.trim().as_bytes())
            .map_err(|e| format!("failed to build EdDSA encoding key: {e}"))?;
        let decoding = DecodingKey::from_ed_components(&public_x_b64)
            .map_err(|e| format!("failed to build EdDSA decoding key: {e}"))?;
        let kid = kid
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| derive_kid(&pub_bytes));
        Ok(Self::EdDsa {
            kid,
            encoding,
            decoding,
            public_x_b64,
            login_key: derive_key(signing.as_bytes()),
        })
    }

    /// Loads an RSA PKCS#8 PEM private key and derives the public JWK components.
    pub fn from_rsa_pem(private_pem: &str, kid: Option<String>) -> Result<Self, String> {
        let rsa_key = RsaPrivateKey::from_pkcs8_pem(private_pem.trim())
            .map_err(|e| format!("invalid RSA PKCS#8 PEM private key: {e}"))?;
        let pub_key = rsa_key.to_public_key();
        let n_bytes = pub_key.n_bytes();
        let e_bytes = pub_key.e_bytes();
        let n_b64 = URL_SAFE_NO_PAD.encode(&n_bytes);
        let e_b64 = URL_SAFE_NO_PAD.encode(&e_bytes);
        let encoding = EncodingKey::from_rsa_pem(private_pem.trim().as_bytes())
            .map_err(|e| format!("failed to build RS256 encoding key: {e}"))?;
        let decoding = DecodingKey::from_rsa_components(&n_b64, &e_b64)
            .map_err(|e| format!("failed to build RS256 decoding key: {e}"))?;
        let kid = kid
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| derive_kid(&n_bytes));
        let secret = rsa_key
            .to_pkcs8_der()
            .map_err(|e| format!("failed to encode RSA private key: {e}"))?;
        Ok(Self::Rs256 {
            kid,
            encoding,
            decoding,
            n_b64,
            e_b64,
            login_key: derive_key(secret.as_bytes()),
        })
    }

    /// Legacy symmetric HS256 key.
    pub fn from_hs256_secret(secret: String) -> Self {
        Self::Hs256 { secret }
    }

    /// The key for login tokens. It is derived from the secret key, so all processes
    /// with the same one agree on it.
    pub(crate) fn login_key(&self) -> [u8; 32] {
        match self {
            Self::EdDsa { login_key, .. } | Self::Rs256 { login_key, .. } => *login_key,
            Self::Hs256 { secret } => derive_key(secret.as_bytes()),
        }
    }

    pub fn algorithm(&self) -> JwtAlgorithm {
        match self {
            Self::EdDsa { .. } => JwtAlgorithm::EdDsa,
            Self::Rs256 { .. } => JwtAlgorithm::Rs256,
            Self::Hs256 { .. } => JwtAlgorithm::Hs256,
        }
    }

    pub fn key_id(&self) -> Option<&str> {
        match self {
            Self::EdDsa { kid, .. } | Self::Rs256 { kid, .. } => Some(kid.as_str()),
            Self::Hs256 { .. } => None,
        }
    }

    /// Returns a standard RFC 7517 JWKS JSON document containing the public key.
    /// Symmetric HS256 keys are never published.
    pub fn jwks(&self) -> serde_json::Value {
        match self {
            Self::EdDsa {
                kid, public_x_b64, ..
            } => serde_json::json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": kid,
                    "x": public_x_b64,
                }]
            }),
            Self::Rs256 {
                kid, n_b64, e_b64, ..
            } => serde_json::json!({
                "keys": [{
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": kid,
                    "n": n_b64,
                    "e": e_b64,
                }]
            }),
            Self::Hs256 { .. } => serde_json::json!({ "keys": [] }),
        }
    }

    pub fn issue_token(&self, ctx: &AuthContext, ttl_secs: i64) -> Result<String, AuthError> {
        let now = chrono::Utc::now().timestamp();
        let exp = usize::try_from(now + ttl_secs).unwrap_or(usize::MAX);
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
            sid: ctx.session().copied(),
        };
        let mut header = Header::new(self.algorithm().to_jsonwebtoken());
        if let Some(kid) = self.key_id() {
            header.kid = Some(kid.to_string());
        }
        match self {
            Self::EdDsa { encoding, .. } | Self::Rs256 { encoding, .. } => {
                encode(&header, &claims, encoding)
            }
            Self::Hs256 { secret } => encode(
                &header,
                &claims,
                &EncodingKey::from_secret(secret.as_bytes()),
            ),
        }
        .map_err(|e| AuthError::Internal(format!("jwt encode failed: {e}")))
    }

    /// Strictly pins `Validation::new(expected_alg)` to prevent algorithm confusion.
    pub fn verify_token(&self, token: &str) -> Result<AuthContext, AuthError> {
        let mut validation = Validation::new(self.algorithm().to_jsonwebtoken());
        validation.validate_exp = true;
        let data = match self {
            Self::EdDsa { decoding, .. } | Self::Rs256 { decoding, .. } => {
                decode::<Claims>(token, decoding, &validation)
            }
            Self::Hs256 { secret } => decode::<Claims>(
                token,
                &DecodingKey::from_secret(secret.as_bytes()),
                &validation,
            ),
        }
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
            credential: match data.claims.sid {
                Some(session) => Credential::Session(session),
                None => Credential::Anonymous,
            },
        })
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
    /// The session, which must still exist. Tokens of earlier versions have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<SessionInfo>,
}

fn derive_kid(material: &[u8]) -> String {
    let digest = Sha256::digest(material);
    hex::encode(digest.get(..8).unwrap_or(&digest))
}
