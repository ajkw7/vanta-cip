//! Pure-Rust WebAuthn / FIDO2 Passkey registration and authentication
//! supporting `ES256` (P-256) and `EdDSA` (Ed25519) COSE public keys.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::TimeDelta;
use ciborium::Value as CborValue;
use ed25519_dalek::{
    Signature as EdSignature, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::Sec1Point;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::ticket::{Ticket, TicketIssuer};
use crate::{AuthError, JwtSigningKey};
use cip_storage::{CreatePasskeyInput, StoredPasskey, TwinStore};

pub const COSE_ALG_ES256: i32 = -7;
pub const COSE_ALG_EDDSA: i32 = -8;

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_ATTESTED_CREDENTIAL_DATA: u8 = 0x40;

const CEREMONY_TTL: TimeDelta = TimeDelta::seconds(300);

#[derive(Debug, Clone)]
pub struct PasskeyConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub rp_origin: String,
    pub require_user_verification: bool,
}

impl PasskeyConfig {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let rp_id = get("CIP_WEBAUTHN_RP_ID").filter(|s| !s.trim().is_empty())?;
        let rp_origin = get("CIP_WEBAUTHN_RP_ORIGIN")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("https://{}", rp_id.trim()));
        let rp_name = get("CIP_WEBAUTHN_RP_NAME")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Vanta CIP".to_string());
        let require_user_verification = get("CIP_WEBAUTHN_REQUIRE_UV").is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        Some(Self {
            rp_id: rp_id.trim().to_string(),
            rp_name,
            rp_origin: rp_origin.trim().trim_end_matches('/').to_string(),
            require_user_verification,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CeremonyKind {
    Register,
    Authenticate,
}

impl CeremonyKind {
    fn purpose(self) -> &'static str {
        match self {
            Self::Register => "passkey registration",
            Self::Authenticate => "passkey login",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredentialDescriptor {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRegistrationChallenge {
    pub challenge_id: String,
    pub challenge: String,
    pub rp: serde_json::Value,
    pub user: serde_json::Value,
    pub pub_key_cred_params: Vec<serde_json::Value>,
    pub exclude_credentials: Vec<PasskeyCredentialDescriptor>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRegistrationResponse {
    pub challenge_id: String,
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub transports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAuthChallenge {
    pub challenge_id: String,
    pub challenge: String,
    pub rp_id: String,
    pub allow_credentials: Vec<PasskeyCredentialDescriptor>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAuthResponse {
    pub challenge_id: String,
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default)]
    pub tenant_slug: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

#[derive(Clone)]
pub struct PasskeyService {
    config: PasskeyConfig,
    ceremonies: TicketIssuer,
}

impl PasskeyService {
    /// Ceremonies started by another service with the same `key` can be finished here.
    pub fn new(config: PasskeyConfig, key: &JwtSigningKey) -> Self {
        Self {
            config,
            ceremonies: TicketIssuer::new(key, CEREMONY_TTL),
        }
    }

    pub fn config(&self) -> &PasskeyConfig {
        &self.config
    }

    pub fn begin_registration(
        &self,
        user_id: Uuid,
        email: &str,
        display_name: &str,
        existing_credential_ids: &[Vec<u8>],
    ) -> Result<PasskeyRegistrationChallenge, AuthError> {
        let (challenge_id, challenge) =
            self.create_ceremony(Some(user_id), CeremonyKind::Register)?;
        let exclude_credentials = existing_credential_ids
            .iter()
            .map(|id| PasskeyCredentialDescriptor {
                kind: "public-key".to_string(),
                id: URL_SAFE_NO_PAD.encode(id),
            })
            .collect();
        Ok(PasskeyRegistrationChallenge {
            challenge_id,
            challenge: URL_SAFE_NO_PAD.encode(challenge),
            rp: serde_json::json!({ "id": self.config.rp_id, "name": self.config.rp_name }),
            user: serde_json::json!({
                "id": URL_SAFE_NO_PAD.encode(user_id.as_bytes()),
                "name": email,
                "displayName": display_name,
            }),
            pub_key_cred_params: vec![
                serde_json::json!({ "type": "public-key", "alg": COSE_ALG_EDDSA }),
                serde_json::json!({ "type": "public-key", "alg": COSE_ALG_ES256 }),
            ],
            exclude_credentials,
            timeout_ms: 60_000,
        })
    }

    pub async fn finish_registration(
        &self,
        store: &dyn TwinStore,
        expected_user_id: Uuid,
        response: &PasskeyRegistrationResponse,
    ) -> Result<CreatePasskeyInput, AuthError> {
        let ceremony = self.open_ceremony(&response.challenge_id, CeremonyKind::Register)?;
        if ceremony.data != expected_user_id.as_bytes() {
            return Err(AuthError::Unauthorized(
                "passkey registration user mismatch".to_string(),
            ));
        }

        let client_data_raw = decode_b64url(&response.client_data_json, "client_data_json")?;
        verify_client_data(
            &client_data_raw,
            "webauthn.create",
            &self.challenge(&ceremony)?,
            &self.config.rp_origin,
        )?;

        let attestation_raw = decode_b64url(&response.attestation_object, "attestation_object")?;
        let auth_data = extract_auth_data_from_attestation(&attestation_raw)?;
        let parsed = parse_attested_auth_data(&auth_data, &self.config)?;
        validate_cose_key(&parsed.public_key_cose, parsed.algorithm)?;
        self.ceremonies.redeem(store, &ceremony).await?;

        Ok(CreatePasskeyInput {
            user_id: expected_user_id,
            credential_id: parsed.credential_id,
            public_key_cose: parsed.public_key_cose,
            algorithm: parsed.algorithm,
            sign_count: i64::from(parsed.sign_count),
            label: response
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Passkey")
                .to_string(),
            transports: response.transports.clone(),
        })
    }

    pub fn begin_authentication(
        &self,
        allowed_credentials: &[Vec<u8>],
    ) -> Result<PasskeyAuthChallenge, AuthError> {
        let (challenge_id, challenge) = self.create_ceremony(None, CeremonyKind::Authenticate)?;
        let allow_credentials = allowed_credentials
            .iter()
            .map(|id| PasskeyCredentialDescriptor {
                kind: "public-key".to_string(),
                id: URL_SAFE_NO_PAD.encode(id),
            })
            .collect();
        Ok(PasskeyAuthChallenge {
            challenge_id,
            challenge: URL_SAFE_NO_PAD.encode(challenge),
            rp_id: self.config.rp_id.clone(),
            allow_credentials,
            timeout_ms: 60_000,
        })
    }

    /// Verifies the WebAuthn assertion, and stores and returns the new `sign_count`.
    pub async fn finish_authentication(
        &self,
        store: &dyn TwinStore,
        response: &PasskeyAuthResponse,
        stored: &StoredPasskey,
    ) -> Result<u32, AuthError> {
        let ceremony = self.open_ceremony(&response.challenge_id, CeremonyKind::Authenticate)?;
        let client_data_raw = decode_b64url(&response.client_data_json, "client_data_json")?;
        verify_client_data(
            &client_data_raw,
            "webauthn.get",
            &self.challenge(&ceremony)?,
            &self.config.rp_origin,
        )?;

        let auth_data = decode_b64url(&response.authenticator_data, "authenticator_data")?;
        let new_sign_count = verify_auth_data_header(&auth_data, &self.config)?;
        let not_advanced = || {
            AuthError::Unauthorized(
                "passkey sign count did not advance (possible cloned authenticator)".to_string(),
            )
        };
        if stored.sign_count > 0 && i64::from(new_sign_count) <= stored.sign_count {
            return Err(not_advanced());
        }

        let signature = decode_b64url(&response.signature, "signature")?;
        let client_hash = Sha256::digest(&client_data_raw);
        let mut signed_data = Vec::with_capacity(auth_data.len() + client_hash.len());
        signed_data.extend_from_slice(&auth_data);
        signed_data.extend_from_slice(&client_hash);

        verify_cose_signature(
            &stored.public_key_cose,
            stored.algorithm,
            &signed_data,
            &signature,
        )?;
        self.ceremonies.redeem(store, &ceremony).await?;
        // `stored` may be out of date: a clone may have signed in at the same time.
        let advanced = store
            .update_passkey_sign_count(stored.id, i64::from(new_sign_count))
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        if !advanced {
            return Err(not_advanced());
        }
        Ok(new_sign_count)
    }

    /// Returns the ceremony's ID, which is a signed token, and its challenge.
    fn create_ceremony(
        &self,
        user_id: Option<Uuid>,
        kind: CeremonyKind,
    ) -> Result<(String, [u8; 32]), AuthError> {
        let user = user_id.map(Uuid::into_bytes);
        let data = user.as_ref().map_or(&[][..], |id| id);
        let (challenge_id, ticket) = self.ceremonies.issue(kind.purpose(), data)?;
        Ok((challenge_id, self.challenge(&ticket)?))
    }

    fn open_ceremony(&self, challenge_id: &str, kind: CeremonyKind) -> Result<Ticket, AuthError> {
        self.ceremonies.open(kind.purpose(), challenge_id)
    }

    fn challenge(&self, ceremony: &Ticket) -> Result<[u8; 32], AuthError> {
        self.ceremonies.secret("challenge", ceremony)
    }
}

struct ParsedAttestation {
    credential_id: Vec<u8>,
    public_key_cose: Vec<u8>,
    algorithm: i32,
    sign_count: u32,
}

fn verify_client_data(
    raw: &[u8],
    expected_type: &str,
    expected_challenge: &[u8],
    expected_origin: &str,
) -> Result<(), AuthError> {
    let parsed: ClientDataJson = serde_json::from_slice(raw)
        .map_err(|e| AuthError::Unauthorized(format!("invalid clientDataJSON: {e}")))?;
    if parsed.kind != expected_type {
        return Err(AuthError::Unauthorized(format!(
            "unexpected WebAuthn ceremony type '{}'",
            parsed.kind
        )));
    }
    let expected_b64 = URL_SAFE_NO_PAD.encode(expected_challenge);
    if !constant_time_eq(parsed.challenge.as_bytes(), expected_b64.as_bytes()) {
        return Err(AuthError::Unauthorized(
            "WebAuthn challenge mismatch".to_string(),
        ));
    }
    if parsed.origin.trim_end_matches('/') != expected_origin.trim_end_matches('/') {
        return Err(AuthError::Unauthorized(format!(
            "WebAuthn origin '{}' does not match '{}'",
            parsed.origin, expected_origin
        )));
    }
    Ok(())
}

fn verify_auth_data_header(auth_data: &[u8], config: &PasskeyConfig) -> Result<u32, AuthError> {
    let rp_hash = auth_data
        .get(..32)
        .ok_or_else(|| AuthError::Unauthorized("authenticatorData too short".to_string()))?;
    let expected_hash = Sha256::digest(config.rp_id.as_bytes());
    if !constant_time_eq(rp_hash, expected_hash.as_slice()) {
        return Err(AuthError::Unauthorized(
            "WebAuthn rpIdHash mismatch".to_string(),
        ));
    }
    let flags = *auth_data
        .get(32)
        .ok_or_else(|| AuthError::Unauthorized("authenticatorData missing flags".to_string()))?;
    if flags & FLAG_USER_PRESENT == 0 {
        return Err(AuthError::Unauthorized(
            "WebAuthn user-present flag not set".to_string(),
        ));
    }
    if config.require_user_verification && flags & FLAG_USER_VERIFIED == 0 {
        return Err(AuthError::Unauthorized(
            "WebAuthn user-verified flag required".to_string(),
        ));
    }
    let count_slice = auth_data.get(33..37).ok_or_else(|| {
        AuthError::Unauthorized("authenticatorData missing signCount".to_string())
    })?;
    let count_bytes: [u8; 4] = count_slice
        .try_into()
        .map_err(|_| AuthError::Unauthorized("invalid signCount length".to_string()))?;
    Ok(u32::from_be_bytes(count_bytes))
}

fn parse_attested_auth_data(
    auth_data: &[u8],
    config: &PasskeyConfig,
) -> Result<ParsedAttestation, AuthError> {
    let sign_count = verify_auth_data_header(auth_data, config)?;
    let flags = *auth_data
        .get(32)
        .ok_or_else(|| AuthError::Unauthorized("authenticatorData missing flags".to_string()))?;
    if flags & FLAG_ATTESTED_CREDENTIAL_DATA == 0 {
        return Err(AuthError::Unauthorized(
            "missing attested credential data flag".to_string(),
        ));
    }
    // 37 bytes header + 16 bytes AAGUID + 2 bytes credentialIdLength
    let len_slice = auth_data
        .get(53..55)
        .ok_or_else(|| AuthError::Unauthorized("attested credential data truncated".to_string()))?;
    let len_bytes: [u8; 2] = len_slice
        .try_into()
        .map_err(|_| AuthError::Unauthorized("invalid credential ID length bytes".to_string()))?;
    let cred_len = usize::from(u16::from_be_bytes(len_bytes));
    let cred_end = 55usize
        .checked_add(cred_len)
        .ok_or_else(|| AuthError::Unauthorized("credential ID length overflow".to_string()))?;
    let credential_id = auth_data
        .get(55..cred_end)
        .ok_or_else(|| AuthError::Unauthorized("credential ID truncated".to_string()))?
        .to_vec();
    let cose_bytes = auth_data
        .get(cred_end..)
        .filter(|b| !b.is_empty())
        .ok_or_else(|| AuthError::Unauthorized("missing COSE public key".to_string()))?
        .to_vec();
    let algorithm = extract_cose_alg(&cose_bytes)?;
    Ok(ParsedAttestation {
        credential_id,
        public_key_cose: cose_bytes,
        algorithm,
        sign_count,
    })
}

fn extract_auth_data_from_attestation(attestation_raw: &[u8]) -> Result<Vec<u8>, AuthError> {
    let value: CborValue = ciborium::from_reader(attestation_raw)
        .map_err(|e| AuthError::Unauthorized(format!("invalid attestationObject CBOR: {e}")))?;
    let map = value.as_map().ok_or_else(|| {
        AuthError::Unauthorized("attestationObject must be a CBOR map".to_string())
    })?;
    for (k, v) in map {
        if k.as_text() == Some("authData") {
            if let Some(bytes) = v.as_bytes() {
                return Ok(bytes.to_vec());
            }
        }
    }
    Err(AuthError::Unauthorized(
        "attestationObject missing authData".to_string(),
    ))
}

fn extract_cose_alg(cose_bytes: &[u8]) -> Result<i32, AuthError> {
    let map = decode_cose_map(cose_bytes)?;
    let alg = find_cose_int(&map, 3)
        .ok_or_else(|| AuthError::Unauthorized("COSE key missing alg field".to_string()))?;
    match alg {
        x if x == i128::from(COSE_ALG_ES256) => Ok(COSE_ALG_ES256),
        x if x == i128::from(COSE_ALG_EDDSA) => Ok(COSE_ALG_EDDSA),
        other => Err(AuthError::Unauthorized(format!(
            "unsupported COSE key alg: {other}"
        ))),
    }
}

fn validate_cose_key(cose_bytes: &[u8], algorithm: i32) -> Result<(), AuthError> {
    match algorithm {
        COSE_ALG_ES256 => {
            let _ = parse_es256_verifying_key(cose_bytes)?;
            Ok(())
        }
        COSE_ALG_EDDSA => {
            let _ = parse_ed25519_verifying_key(cose_bytes)?;
            Ok(())
        }
        _ => Err(AuthError::Unauthorized(
            "unsupported passkey algorithm".to_string(),
        )),
    }
}

fn verify_cose_signature(
    cose_bytes: &[u8],
    algorithm: i32,
    signed_data: &[u8],
    signature: &[u8],
) -> Result<(), AuthError> {
    match algorithm {
        COSE_ALG_ES256 => {
            let vk = parse_es256_verifying_key(cose_bytes)?;
            let sig = P256Signature::from_der(signature)
                .or_else(|_| P256Signature::from_slice(signature))
                .map_err(|_| {
                    AuthError::Unauthorized("invalid ES256 signature encoding".to_string())
                })?;
            vk.verify(signed_data, &sig)
                .map_err(|_| AuthError::Unauthorized("ES256 passkey signature invalid".to_string()))
        }
        COSE_ALG_EDDSA => {
            let vk = parse_ed25519_verifying_key(cose_bytes)?;
            let sig = EdSignature::from_slice(signature).map_err(|_| {
                AuthError::Unauthorized("invalid EdDSA signature encoding".to_string())
            })?;
            vk.verify(signed_data, &sig)
                .map_err(|_| AuthError::Unauthorized("EdDSA passkey signature invalid".to_string()))
        }
        _ => Err(AuthError::Unauthorized(
            "unsupported passkey algorithm".to_string(),
        )),
    }
}

fn parse_es256_verifying_key(cose_bytes: &[u8]) -> Result<P256VerifyingKey, AuthError> {
    let map = decode_cose_map(cose_bytes)?;
    let kty = find_cose_int(&map, 1);
    let crv = find_cose_int(&map, -1);
    if kty != Some(2) || crv != Some(1) {
        return Err(AuthError::Unauthorized(
            "invalid COSE EC2 P-256 key parameters".to_string(),
        ));
    }
    let x = find_cose_bytes(&map, -2)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| AuthError::Unauthorized("COSE ES256 key missing 32-byte x".to_string()))?;
    let y = find_cose_bytes(&map, -3)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| AuthError::Unauthorized("COSE ES256 key missing 32-byte y".to_string()))?;
    let x_arr: [u8; 32] = x
        .try_into()
        .map_err(|_| AuthError::Unauthorized("invalid x length".to_string()))?;
    let y_arr: [u8; 32] = y
        .try_into()
        .map_err(|_| AuthError::Unauthorized("invalid y length".to_string()))?;
    let point = Sec1Point::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
    P256VerifyingKey::from_sec1_point(&point)
        .map_err(|_| AuthError::Unauthorized("invalid P-256 public key point".to_string()))
}

fn parse_ed25519_verifying_key(cose_bytes: &[u8]) -> Result<EdVerifyingKey, AuthError> {
    let map = decode_cose_map(cose_bytes)?;
    let kty = find_cose_int(&map, 1);
    let crv = find_cose_int(&map, -1);
    if kty != Some(1) || crv != Some(6) {
        return Err(AuthError::Unauthorized(
            "invalid COSE OKP Ed25519 key parameters".to_string(),
        ));
    }
    let x = find_cose_bytes(&map, -2)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| AuthError::Unauthorized("COSE Ed25519 key missing 32-byte x".to_string()))?;
    let x_arr: [u8; 32] = x
        .try_into()
        .map_err(|_| AuthError::Unauthorized("invalid Ed25519 x length".to_string()))?;
    EdVerifyingKey::from_bytes(&x_arr)
        .map_err(|_| AuthError::Unauthorized("invalid Ed25519 public key".to_string()))
}

fn decode_cose_map(bytes: &[u8]) -> Result<Vec<(CborValue, CborValue)>, AuthError> {
    let value: CborValue = ciborium::from_reader(bytes)
        .map_err(|e| AuthError::Unauthorized(format!("invalid COSE key CBOR: {e}")))?;
    match value {
        CborValue::Map(m) => Ok(m),
        _ => Err(AuthError::Unauthorized(
            "COSE key must be a CBOR map".to_string(),
        )),
    }
}

fn find_cose_int(map: &[(CborValue, CborValue)], key: i128) -> Option<i128> {
    map.iter().find_map(|(k, v)| {
        let k_int = k.as_integer().map(i128::from)?;
        if k_int == key {
            v.as_integer().map(i128::from)
        } else {
            None
        }
    })
}

fn find_cose_bytes(map: &[(CborValue, CborValue)], key: i128) -> Option<&[u8]> {
    map.iter().find_map(|(k, v)| {
        let k_int = k.as_integer().map(i128::from)?;
        if k_int == key {
            v.as_bytes().map(Vec::as_slice)
        } else {
            None
        }
    })
}

pub fn decode_b64url(input: &str, field: &str) -> Result<Vec<u8>, AuthError> {
    URL_SAFE_NO_PAD
        .decode(input.trim())
        .map_err(|e| AuthError::Unauthorized(format!("invalid base64url in {field}: {e}")))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthConfig, AuthService};
    use cip_storage::MemoryStore;
    use ed25519_dalek::{Signer, SigningKey};

    const ORIGIN: &str = "https://cip.example.com";

    fn process(secret: &str) -> AuthService {
        let mut config = AuthConfig::with_ed25519(3600, false, false).unwrap();
        config.jwt_key = Some(JwtSigningKey::from_hs256_secret(secret.to_string()));
        config.passkey = Some(PasskeyConfig {
            rp_id: "cip.example.com".to_string(),
            rp_name: "Vanta CIP".to_string(),
            rp_origin: ORIGIN.to_string(),
            require_user_verification: false,
        });
        AuthService::new(config)
    }

    fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
        let data = serde_json::json!({ "type": kind, "challenge": challenge, "origin": ORIGIN });
        serde_json::to_vec(&data).unwrap()
    }

    fn auth_data(flags: u8, count: u32) -> Vec<u8> {
        let mut data = Sha256::digest(b"cip.example.com").to_vec();
        data.push(flags);
        data.extend_from_slice(&count.to_be_bytes());
        data
    }

    fn register(
        key: &SigningKey,
        start: &PasskeyRegistrationChallenge,
    ) -> PasskeyRegistrationResponse {
        let mut data = auth_data(FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA, 0);
        data.extend_from_slice(&[0; 16]);
        data.extend_from_slice(&[0, 1, 7]); // the credential ID, 7, and its length
        let cose = CborValue::Map(vec![
            (1.into(), 1.into()),
            (3.into(), COSE_ALG_EDDSA.into()),
            ((-1).into(), 6.into()),
            (
                (-2).into(),
                CborValue::Bytes(key.verifying_key().to_bytes().to_vec()),
            ),
        ]);
        ciborium::into_writer(&cose, &mut data).unwrap();
        let object = CborValue::Map(vec![("authData".into(), CborValue::Bytes(data))]);
        let mut attestation = Vec::new();
        ciborium::into_writer(&object, &mut attestation).unwrap();
        PasskeyRegistrationResponse {
            challenge_id: start.challenge_id.clone(),
            client_data_json: URL_SAFE_NO_PAD
                .encode(client_data("webauthn.create", &start.challenge)),
            attestation_object: URL_SAFE_NO_PAD.encode(attestation),
            label: None,
            transports: Vec::new(),
        }
    }

    fn sign(key: &SigningKey, start: &PasskeyAuthChallenge, count: u32) -> PasskeyAuthResponse {
        let client = client_data("webauthn.get", &start.challenge);
        let data = auth_data(FLAG_USER_PRESENT, count);
        let signed = [data.as_slice(), &Sha256::digest(&client)].concat();
        PasskeyAuthResponse {
            challenge_id: start.challenge_id.clone(),
            credential_id: URL_SAFE_NO_PAD.encode([7]),
            client_data_json: URL_SAFE_NO_PAD.encode(client),
            authenticator_data: URL_SAFE_NO_PAD.encode(data),
            signature: URL_SAFE_NO_PAD.encode(key.sign(&signed).to_bytes()),
            tenant_slug: None,
        }
    }

    #[tokio::test]
    async fn ceremonies_start_at_one_process_and_finish_at_another() {
        let (a, b, other) = (process("k"), process("k"), process("other"));
        let (a, b, other) = (
            a.passkeys().unwrap(),
            b.passkeys().unwrap(),
            other.passkeys().unwrap(),
        );
        let store = MemoryStore::new();
        let user = store.create_user("a@x.test", "", "A").await.unwrap().id;
        let key = SigningKey::from_bytes(&[1; 32]);

        let start = a.begin_registration(user, "a", "A", &[]).unwrap();
        let response = register(&key, &start);
        assert!(other
            .finish_registration(&store, user, &response)
            .await
            .is_err());
        let input = b.finish_registration(&store, user, &response).await;
        assert!(a
            .finish_registration(&store, user, &response)
            .await
            .is_err());
        let passkey = store.create_passkey(input.unwrap()).await.unwrap();

        // This authenticator does not count, so only the token stops a replay.
        let response = sign(&key, &a.begin_authentication(&[]).unwrap(), 0);
        assert!(other
            .finish_authentication(&store, &response, &passkey)
            .await
            .is_err());
        let (one, two) = tokio::join!(
            a.finish_authentication(&store, &response, &passkey),
            b.finish_authentication(&store, &response, &passkey),
        );
        assert_ne!(one.is_ok(), two.is_ok());
        assert!(a
            .finish_authentication(&store, &response, &passkey)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_clone_cannot_use_the_same_count_at_the_same_time() {
        let service = process("k");
        let service = service.passkeys().unwrap();
        let store = MemoryStore::new();
        let user = store.create_user("a@x.test", "", "A").await.unwrap().id;
        let key = SigningKey::from_bytes(&[1; 32]);
        let start = service.begin_registration(user, "a", "A", &[]).unwrap();
        let input = service
            .finish_registration(&store, user, &register(&key, &start))
            .await
            .unwrap();
        // Both logins read the passkey before either stored its count.
        let passkey = store.create_passkey(input).await.unwrap();
        let login = || sign(&key, &service.begin_authentication(&[]).unwrap(), 5);
        let (first, second) = (login(), login());
        let (one, two) = tokio::join!(
            service.finish_authentication(&store, &first, &passkey),
            service.finish_authentication(&store, &second, &passkey),
        );
        assert_ne!(one.is_ok(), two.is_ok());
    }
}
