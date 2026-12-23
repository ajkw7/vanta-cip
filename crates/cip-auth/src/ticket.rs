//! Signed, expiring, single-use tokens for login flows that anyone may start.
//! Nothing is stored when one is issued, so a flood of requests can neither use
//! up memory nor push out the logins of others. Only a login that succeeds is
//! remembered, in the store and until its token has expired.
//!
//! Every process with the same JWT key and the same store accepts the tokens of
//! the others, so a login may start at one and finish at another.

use argon2::password_hash::rand_core::OsRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, TimeDelta, Utc};
use cip_storage::TwinStore;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::{AuthError, JwtSigningKey};

const ID_LEN: usize = 16;
const TIME_LEN: usize = 8;
const MAC_LEN: usize = 32;

/// How far the clocks of two hosts may be apart.
const CLOCK_SKEW: TimeDelta = TimeDelta::seconds(60);

/// Turns the secret JWT key into the key for login tokens (HKDF-Extract with a
/// fixed salt), so that neither kind of token says anything about the other.
pub(crate) fn derive_key(jwt_secret: &[u8]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    for (byte, label) in salt.iter_mut().zip(b"vanta-cip login ticket key v1") {
        *byte = *label;
    }
    let mut mac = <Hmac<Sha256> as Mac>::new(&salt.into());
    mac.update(jwt_secret);
    mac.finalize().into_bytes().into()
}

#[derive(Clone)]
pub(crate) struct TicketIssuer {
    key: [u8; 32],
    ttl: TimeDelta,
}

/// A token whose signature and age were checked.
pub(crate) struct Ticket {
    id: [u8; ID_LEN],
    issued_at: DateTime<Utc>,
    pub data: Vec<u8>,
}

impl TicketIssuer {
    pub(crate) fn new(key: &JwtSigningKey, ttl: TimeDelta) -> Self {
        Self {
            key: key.login_key(),
            ttl,
        }
    }

    /// Returns the token and its contents. Whoever holds the token can read `data`.
    pub(crate) fn issue(&self, purpose: &str, data: &[u8]) -> Result<(String, Ticket), AuthError> {
        self.issue_at(purpose, data, Utc::now())
    }

    fn issue_at(
        &self,
        purpose: &str,
        data: &[u8],
        now: DateTime<Utc>,
    ) -> Result<(String, Ticket), AuthError> {
        let mut id = [0u8; ID_LEN];
        OsRng.fill_bytes(&mut id);
        let mut body = Vec::with_capacity(ID_LEN + TIME_LEN + data.len() + MAC_LEN);
        body.extend_from_slice(&id);
        body.extend_from_slice(&now.timestamp_millis().to_be_bytes());
        body.extend_from_slice(data);
        let mac = self.mac("ticket", purpose, &body)?.finalize().into_bytes();
        body.extend_from_slice(&mac);
        let ticket = Ticket {
            id,
            issued_at: now,
            data: data.to_vec(),
        };
        Ok((URL_SAFE_NO_PAD.encode(body), ticket))
    }

    pub(crate) fn open(&self, purpose: &str, token: &str) -> Result<Ticket, AuthError> {
        self.open_at(purpose, token, Utc::now())
    }

    fn open_at(&self, purpose: &str, token: &str, now: DateTime<Utc>) -> Result<Ticket, AuthError> {
        let invalid = || AuthError::Unauthorized(format!("invalid {purpose} token"));
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        let (body, mac) = raw.split_last_chunk::<MAC_LEN>().ok_or_else(invalid)?;
        self.mac("ticket", purpose, body)?
            .verify_slice(mac)
            .map_err(|_| invalid())?;
        let (id, rest) = body.split_first_chunk::<ID_LEN>().ok_or_else(invalid)?;
        let (time, data) = rest.split_first_chunk::<TIME_LEN>().ok_or_else(invalid)?;
        let issued_at =
            DateTime::from_timestamp_millis(i64::from_be_bytes(*time)).ok_or_else(invalid)?;
        let age = now.signed_duration_since(issued_at);
        if age < -CLOCK_SKEW {
            return Err(AuthError::Unauthorized(format!(
                "{purpose} token is from the future; compare the clocks of the servers"
            )));
        }
        if age >= self.ttl {
            return Err(AuthError::Unauthorized(format!("{purpose} token expired")));
        }
        Ok(Ticket {
            id: *id,
            issued_at,
            data: data.to_vec(),
        })
    }

    /// A secret that belongs to this ticket and cannot be worked out from its token.
    pub(crate) fn secret(&self, label: &str, ticket: &Ticket) -> Result<[u8; 32], AuthError> {
        self.fingerprint(label, &ticket.id)
    }

    /// A keyed hash of `value`, to recognise it later without showing it.
    pub(crate) fn fingerprint(&self, label: &str, value: &[u8]) -> Result<[u8; 32], AuthError> {
        Ok(self
            .mac("secret", label, value)?
            .finalize()
            .into_bytes()
            .into())
    }

    /// Uses the ticket up, for all processes that share `store`. Call this when
    /// everything else was verified: failed attempts must not be remembered, because
    /// anyone can make them. Whatever the login changes must come after it, because
    /// of several attempts at once only one gets past.
    pub(crate) async fn redeem(
        &self,
        store: &dyn TwinStore,
        ticket: &Ticket,
    ) -> Result<(), AuthError> {
        // Clocks may differ, so the record outlives the token.
        let expires_at = ticket.issued_at + self.ttl + CLOCK_SKEW;
        let first = store
            .redeem_login(&ticket.id, expires_at)
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        if !first {
            return Err(AuthError::Unauthorized(
                "login token already used or expired".to_string(),
            ));
        }
        Ok(())
    }

    /// `kind` and `label` are fixed names without NUL, so inputs cannot be confused.
    fn mac(&self, kind: &str, label: &str, value: &[u8]) -> Result<Hmac<Sha256>, AuthError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
            .map_err(|e| AuthError::Internal(format!("login ticket key: {e}")))?;
        for part in [kind, label] {
            mac.update(part.as_bytes());
            mac.update(&[0]);
        }
        mac.update(value);
        Ok(mac)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_storage::MemoryStore;

    const TTL: TimeDelta = TimeDelta::seconds(300);

    fn issuer(secret: &str) -> TicketIssuer {
        TicketIssuer::new(&JwtSigningKey::from_hs256_secret(secret.to_string()), TTL)
    }

    #[test]
    fn tickets_are_bound_to_key_purpose_and_content() {
        // Two processes with the same JWT key.
        let (one, two) = (issuer("k"), issuer("k"));
        let (token, issued) = one.issue("a", b"data").unwrap();
        let opened = two.open("a", &token).unwrap();
        assert_eq!(opened.data, b"data");
        assert_eq!(
            one.secret("s", &issued).unwrap(),
            two.secret("s", &opened).unwrap()
        );
        assert_ne!(
            one.secret("s", &issued).unwrap(),
            one.secret("t", &issued).unwrap()
        );
        assert!(one.open("b", &token).is_err());
        assert!(issuer("other").open("a", &token).is_err());
        assert!(one.open("a", "").is_err());

        let mut raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        raw[ID_LEN + TIME_LEN] ^= 1;
        assert!(one.open("a", &URL_SAFE_NO_PAD.encode(raw)).is_err());
    }

    #[test]
    fn keys_are_derived_from_every_kind_of_jwt_key() {
        // Processes of different versions must agree. Computed with Python's `hmac`.
        assert_eq!(
            hex::encode(derive_key(b"secret")),
            "07d5ad80239273552e96a896e593f5965dc376337f1b08a2f6ce08581242b5bd"
        );

        let key = |pem: &str| JwtSigningKey::from_ed25519_pem(pem, None).unwrap();
        let ed = |seed: u8| {
            use pkcs8::{EncodePrivateKey, LineEnding};
            let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            signing.to_pkcs8_pem(LineEnding::LF).unwrap()
        };
        // The same key counts, not the way its file is written.
        let crlf = ed(1).replace('\n', "\r\n");
        assert_eq!(key(&ed(1)).login_key(), key(&crlf).login_key());
        assert_ne!(key(&ed(1)).login_key(), key(&ed(2)).login_key());
        assert_eq!(key(&ed(1)).login_key(), derive_key(&[1; 32]));

        let rsa = std::fs::read_to_string("../../testdata/weak.key").unwrap();
        let rsa = || JwtSigningKey::from_rsa_pem(&rsa, None).unwrap().login_key();
        assert_eq!(rsa(), rsa());

        let dev = || JwtSigningKey::generate_ed25519().unwrap().login_key();
        assert_ne!(dev(), dev());
    }

    #[test]
    fn tickets_expire_and_do_not_come_from_the_future() {
        let issuer = issuer("k");
        let start = Utc::now();
        let (token, _) = issuer.issue_at("a", b"", start).unwrap();
        let tick = TimeDelta::milliseconds(2);
        for (now, valid) in [
            (start, true),
            (start + TTL - tick, true),
            (start + TTL, false),
            // A host whose clock is behind.
            (start - CLOCK_SKEW + tick, true),
            (start - CLOCK_SKEW - tick, false),
        ] {
            let opened = issuer.open_at("a", &token, now);
            assert_eq!(opened.is_ok(), valid, "{}", now - start);
        }
    }

    #[tokio::test]
    async fn tickets_work_once_in_all_processes() {
        let store = MemoryStore::new();
        let (one, two) = (issuer("k"), issuer("k"));
        let (token, _) = one.issue("a", b"").unwrap();
        // Both attempts were opened before either finished.
        let (first, second) = (
            one.open("a", &token).unwrap(),
            two.open("a", &token).unwrap(),
        );
        let (a, b) = tokio::join!(one.redeem(&store, &first), two.redeem(&store, &second));
        assert_ne!(a.is_ok(), b.is_ok());
        assert!(one.redeem(&store, &first).await.is_err());

        // It may expire after it was opened, and the record with it.
        let long_ago = Utc::now() - TTL - CLOCK_SKEW;
        let (_, late) = one.issue_at("a", b"", long_ago).unwrap();
        assert!(one.redeem(&store, &late).await.is_err());
    }
}
