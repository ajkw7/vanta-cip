//! Signed, expiring, single-use tokens for login flows that anyone may start.
//! Nothing is stored when one is issued, so a flood of requests can neither use
//! up memory nor push out the logins of others. Only a login that succeeds is
//! remembered, until its token has expired.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::AuthError;

const ID_LEN: usize = 16;
const TIME_LEN: usize = 8;
const MAC_LEN: usize = 32;

/// Issues and checks the tokens of one process. The key is random, so tokens end
/// with the process and are not valid at another one.
#[derive(Clone)]
pub(crate) struct TicketIssuer {
    key: [u8; 32],
    epoch: Instant,
    ttl: Duration,
    redeemed: Arc<Mutex<HashMap<[u8; ID_LEN], Duration>>>,
}

/// A token whose signature and age were checked.
pub(crate) struct Ticket {
    id: [u8; ID_LEN],
    issued_at: Duration,
    pub data: Vec<u8>,
}

impl TicketIssuer {
    pub(crate) fn new(ttl: Duration) -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self {
            key,
            epoch: Instant::now(),
            ttl,
            redeemed: Arc::default(),
        }
    }

    /// Returns the token and its contents. Whoever holds the token can read `data`.
    pub(crate) fn issue(&self, purpose: &str, data: &[u8]) -> Result<(String, Ticket), AuthError> {
        self.issue_at(purpose, data, self.epoch.elapsed())
    }

    fn issue_at(
        &self,
        purpose: &str,
        data: &[u8],
        now: Duration,
    ) -> Result<(String, Ticket), AuthError> {
        let mut id = [0u8; ID_LEN];
        OsRng.fill_bytes(&mut id);
        let millis = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        let mut body = Vec::with_capacity(ID_LEN + TIME_LEN + data.len() + MAC_LEN);
        body.extend_from_slice(&id);
        body.extend_from_slice(&millis.to_be_bytes());
        body.extend_from_slice(data);
        let mac = self.mac("ticket", purpose, &body)?.finalize().into_bytes();
        body.extend_from_slice(&mac);
        let ticket = Ticket {
            id,
            issued_at: Duration::from_millis(millis),
            data: data.to_vec(),
        };
        Ok((URL_SAFE_NO_PAD.encode(body), ticket))
    }

    pub(crate) fn open(&self, purpose: &str, token: &str) -> Result<Ticket, AuthError> {
        self.open_at(purpose, token, self.epoch.elapsed())
    }

    fn open_at(&self, purpose: &str, token: &str, now: Duration) -> Result<Ticket, AuthError> {
        let invalid = || AuthError::Unauthorized(format!("invalid {purpose} token"));
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        let (body, mac) = raw.split_last_chunk::<MAC_LEN>().ok_or_else(invalid)?;
        self.mac("ticket", purpose, body)?
            .verify_slice(mac)
            .map_err(|_| invalid())?;
        let (id, rest) = body.split_first_chunk::<ID_LEN>().ok_or_else(invalid)?;
        let (time, data) = rest.split_first_chunk::<TIME_LEN>().ok_or_else(invalid)?;
        let issued_at = Duration::from_millis(u64::from_be_bytes(*time));
        if now.saturating_sub(issued_at) >= self.ttl {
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

    /// Uses the ticket up. Call this last, when everything else was verified:
    /// failed attempts must not be remembered, because anyone can make them.
    pub(crate) fn redeem(&self, ticket: &Ticket) -> Result<(), AuthError> {
        self.redeem_at(ticket, self.epoch.elapsed())
    }

    fn redeem_at(&self, ticket: &Ticket, now: Duration) -> Result<(), AuthError> {
        let mut redeemed = self
            .redeemed
            .lock()
            .map_err(|_| AuthError::Internal("login ticket lock poisoned".to_string()))?;
        // The ticket may have expired since it was opened, and its record with it.
        if now.saturating_sub(ticket.issued_at) >= self.ttl {
            return Err(AuthError::Unauthorized("login token expired".to_string()));
        }
        redeemed.retain(|_, issued_at| now.saturating_sub(*issued_at) < self.ttl);
        if redeemed.insert(ticket.id, ticket.issued_at).is_some() {
            return Err(AuthError::Unauthorized(
                "login token already used".to_string(),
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

    const TTL: Duration = Duration::from_secs(300);

    #[test]
    fn tickets_are_bound_to_issuer_purpose_and_content() {
        let issuer = TicketIssuer::new(TTL);
        let (token, issued) = issuer.issue("a", b"data").unwrap();
        let opened = issuer.open("a", &token).unwrap();
        assert_eq!(opened.data, b"data");
        assert_eq!(
            issuer.secret("s", &issued).unwrap(),
            issuer.secret("s", &opened).unwrap()
        );
        assert_ne!(
            issuer.secret("s", &issued).unwrap(),
            issuer.secret("t", &issued).unwrap()
        );
        assert!(issuer.open("b", &token).is_err());
        assert!(TicketIssuer::new(TTL).open("a", &token).is_err());
        assert!(issuer.open("a", "").is_err());

        let mut raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        raw[ID_LEN + TIME_LEN] ^= 1;
        assert!(issuer.open("a", &URL_SAFE_NO_PAD.encode(raw)).is_err());
    }

    #[test]
    fn tickets_work_once_and_expire() {
        let issuer = TicketIssuer::new(TTL);
        let start = Duration::from_secs(10);
        let (token, _) = issuer.issue_at("a", b"", start).unwrap();
        let late = start + TTL;
        let in_time = late - Duration::from_millis(1);

        let ticket = issuer.open_at("a", &token, in_time).unwrap();
        // A second attempt that was opened before the first one finished.
        let concurrent = issuer.open_at("a", &token, in_time).unwrap();
        issuer.redeem_at(&ticket, in_time).unwrap();
        assert!(issuer.redeem_at(&concurrent, in_time).is_err());

        assert!(issuer.open_at("a", &token, late).is_err());
        assert!(issuer.redeem_at(&concurrent, late).is_err());

        // Records of expired tickets are dropped.
        let (_, next) = issuer.issue_at("a", b"", late).unwrap();
        issuer.redeem_at(&next, late).unwrap();
        assert_eq!(issuer.redeemed.lock().unwrap().len(), 1);
    }
}
