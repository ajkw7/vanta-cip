//! One-time recovery codes for account recovery when a passkey is lost.
//!
//! Each code has 16 unambiguous Base32-like characters (80 bits of entropy),
//! formatted as `XXXX-XXXX-XXXX-XXXX`. Only a user-bound SHA-256 hash is stored.

use argon2::password_hash::rand_core::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_CODE_LEN: usize = 16;
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Generates `(plaintext_codes, user_bound_sha256_hashes)`.
pub fn generate_recovery_codes(user_id: Uuid) -> (Vec<String>, Vec<String>) {
    let mut plaintext = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let code = generate_one_code();
        let hash = compute_hash(user_id, &normalize_code(&code).unwrap_or_default());
        plaintext.push(code);
        hashes.push(hash);
    }
    (plaintext, hashes)
}

/// Normalizes a user-supplied recovery code and hashes it bound to `user_id`.
/// Returns `None` if the input does not have the expected format.
pub fn hash_recovery_code(user_id: Uuid, raw: &str) -> Option<String> {
    let normalized = normalize_code(raw)?;
    Some(compute_hash(user_id, &normalized))
}

fn generate_one_code() -> String {
    let mut bytes = [0u8; RECOVERY_CODE_LEN];
    OsRng.fill_bytes(&mut bytes);
    let mut formatted = String::with_capacity(RECOVERY_CODE_LEN + 3);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            formatted.push('-');
        }
        // Always there, as the alphabet has 32 characters.
        if let Some(ch) = ALPHABET.get(usize::from(byte & 0x1f)) {
            formatted.push(char::from(*ch));
        }
    }
    formatted
}

fn normalize_code(raw: &str) -> Option<String> {
    let mut normalized = String::with_capacity(RECOVERY_CODE_LEN);
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        if !upper.is_ascii() || !ALPHABET.contains(&(upper as u8)) {
            return None;
        }
        normalized.push(upper);
        if normalized.len() > RECOVERY_CODE_LEN {
            return None;
        }
    }
    (normalized.len() == RECOVERY_CODE_LEN).then_some(normalized)
}

fn compute_hash(user_id: Uuid, normalized: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("vanta-cip:recovery:{user_id}:{normalized}").as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_have_expected_count_format_and_hashes() {
        let user_id = Uuid::new_v4();
        let (codes, hashes) = generate_recovery_codes(user_id);
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(hashes.len(), RECOVERY_CODE_COUNT);

        for (code, hash) in codes.iter().zip(hashes.iter()) {
            assert_eq!(code.len(), 19, "{code}");
            assert_eq!(code.split('-').count(), 4, "{code}");
            assert_eq!(hash_recovery_code(user_id, code).as_deref(), Some(hash.as_str()));
            let lower_spaced = format!("  {}  ", code.to_lowercase().replace('-', " "));
            assert_eq!(
                hash_recovery_code(user_id, &lower_spaced).as_deref(),
                Some(hash.as_str())
            );
            let compact = code.replace('-', "");
            assert_eq!(
                hash_recovery_code(user_id, &compact).as_deref(),
                Some(hash.as_str())
            );
        }
    }

    #[test]
    fn invalid_codes_are_rejected_and_hashes_are_user_bound() {
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let (codes, hashes) = generate_recovery_codes(alice);
        assert_ne!(hash_recovery_code(bob, &codes[0]).as_deref(), Some(hashes[0].as_str()));

        for bad in [
            "",
            "ABCD-EFGH",
            "ABCD-EFGH-JKLM-NPQ0", // '0' is not in the alphabet
            "ABCD-EFGH-JKLM-NPQ1", // '1' is not in the alphabet
            "ABCD-EFGH-JKLM-NPQI", // 'I' is not in the alphabet
            "ABCD-EFGH-JKLM-NPQO", // 'O' is not in the alphabet
            "ABCD-EFGH-JKLM-NPQR-STUV",
        ] {
            assert!(hash_recovery_code(alice, bad).is_none(), "{bad}");
        }
    }
}
