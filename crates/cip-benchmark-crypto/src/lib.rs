#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Pure-Rust benchmark providers for hashes, AEAD ciphers, signatures, key
//! exchange, post-quantum primitives, and Argon2id.

use std::hint::black_box;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, OsRng as AeadOsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use cip_core::Algorithm;
use cip_plugin::{BenchmarkProvider, BenchmarkResult, PluginError, PluginInfo, PluginResult};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

const TARGET_DURATION: Duration = if cfg!(test) {
    Duration::from_millis(10)
} else {
    Duration::from_millis(150)
};

const PAYLOAD: &[u8] = b"the quick brown fox jumps over the lazy dog, 43 bytes of it";

/// Runs `op` up to `max_iterations`, stopping early once `TARGET_DURATION`
/// has elapsed after at least one measured iteration.
fn timed_ops<T>(max_iterations: u32, mut op: impl FnMut() -> T) -> BenchmarkResult {
    debug_assert!(max_iterations > 0, "timed_ops requires at least one iteration");
    let _ = black_box(op());

    let start = Instant::now();
    let mut ran: u32 = 0;
    for _ in 0..max_iterations {
        let _ = black_box(op());
        ran += 1;
        if start.elapsed() >= TARGET_DURATION {
            break;
        }
    }
    let elapsed_secs = start.elapsed().as_secs_f64().max(f64::EPSILON);
    BenchmarkResult {
        throughput_ops_per_sec: Some(ran as f64 / elapsed_secs),
        latency_ns: Some((elapsed_secs * 1e9) / ran as f64),
        cpu_percent: None,
        memory_bytes: None,
    }
}

fn matches(algorithm: &Algorithm, names: &[&str]) -> bool {
    let label = algorithm.meta.label.to_lowercase();
    names.iter().any(|n| label.contains(n))
}

fn unsupported(provider: &str, algorithm: &Algorithm) -> PluginError {
    PluginError(format!(
        "{provider} does not benchmark algorithm '{}'",
        algorithm.meta.label
    ))
}

pub struct Sha256Benchmark;

impl PluginInfo for Sha256Benchmark {
    fn name(&self) -> &str {
        "sha256-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for Sha256Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["sha-256", "sha256"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        Ok(timed_ops(200_000, || Sha256::digest(black_box(PAYLOAD))))
    }
}

pub struct Sha3_256Benchmark;

impl PluginInfo for Sha3_256Benchmark {
    fn name(&self) -> &str {
        "sha3-256-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for Sha3_256Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["sha3-256", "sha3_256", "sha-3"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        Ok(timed_ops(200_000, || Sha3_256::digest(black_box(PAYLOAD))))
    }
}

pub struct Blake3Benchmark;

impl PluginInfo for Blake3Benchmark {
    fn name(&self) -> &str {
        "blake3-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for Blake3Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["blake3"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        Ok(timed_ops(200_000, || blake3::hash(black_box(PAYLOAD))))
    }
}

pub struct Aes256GcmBenchmark;

impl PluginInfo for Aes256GcmBenchmark {
    fn name(&self) -> &str {
        "aes-256-gcm-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for Aes256GcmBenchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["aes-gcm", "aes256gcm", "aes-256-gcm"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        let key = Aes256Gcm::generate_key(AeadOsRng);
        let cipher = Aes256Gcm::new(&key);
        let nonce = Nonce::from_slice(b"unique nonce");
        // Fixed-size in-memory AEAD encrypt with a freshly generated key cannot fail.
        #[allow(clippy::expect_used)]
        Ok(timed_ops(100_000, || {
            cipher
                .encrypt(nonce, black_box(PAYLOAD))
                .expect("in-memory AEAD encrypt with a valid key cannot fail")
        }))
    }
}

pub struct ChaCha20Poly1305Benchmark;

impl PluginInfo for ChaCha20Poly1305Benchmark {
    fn name(&self) -> &str {
        "chacha20-poly1305-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for ChaCha20Poly1305Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(
            algorithm,
            &["chacha20-poly1305", "chacha20poly1305", "chacha20"],
        ) {
            return Err(unsupported(self.name(), algorithm));
        }
        let key = ChaCha20Poly1305::generate_key(AeadOsRng);
        let cipher = ChaCha20Poly1305::new(&key);
        let nonce = chacha20poly1305::Nonce::from_slice(b"unique nonce");
        // Fixed-size in-memory AEAD encrypt with a freshly generated key cannot fail.
        #[allow(clippy::expect_used)]
        Ok(timed_ops(100_000, || {
            cipher
                .encrypt(nonce, black_box(PAYLOAD))
                .expect("in-memory AEAD encrypt with a valid key cannot fail")
        }))
    }
}

pub struct Ed25519Benchmark;

impl PluginInfo for Ed25519Benchmark {
    fn name(&self) -> &str {
        "ed25519-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for Ed25519Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["ed25519"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        let signing_key = SigningKey::generate(&mut OsRng);
        Ok(timed_ops(20_000, || signing_key.sign(black_box(PAYLOAD))))
    }
}

pub struct X25519Benchmark;

impl PluginInfo for X25519Benchmark {
    fn name(&self) -> &str {
        "x25519-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for X25519Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["x25519"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        let their_public = X25519PublicKey::from(&EphemeralSecret::random_from_rng(OsRng));
        Ok(timed_ops(20_000, || {
            let secret = EphemeralSecret::random_from_rng(OsRng);
            secret.diffie_hellman(black_box(&their_public))
        }))
    }
}

pub struct MlKem768Benchmark;

impl PluginInfo for MlKem768Benchmark {
    fn name(&self) -> &str {
        "ml-kem-768-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for MlKem768Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["ml-kem", "mlkem", "kyber"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        use ml_kem::kem::Encapsulate;
        use ml_kem::{KemCore, MlKem768};
        let (_, ek) = MlKem768::generate(&mut rand::rngs::OsRng);
        Ok(timed_ops(2_000, || {
            ek.encapsulate(&mut rand::rngs::OsRng)
        }))
    }
}

pub struct MlDsa65Benchmark;

impl PluginInfo for MlDsa65Benchmark {
    fn name(&self) -> &str {
        "ml-dsa-65-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for MlDsa65Benchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["ml-dsa", "mldsa", "dilithium"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        use ml_dsa::signature::Signer;
        use ml_dsa::{Generate, MlDsa65, SigningKey};
        let signing_key = SigningKey::<MlDsa65>::generate();
        Ok(timed_ops(2_000, || signing_key.sign(black_box(PAYLOAD))))
    }
}

pub struct Argon2idBenchmark;

impl PluginInfo for Argon2idBenchmark {
    fn name(&self) -> &str {
        "argon2id-native"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl BenchmarkProvider for Argon2idBenchmark {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult> {
        if !matches(algorithm, &["argon2id", "argon2"]) {
            return Err(unsupported(self.name(), algorithm));
        }
        let salt = b"benchmark-salt-1";
        let mut output = [0u8; 32];
        // Fixed-size in-memory Argon2id hash with a valid salt cannot fail.
        #[allow(clippy::expect_used)]
        Ok(timed_ops(20, || {
            argon2::Argon2::default()
                .hash_password_into(black_box(PAYLOAD), salt, &mut output)
                .expect("fixed-size in-memory Argon2id hash with a valid salt cannot fail");
            output
        }))
    }
}

/// Returns one instance of every benchmark provider in this crate.
pub fn all_providers() -> Vec<Box<dyn BenchmarkProvider>> {
    vec![
        Box::new(Sha256Benchmark),
        Box::new(Sha3_256Benchmark),
        Box::new(Blake3Benchmark),
        Box::new(Aes256GcmBenchmark),
        Box::new(ChaCha20Poly1305Benchmark),
        Box::new(Ed25519Benchmark),
        Box::new(X25519Benchmark),
        Box::new(MlKem768Benchmark),
        Box::new(MlDsa65Benchmark),
        Box::new(Argon2idBenchmark),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{AlgorithmFamily, NodeMeta};

    fn algo(label: &str) -> Algorithm {
        Algorithm {
            meta: NodeMeta::new(label),
            family: AlgorithmFamily::Hash,
            post_quantum: false,
        }
    }

    #[test]
    fn sha256_benchmark_runs_and_reports_throughput() {
        let result = Sha256Benchmark.benchmark(&algo("SHA-256")).unwrap();
        assert!(result.throughput_ops_per_sec.unwrap() > 0.0);
    }

    #[test]
    fn providers_reject_unrelated_algorithms() {
        assert!(Sha256Benchmark.benchmark(&algo("BLAKE3")).is_err());
    }

    #[test]
    fn aes_gcm_benchmark_runs() {
        let result = Aes256GcmBenchmark.benchmark(&algo("AES-256-GCM")).unwrap();
        assert!(result.latency_ns.unwrap() > 0.0);
    }

    #[test]
    fn ed25519_benchmark_runs() {
        let result = Ed25519Benchmark.benchmark(&algo("Ed25519")).unwrap();
        assert!(result.throughput_ops_per_sec.unwrap() > 0.0);
    }

    #[test]
    fn ml_kem_768_benchmark_runs() {
        let result = MlKem768Benchmark.benchmark(&algo("ML-KEM-768")).unwrap();
        assert!(result.throughput_ops_per_sec.unwrap() > 0.0);
    }

    #[test]
    fn ml_dsa_65_benchmark_runs() {
        let result = MlDsa65Benchmark.benchmark(&algo("ML-DSA-65")).unwrap();
        assert!(result.throughput_ops_per_sec.unwrap() > 0.0);
    }

    #[test]
    fn argon2id_benchmark_runs() {
        let result = Argon2idBenchmark.benchmark(&algo("Argon2id")).unwrap();
        assert!(result.latency_ns.unwrap() > 0.0);
    }

    #[test]
    fn pqc_providers_reject_classical_algorithms() {
        assert!(MlKem768Benchmark.benchmark(&algo("RSA")).is_err());
        assert!(MlDsa65Benchmark.benchmark(&algo("Ed25519")).is_err());
    }
}
