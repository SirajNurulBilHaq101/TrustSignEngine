//! # ts-crypto
//!
//! Primitif kriptografi TrustSign, dibungkus di balik antarmuka kecil agar
//! *backend* bisa ditukar tanpa menyentuh crate lain (lihat `docs/04` §2).
//!
//! - Tanda tangan: **ML-DSA-65** (FIPS 204), mode *hedged*.
//! - Hash: **SHA3-256**.
//! - Enkripsi data tersimpan: **AES-256-GCM** (dipakai keystore).

pub mod aead;
pub mod hash;
pub mod random;
pub mod sig;

pub use hash::{Hash32, sha3_256, sha3_256_parts};
pub use sig::{MlDsa65, SecretSeed, SignatureScheme};

/// Kesalahan dari lapisan kriptografi.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("context string lebih dari 255 byte")]
    ContextTooLong,
    #[error("panjang data tidak sesuai: {0}")]
    InvalidLength(&'static str),
    #[error("dekripsi gagal (kunci salah atau data rusak)")]
    DecryptFailed,
    #[error("enkripsi gagal")]
    EncryptFailed,
}
