//! Tanda tangan digital pasca-kuantum.
//!
//! Antarmuka [`SignatureScheme`] memisahkan engine dari pustaka kriptografi.
//! Implementasi saat ini: [`MlDsa65`] memakai crate `ml-dsa` (RustCrypto),
//! dipin versinya dan diuji silang dengan kode C referensi (crate `ts-kat`).
//!
//! Kunci disimpan sebagai **seed 32 byte** (ξ pada FIPS 204 Algoritma 6);
//! pasangan kunci lengkap dibangkitkan ulang dari seed saat dibutuhkan.

use crate::{CryptoError, random};
use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, Keypair, Signature, SigningKey, VerifyingKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Seed rahasia 32 byte. Isinya dihapus dari memori saat dibuang.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretSeed([u8; 32]);

impl SecretSeed {
    pub const LEN: usize = 32;

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SecretSeed(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidLength("seed harus 32 byte"))?;
        Ok(SecretSeed(arr))
    }

    /// Seed baru dari generator acak OS.
    pub fn random() -> Self {
        SecretSeed(random::array())
    }

    /// Akses byte seed. Hindari menyalinnya ke tempat lain.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretSeed(<rahasia>)")
    }
}

/// Antarmuka skema tanda tangan. Semua fungsi murni (tanpa state).
pub trait SignatureScheme {
    /// Kode algoritma yang dicatat di ledger.
    const ALGORITHM_ID: u8;
    const PUBLIC_KEY_LEN: usize;
    const SIGNATURE_LEN: usize;

    /// Kunci publik (terenkode) yang dibangkitkan dari seed.
    fn public_key_from_seed(seed: &SecretSeed) -> Vec<u8>;

    /// Tanda tangan *hedged*: keacakan 32 byte diambil dari OS.
    fn sign(seed: &SecretSeed, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let rnd: [u8; 32] = random::array();
        Self::sign_with_rnd(seed, msg, ctx, &rnd)
    }

    /// Tanda tangan dengan keacakan yang ditentukan pemanggil (untuk pengujian).
    /// `rnd` bernilai nol semua = mode deterministik FIPS 204.
    fn sign_with_rnd(
        seed: &SecretSeed,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, CryptoError>;

    /// Verifikasi. Mengembalikan `false` untuk input yang panjangnya salah.
    fn verify(public_key: &[u8], msg: &[u8], ctx: &[u8], signature: &[u8]) -> bool;
}

/// ML-DSA-65 (FIPS 204, kategori keamanan NIST 3).
pub struct MlDsa65;

type P = ml_dsa::MlDsa65;

impl MlDsa65 {
    /// Bentuk kunci privat terekspansi (4.032 byte), hanya untuk uji silang.
    pub fn expanded_secret_key_from_seed(seed: &SecretSeed) -> Vec<u8> {
        let sk = SigningKey::<P>::from_seed(&B32::from(*seed.expose()));
        #[allow(deprecated)]
        let bytes = sk.expanded_key().to_expanded();
        bytes.to_vec()
    }
}

impl SignatureScheme for MlDsa65 {
    const ALGORITHM_ID: u8 = 0x01;
    const PUBLIC_KEY_LEN: usize = 1952;
    const SIGNATURE_LEN: usize = 3309;

    fn public_key_from_seed(seed: &SecretSeed) -> Vec<u8> {
        let sk = SigningKey::<P>::from_seed(&B32::from(*seed.expose()));
        sk.verifying_key().encode().to_vec()
    }

    fn sign_with_rnd(
        seed: &SecretSeed,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, CryptoError> {
        if ctx.len() > 255 {
            return Err(CryptoError::ContextTooLong);
        }
        let sk = SigningKey::<P>::from_seed(&B32::from(*seed.expose()));
        // FIPS 204 Algoritma 2: M' = 0 ∥ |ctx| ∥ ctx ∥ M  (ML-DSA murni, bukan HashML-DSA)
        let prefix = [0u8, ctx.len() as u8];
        let sig = sk
            .expanded_key()
            .sign_internal(&[&prefix, ctx, msg], &B32::from(*rnd));
        Ok(sig.encode().to_vec())
    }

    fn verify(public_key: &[u8], msg: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != Self::PUBLIC_KEY_LEN || signature.len() != Self::SIGNATURE_LEN {
            return false;
        }
        let Ok(pk) = EncodedVerifyingKey::<P>::try_from(public_key) else {
            return false;
        };
        let vk = VerifyingKey::<P>::decode(&pk);
        let Ok(sig) = EncodedSignature::<P>::try_from(signature) else {
            return false;
        };
        let Some(sig) = Signature::<P>::decode(&sig) else {
            return false;
        };
        vk.verify_with_context(msg, ctx, &sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(b: u8) -> SecretSeed {
        SecretSeed::from_bytes([b; 32])
    }

    #[test]
    fn ukuran_sesuai_fips204() {
        let pk = MlDsa65::public_key_from_seed(&seed(1));
        assert_eq!(pk.len(), 1952);
        let sig = MlDsa65::sign(&seed(1), b"pesan", b"TS/doc/v1").unwrap();
        assert_eq!(sig.len(), 3309);
    }

    #[test]
    fn seed_sama_kunci_sama() {
        assert_eq!(
            MlDsa65::public_key_from_seed(&seed(9)),
            MlDsa65::public_key_from_seed(&seed(9))
        );
        assert_ne!(
            MlDsa65::public_key_from_seed(&seed(9)),
            MlDsa65::public_key_from_seed(&seed(8))
        );
    }

    #[test]
    fn tanda_tangan_valid() {
        let pk = MlDsa65::public_key_from_seed(&seed(3));
        let sig = MlDsa65::sign(&seed(3), b"dokumen", b"TS/doc/v1").unwrap();
        assert!(MlDsa65::verify(&pk, b"dokumen", b"TS/doc/v1", &sig));
    }

    #[test]
    fn pesan_diubah_ditolak() {
        let pk = MlDsa65::public_key_from_seed(&seed(3));
        let sig = MlDsa65::sign(&seed(3), b"dokumen", b"TS/doc/v1").unwrap();
        assert!(!MlDsa65::verify(&pk, b"dokumeN", b"TS/doc/v1", &sig));
    }

    #[test]
    fn context_berbeda_ditolak() {
        // Pemisah domain: tanda tangan dokumen tidak berlaku sebagai tanda tangan blok.
        let pk = MlDsa65::public_key_from_seed(&seed(3));
        let sig = MlDsa65::sign(&seed(3), b"x", b"TS/doc/v1").unwrap();
        assert!(!MlDsa65::verify(&pk, b"x", b"TS/block/v1", &sig));
    }

    #[test]
    fn kunci_lain_ditolak() {
        let pk_lain = MlDsa65::public_key_from_seed(&seed(4));
        let sig = MlDsa65::sign(&seed(3), b"x", b"TS/doc/v1").unwrap();
        assert!(!MlDsa65::verify(&pk_lain, b"x", b"TS/doc/v1", &sig));
    }

    #[test]
    fn tanda_tangan_rusak_ditolak() {
        let pk = MlDsa65::public_key_from_seed(&seed(3));
        let mut sig = MlDsa65::sign(&seed(3), b"x", b"TS/doc/v1").unwrap();
        sig[100] ^= 0x01;
        assert!(!MlDsa65::verify(&pk, b"x", b"TS/doc/v1", &sig));
        assert!(!MlDsa65::verify(&pk, b"x", b"TS/doc/v1", &sig[..3000]));
    }

    #[test]
    fn hedged_berbeda_tiap_kali_tapi_sama_sama_valid() {
        let pk = MlDsa65::public_key_from_seed(&seed(5));
        let a = MlDsa65::sign(&seed(5), b"x", b"").unwrap();
        let b = MlDsa65::sign(&seed(5), b"x", b"").unwrap();
        assert_ne!(a, b);
        assert!(MlDsa65::verify(&pk, b"x", b"", &a));
        assert!(MlDsa65::verify(&pk, b"x", b"", &b));
    }

    #[test]
    fn rnd_nol_sama_dengan_mode_deterministik_pustaka() {
        // Memastikan pembentukan M' kita identik dengan ML-DSA.Sign milik pustaka.
        let s = seed(6);
        let ours = MlDsa65::sign_with_rnd(&s, b"pesan", b"ctx", &[0u8; 32]).unwrap();
        let sk = SigningKey::<P>::from_seed(&B32::from(*s.expose()));
        let lib = sk
            .expanded_key()
            .sign_deterministic(b"pesan", b"ctx")
            .unwrap();
        assert_eq!(ours, lib.encode().to_vec());
    }

    #[test]
    fn context_terlalu_panjang_ditolak() {
        let ctx = [0u8; 256];
        assert_eq!(
            MlDsa65::sign(&seed(1), b"x", &ctx),
            Err(CryptoError::ContextTooLong)
        );
    }
}
